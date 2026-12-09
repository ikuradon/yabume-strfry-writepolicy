#!/usr/bin/env bash
# 1 つの条件で洪水を流して測る。
#   harness/run.sh <名前> <プラグインのディレクトリ> <slidingWindow: true|false> [flood.mjs の追加の引数...]
# プラグインのディレクトリには app.mjs・lib・node_modules・maxmind（GeoLite2 の .mmdb）を置く
# （harness/prepare.sh が harness/.work/before・after・noop を作る）。
# 結果は harness/.work/runs/<名前>/ に書く（flood.json・timing.jsonl・strfry.log・summary.json）。
# HARNESS_VERBOSITY=WARNING で strfry を --verbosity=WARNING で動かす（INFO のログを出さない。起動の引数だけの変更。
# strfry の --help は WARN と書くが、loguru が受け付けるのは WARNING）。
set -euo pipefail

name=$1
plugin_dir=$(realpath "$2")
sliding=$3
shift 3

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
out="$here/.work/runs/$name"
image=${HARNESS_IMAGE:-wp-harness-strfry:ab75cfb}
net=wp-harness-net
redis=wp-harness-redis
relay=wp-harness-strfry
port=${HARNESS_PORT:-17777}

mkdir -p "$out"
: > "$out/timing.jsonl"
mkdir -p "$out/db"
find "$out/db" -mindepth 1 -delete

docker network inspect "$net" >/dev/null 2>&1 || docker network create "$net" >/dev/null
docker rm -f "$relay" "$redis" >/dev/null 2>&1 || true
docker run -d --name "$redis" --network "$net" redis:alpine >/dev/null

sed -e "s#@PLUGIN@#node --import /harness/timing.mjs /writepolicy/app.mjs#" \
  -e "s#@SLIDING@#$sliding#" "$here/strfry.conf.in" > "$out/strfry.conf"

docker run -d --name "$relay" --network "$net" -p "127.0.0.1:$port:7777" \
  --ulimit nofile=524288:524288 \
  -e REDIS_URL="redis://$redis:6379" -e TIMING_OUT=/harness-out/timing.jsonl \
  -e NOOP_ACTION="${NOOP_ACTION:-}" \
  -v "$plugin_dir:/writepolicy:ro" -v "$here:/harness:ro" -v "$out:/harness-out" \
  -v "$out/db:/app/strfry-db" -v "$out/strfry.conf:/etc/strfry.conf:ro" \
  "$image" ${HARNESS_VERBOSITY:+--verbosity=$HARNESS_VERBOSITY} --config=/etc/strfry.conf relay >/dev/null

for _ in $(seq 50); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then break; fi
  sleep 0.2
done

ips=$(node "$root/harness/ips.mjs" "$plugin_dir/maxmind" 64)
node "$here/flood.mjs" --url "ws://127.0.0.1:$port" --out "$out/flood.json" --ips "$ips" "$@"

docker logs "$relay" > "$out/strfry.log" 2>&1
docker rm -f "$relay" "$redis" >/dev/null
node "$here/summarize.mjs" "$out" | tee "$out/summary.json"
