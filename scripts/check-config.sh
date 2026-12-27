#!/bin/bash
# strfry の設定（strfry.conf）と router の設定を、反映する前に本番と同じ strfry で確かめる。
#
#   scripts/check-config.sh LIVE STRFRY_CONF ROUTER_CONF
#
# - 設定に書かれたプラグインのコマンド（plugin・pluginDown・pluginUp）が、コンテナの中（LIVE を
#   /writepolicy に読み取り専用でつなぐ）で実行できるファイルか
# - 使い捨てのコンテナ（ネットワークなし・空の一時 DB）で strfry router を数秒動かし、両方の設定を
#   読み込めて（"Failed to" が出ない）、各 stream が作られ、落ちずに動き続けるか
# 本番の DB・ネットワーク・動いているコンテナには触らない。
set -euo pipefail

if [ $# -lt 3 ]; then
  echo "usage: $0 LIVE STRFRY_CONF ROUTER_CONF" >&2
  exit 2
fi
LIVE=$(cd "$1" && pwd)
STRFRY_CONF=$(realpath "$2")
ROUTER_CONF=$(realpath "$3")
IMAGE=${IMAGE:-local/strfry:custom}
SECONDS_TO_RUN=${SECONDS_TO_RUN:-5}

mapfile -t COMMANDS < <(grep -hoE '^[[:space:]]*(plugin|pluginDown|pluginUp)[[:space:]]*=[[:space:]]*"[^"]+"' \
  "$STRFRY_CONF" "$ROUTER_CONF" | sed -E 's/.*"([^"]+)"/\1/' | sort -u)
echo "plugin commands: ${COMMANDS[*]:-(none)}"
docker run --rm --network none -v "$LIVE:/writepolicy:ro" --entrypoint sh "$IMAGE" -c '
  for c in "$@"; do
    if [ -f "$c" ] && [ -x "$c" ]; then echo "ok $c -> $(readlink -f "$c")"; else echo "NG not an executable file: $c"; exit 1; fi
  done' sh "${COMMANDS[@]}"

DB=$(mktemp -d)
LOG=$(mktemp)
trap 'rm -rf "$DB" "$LOG"' EXIT
set +e
docker run --rm --init --network none \
  -v "$DB:/app/strfry-db" \
  -v "$STRFRY_CONF:/etc/strfry.conf:ro" \
  -v "$ROUTER_CONF:/app/strfry-router.config:ro" \
  -v "$LIVE:/writepolicy:ro" \
  --entrypoint timeout "$IMAGE" "$SECONDS_TO_RUN" /app/strfry router /app/strfry-router.config >"$LOG" 2>&1
RC=$?
set -e
grep -E 'Failed to|error|New stream group' "$LOG" | sed 's/^/  /' | head -40
# 時間が来るまで動いていれば 124（GNU の timeout）か 143（BusyBox。Alpine のイメージ）
if [ $RC -ne 124 ] && [ $RC -ne 143 ]; then
  echo "NG strfry router exited early (exit $RC)"
  tail -20 "$LOG"
  exit 1
fi
if grep -q 'Failed to' "$LOG"; then
  echo "NG config could not be loaded"
  exit 1
fi
want=$(grep -cE '^[[:space:]]*[A-Za-z0-9_]+[[:space:]]*\{' "$ROUTER_CONF" || true)
got=$(grep -c 'New stream group' "$LOG" || true)
echo "stream groups: $got (blocks in router config incl. 'streams': $want)"
if [ "$got" -lt 1 ]; then
  echo "NG no stream group"
  exit 1
fi
echo "CONFIG OK"
