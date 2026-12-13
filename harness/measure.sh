#!/usr/bin/env bash
# docs/flood-measurement.md の表の計測をすべて順に行う（1 時間半ほど）。harness/prepare.sh のあとに動かす。
# 結果は harness/.work/runs/<名前>/summary.json。
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
w=$here/.work
run() { # 名前 版 sliding [flood.mjs の引数...]
  local name=$1
  "$here/run.sh" "$@" > "$w/$name.out" 2>&1 || echo "$name failed" >> "$w/measure.err"
}
# Writer の処理量（購読者なし、15,000 件/秒を 20 秒）
cap=(--seconds 20 --subscribers 0 --subscriberWorkers 1 --drainSeconds 120)
acc=(--normalRate 15000 --hotRate 0)
rej=(--normalRate 0 --hotRate 15000)
run cap-accept-before "$w/before" true "${cap[@]}" "${acc[@]}"
run cap-accept-after "$w/after" true "${cap[@]}" "${acc[@]}"
NOOP_ACTION=accept run cap-accept-noop "$w/noop" true "${cap[@]}" "${acc[@]}"
HARNESS_VERBOSITY=WARNING run cap-accept-after-warn "$w/after" true "${cap[@]}" "${acc[@]}"
run cap-reject-before "$w/before" true "${cap[@]}" "${rej[@]}"
run cap-reject-after "$w/after" true "${cap[@]}" "${rej[@]}"
NOOP_ACTION=reject run cap-reject-noop "$w/noop" true "${cap[@]}" "${rej[@]}"
HARNESS_VERBOSITY=WARNING run cap-reject-after-warn "$w/after" true "${cap[@]}" "${rej[@]}"
# 処理量の間の速さの洪水（2,600 件/秒を 60 秒、購読者 10）
mid=(--normalRate 1200 --hotRate 1400 --subscribers 10 --subscriberWorkers 5 --drainSeconds 120)
for k in 1 2 3; do # 3 回ずつ（ばらつきを見る）
  run "mid-before-sliding-$k" "$w/before" true "${mid[@]}"
  run "mid-after-sliding-$k" "$w/after" true "${mid[@]}"
done
# 本番の洪水の速さ（10,000 件/秒を 60 秒、購読者 10）
f10=(--subscribers 10 --subscriberWorkers 5 --drainSeconds 120)
run f10-before-sliding "$w/before" true "${f10[@]}"
run f10-after-sliding "$w/after" true "${f10[@]}"
run f10-after-nosliding "$w/after" false "${f10[@]}"
HARNESS_VERBOSITY=WARNING run f10-after-sliding-warn "$w/after" true "${f10[@]}"
HARNESS_VERBOSITY=WARNING run f10-after-nosliding-warn "$w/after" false "${f10[@]}"
# 購読者 40（既定）の洪水
for v in before after; do
  run "$v-sliding" "$w/$v" true
  run "$v-nosliding" "$w/$v" false
done
