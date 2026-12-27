#!/bin/bash
# 版を作り、smoke テストが通ったときだけ current を付け替える。どこかで失敗したら付け替えずに止まる。
#
#   scripts/update-release.sh LIVE REV [--npm-ci]
#
# 環境変数: IMAGE（既定 local/strfry:custom）、NETWORK（smoke で Redis に届くネットワーク。
# 既定は <LIVE の 2 つ上のディレクトリ名>_internal_network。compose の既定のプロジェクト名と同じ）
#
# 1. scripts/build-release.sh で LIVE/releases/<rev> を作る（既にあれば、REVISION が REV と同じなら使う）
# 2. 本番のイメージの使い捨てのコンテナで、その版の入口を scripts/smoke.mjs で確かめる（--redis 付き）
# 3. 通れば scripts/switch-release.sh で current を付け替え、前の版を表示する（戻すときに使う）
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 LIVE REV [--npm-ci]" >&2
  exit 2
fi
HERE=$(cd "$(dirname "$0")" && pwd)
LIVE=$(cd "$1" && pwd)
REV=$(git -C "$LIVE" rev-parse --verify "$2^{commit}")
SHORT=${REV:0:12}
IMAGE=${IMAGE:-local/strfry:custom}
NETWORK=${NETWORK:-$(basename "$(dirname "$(dirname "$LIVE")")")_internal_network}
R="releases/$SHORT"

if [ -d "$LIVE/$R" ]; then
  if [ "$(cat "$LIVE/$R/REVISION" 2>/dev/null)" != "$REV" ]; then
    echo "NG $LIVE/$R exists but its REVISION is not $REV" >&2
    exit 1
  fi
  echo "== using existing $R"
else
  echo "== build $R"
  IMAGE=$IMAGE "$HERE/build-release.sh" "$LIVE" "$REV" ${3:+"$3"}
fi

echo "== smoke $R"
if ! docker run --rm --network "$NETWORK" -v "$LIVE:/writepolicy:ro" \
  --entrypoint node "$IMAGE" "/writepolicy/$R/scripts/smoke.mjs" \
  --app "/writepolicy/$R/app.mjs" --nip70 "/writepolicy/$R/nip70.mjs" \
  --directory "/writepolicy/$R/directory.mjs" --redis; then
  echo "NG smoke failed; current is NOT switched (still $(readlink "$LIVE/current" 2>/dev/null || echo none))" >&2
  exit 1
fi

echo "== switch"
PREV=$(readlink "$LIVE/current" 2>/dev/null || true)
"$LIVE/$R/scripts/switch-release.sh" "$LIVE" "$SHORT"
echo "previous: ${PREV:-(none)}   (to roll back: $LIVE/$R/scripts/switch-release.sh $LIVE ${PREV#releases/})"
