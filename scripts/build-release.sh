#!/bin/bash
# 版ごとのディレクトリ（LIVE/releases/<rev>）を、完成した状態で用意する。動いているものには触らない。
#
#   scripts/build-release.sh LIVE REV [--npm-ci]
#
# LIVE は本番の /path/to/compose/repos/writepolicy（strfry からは /writepolicy）。REV は LIVE の
# git で読めるコミット（先に git -C LIVE fetch しておく）。
#
# - 一時ディレクトリ（LIVE/releases/.build-*）に git archive で中身を出し、node_modules を入れ、
#   maxmind・.env・vanish を LIVE のものへの相対リンクにして、最後に rename で releases/<rev> にする
#   （releases/<rev> が見えた時点で中身は揃っている）。
# - node_modules は既定で LIVE/node_modules をコピーする（package-lock.json の実行時の依存が LIVE と
#   同じであることを確かめてから）。違う場合は --npm-ci で、本番のイメージの npm を使って入れる。
# - 版のコミットを REVISION に書く（プラグインは起動時に自分の版を stderr に 1 行出す）。
# - 入口（app.mjs・nip70.mjs・directory.mjs・start-without-chat.sh）の mtime を今にする。strfry は入口の mtime が
#   変わったときにプラグインを起動し直すので、切り替えたときに必ず読み直されるようにするため。
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 LIVE REV [--npm-ci]" >&2
  exit 2
fi
LIVE=$(cd "$1" && pwd)
REV=$(git -C "$LIVE" rev-parse --verify "$2^{commit}")
SHORT=${REV:0:12}
MODE=${3:-}
IMAGE=${IMAGE:-local/strfry:custom}
RELEASES="$LIVE/releases"
DEST="$RELEASES/$SHORT"
ENTRIES=(app.mjs nip70.mjs directory.mjs start-without-chat.sh)

if [ -e "$DEST" ]; then
  echo "already exists: $DEST" >&2
  exit 1
fi
mkdir -p "$RELEASES"
TMP=$(mktemp -d "$RELEASES/.build-$SHORT.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

git -C "$LIVE" archive "$REV" | tar -x -C "$TMP"

# package-lock.json の実行時の依存（名前・版・integrity）。ホストに node が無ければイメージの node で読む
RUNTIME_DEPS_JS='
let s = "";
process.stdin.on("data", (d) => (s += d)).on("end", () => {
  for (const [k, v] of Object.entries(JSON.parse(s).packages ?? {}))
    if (k && !v.dev) console.log(k, v.version, v.integrity);
});'
runtime_deps() {
  if command -v node >/dev/null; then
    node -e "$RUNTIME_DEPS_JS" <"$1"
  else
    docker run --rm -i --network none --entrypoint node "$IMAGE" -e "$RUNTIME_DEPS_JS" <"$1"
  fi
}

if [ "$MODE" = "--npm-ci" ]; then
  docker run --rm -v "$TMP:/w" -w /w --entrypoint npm "$IMAGE" ci --omit=dev --ignore-scripts
else
  # 両方の一覧を、抽出の終了コードと中身（空でないこと）を確かめてから比べる
  # （プロセス置換では抽出の失敗が diff に届かず、両方失敗すると「同じ」になってしまうため）
  for side in new live; do
    if [ "$side" = new ]; then lock="$TMP/package-lock.json"; else lock="$LIVE/package-lock.json"; fi
    if ! runtime_deps "$lock" >"$TMP/.deps-$side"; then
      echo "could not read runtime dependencies from $lock" >&2
      exit 1
    fi
    if [ ! -s "$TMP/.deps-$side" ]; then
      echo "no runtime dependencies found in $lock" >&2
      exit 1
    fi
  done
  if ! diff "$TMP/.deps-new" "$TMP/.deps-live" >/dev/null; then
    echo "runtime dependencies differ from $LIVE/package-lock.json; use --npm-ci" >&2
    exit 1
  fi
  rm -f "$TMP/.deps-new" "$TMP/.deps-live"
  cp -a "$LIVE/node_modules" "$TMP/node_modules"
fi

rm -rf "$TMP/maxmind"
ln -s ../../maxmind "$TMP/maxmind"
ln -s ../../.env "$TMP/.env"
# 消えた人の記録（NIP-62。docs/vanish.md）。LIVE/vanish が無ければリンクの先が無いだけで、何も変わらない
rm -rf "$TMP/vanish"
ln -s ../../vanish "$TMP/vanish"

for f in "${ENTRIES[@]}"; do
  [ -f "$TMP/$f" ] || continue
  if [ ! -x "$TMP/$f" ]; then
    echo "not executable: $f" >&2
    exit 1
  fi
  touch "$TMP/$f"
done

# 版（プラグインが起動時に stderr に出す。lib/revision.mjs）
echo "$REV" >"$TMP/REVISION"

chmod 755 "$TMP"
mv -T "$TMP" "$DEST"
trap - EXIT
echo "$DEST"
