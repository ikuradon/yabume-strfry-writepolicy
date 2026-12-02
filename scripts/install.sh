#!/bin/bash
# 用意した新しい中身（STAGE）を、動いているプラグインのディレクトリ（LIVE）へ、
# 途中の状態を strfry に読ませずに入れる。
#
#   scripts/install.sh STAGE LIVE [--dry-run]
#
# - ファイルは 1 つずつ、LIVE の同じディレクトリに一時ファイルとして書いてから rename(2) で置き換える
#   （置き換えは原子的で、途中まで書かれたファイルが見えることはない）。
# - strfry が mtime を見て読み直す入口（app.mjs・nip70.mjs・start-without-chat.sh）は最後に置き換える。
#   入口以外のファイル（lib/ など）は入口が読み込むだけなので、先に置いても動いているものに影響しない。
# - 中身が同じファイルは触らない（入口の mtime を無駄に変えて読み直させないため）。
# - node_modules・maxmind・.env・.git には触らない。LIVE にだけあるファイルも消さない。
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 STAGE LIVE [--dry-run]" >&2
  exit 2
fi
STAGE=$(cd "$1" && pwd)
LIVE=$(cd "$2" && pwd)
DRY_RUN=${3:-}
ENTRIES=(nip70.mjs start-without-chat.sh app.mjs) # この順で、最後に置く

is_entry() {
  local f
  for f in "${ENTRIES[@]}"; do [ "$1" = "$f" ] && return 0; done
  return 1
}

install_one() {
  local rel=$1 src="$STAGE/$1" dst="$LIVE/$1"
  if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
    return 0
  fi
  echo "install $rel"
  [ "$DRY_RUN" = "--dry-run" ] && return 0
  mkdir -p "$(dirname "$dst")"
  local tmp
  tmp=$(mktemp "$(dirname "$dst")/.$(basename "$dst").new.XXXXXX")
  cp "$src" "$tmp"
  chmod --reference="$src" "$tmp"
  mv -f "$tmp" "$dst"
}

# 入口以外
while IFS= read -r -d '' path; do
  rel=${path#"$STAGE"/}
  is_entry "$rel" && continue
  install_one "$rel"
done < <(find "$STAGE" -type f \
  -not -path "$STAGE/node_modules/*" -not -path "$STAGE/maxmind/*" \
  -not -path "$STAGE/.git/*" -not -name .env -print0 | sort -z)

# 入口（最後）
for rel in "${ENTRIES[@]}"; do
  [ -f "$STAGE/$rel" ] && install_one "$rel"
done
echo "done"
