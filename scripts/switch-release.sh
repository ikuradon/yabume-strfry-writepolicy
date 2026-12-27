#!/bin/bash
# LIVE/current（strfry の設定のコマンドが通るシンボリックリンク）を releases/<rev> に原子的に付け替える。
#
#   scripts/switch-release.sh LIVE REV
#
# strfry（src/PluginEventSifter.h の acceptEvent）は 1 件ごとにコマンドのパスを stat(2) し、mtime が
# 起動したときと違えばプラグインを止めて起動し直す。stat はシンボリックリンクをたどるので、付け替えると
# 次の 1 件で新しい版の入口の mtime が見え、新しい版で起動し直す。起動はシンボリックリンクをたどった先の
# 入口で、Node はその実体のパスから lib/ などを読むので、版が混ざることはない。
# 新しい版の入口の mtime が今の版と同じなら（ふつうは起きない）、新しい版の入口を touch してから付け替える。
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 LIVE REV" >&2
  exit 2
fi
LIVE=$(cd "$1" && pwd)
REV=$2
if [ -d "$LIVE/releases/$REV" ]; then
  SHORT=$REV
else
  SHORT=$(git -C "$LIVE" rev-parse --verify "$REV^{commit}")
  SHORT=${SHORT:0:12}
fi
TARGET="releases/$SHORT"
if [ ! -x "$LIVE/$TARGET/app.mjs" ]; then
  echo "no release: $LIVE/$TARGET" >&2
  exit 1
fi

PREV=$(readlink "$LIVE/current" 2>/dev/null || true)
if [ "$PREV" = "$TARGET" ]; then
  echo "already current: $TARGET"
  exit 0
fi
if [ -n "$PREV" ]; then
  for f in app.mjs nip70.mjs directory.mjs start-without-chat.sh; do
    if [ -e "$LIVE/$TARGET/$f" ] && [ -e "$LIVE/$PREV/$f" ] &&
      [ "$(stat -c %y "$LIVE/$TARGET/$f")" = "$(stat -c %y "$LIVE/$PREV/$f")" ]; then
      touch "$LIVE/$TARGET/$f"
    fi
  done
fi

if [ -e "$LIVE/$PREV/directory.mjs" ] && [ ! -e "$LIVE/$TARGET/directory.mjs" ]; then
  echo "WARNING: $TARGET has no directory.mjs; a relay that uses it (docs/directory.md) will refuse every event" >&2
fi

rm -f "$LIVE/.current.new"
ln -s "$TARGET" "$LIVE/.current.new"
mv -T "$LIVE/.current.new" "$LIVE/current"
echo "current: ${PREV:-(none)} -> $TARGET"
