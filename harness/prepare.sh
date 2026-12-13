#!/usr/bin/env bash
# 計測の準備: strfry（fork の ikuradon/privileged-readers）と署名器のイメージを作り、比べる 2 つの版の
# プラグインを harness/.work/{before,after} に、判断をしないプラグインを harness/.work/noop に置く。
#   harness/prepare.sh <strfry のリポジトリ> <maxmind のディレクトリ> [変更前の版（既定 7be18fe）] [変更後の版（既定 HEAD）]
# strfry のリポジトリの作業ツリーには、サブモジュール（golpe・external/negentropy）が checkout 済みであること
# （ネットワークなしで作るため、ブランチの中身に作業ツリーのサブモジュールを足す）。
set -euo pipefail
strfry=$1
maxmind=$2
before=${3:-7be18fe}
after=${4:-HEAD}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
w="$here/.work"

src="$w/strfry-src"
mkdir -p "$src"
git -C "$strfry" archive ikuradon/privileged-readers | tar -x -C "$src"
rsync -a --exclude .git --exclude '*.o' --exclude '*.a' "$strfry/golpe/" "$src/golpe/"
rsync -a --exclude .git --exclude '*.o' "$strfry/external/negentropy/" "$src/external/negentropy/"
docker build -q -f "$here/strfry.Dockerfile" -t wp-harness-strfry:ab75cfb "$src"
docker build -q -f "$here/signer.Dockerfile" -t wp-harness-signer "$here"

for v in "before:$before" "after:$after"; do
  name=${v%%:*}
  rev=${v#*:}
  mkdir -p "$w/$name/maxmind"
  git -C "$root" archive "$rev" app.mjs nip70.mjs log.mjs lib package.json | tar -x -C "$w/$name"
  # コンテナの中から読めるよう、リンクではなく実体を置く
  rsync -a --delete "$root/node_modules/" "$w/$name/node_modules/"
  cp "$maxmind"/GeoLite2-ASN.mmdb "$maxmind"/GeoLite2-Country.mmdb "$w/$name/maxmind/"
done
mkdir -p "$w/noop/maxmind"
cp "$here/noop-plugin.mjs" "$w/noop/app.mjs"
cp "$maxmind"/GeoLite2-ASN.mmdb "$maxmind"/GeoLite2-Country.mmdb "$w/noop/maxmind/"
(cd "$here" && npm ci --no-audit --no-fund)
