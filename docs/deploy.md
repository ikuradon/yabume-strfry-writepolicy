# デプロイ手順（案）: NIP-70 の検査とリファクタリング

対象: 本番 suwako の `/srv/compose/yabu-me/repos/writepolicy`（strfry の relay と router が `/writepolicy` として bind している）。

## 前提（strfry の挙動）

- strfry（relay の writePolicy、router の pluginDown / pluginUp。src/PluginEventSifter.h）は **1 件ごとにコマンドのファイルを stat し、mtime が変わっていればプラグインを止めて起動し直す**。見るのはコマンドに書かれたファイル（`/writepolicy/app.mjs` など）だけで、それが import する `lib/` などは見ない。
  - コマンドに空白が入っていると mtime を見なくなる（`app.mjs --mode=x` のような書き方では自動で読み直されない）。router の送信用の入口を `app.mjs` の引数ではなく別ファイル `nip70.mjs` にしたのはこのため。
- 書き換えの途中のファイル（消えている・途中まで書かれている）を読まれると、その間の要求は `error: internal error` で reject され、壊れたプラグインが起動し直しを繰り返す。`git checkout`・`git pull`・`cp` での上書きはファイルを消してから書く・切り詰めてから書くので、**入口のファイルに使ってはいけない**。
- bind はディレクトリ単位（`./repos/writepolicy/` → `/writepolicy/`）。ディレクトリごと rename で入れ替えると、コンテナは古いディレクトリ（inode）を見たままになるので、**入れ替えはディレクトリの中のファイル単位**で行う。同じディレクトリ内の rename(2) は原子的で、読み手は古いファイルか新しいファイルのどちらかしか見ない。
- 旧 `app.mjs` が import するのは `./log.mjs` と node_modules（dotenv・ip-cidr など）だけ。新版の `log.mjs` は同じ関数を同じ形で出す（中身は型注釈と整形だけ）ので、旧 `app.mjs` が動いている間に `log.mjs` や `lib/` を先に置いても問題ない。
- **node_modules は入れ替えない**。新版は本番の node_modules（ioredis 5.3.2、@maxmind/geoip2-node 4.2.0、rate-limiter-flexible 5.0.0、ip-cidr 3.1.0）のままで動く（その版を入れてテストが通ることを確認済み）。新版は dotenv を使わないが、戻すときに旧版が使うので node_modules から消さない（`npm ci`・`npm prune` をしない）。
- router の設定（`config/strfry/strfry-router.config`）は**ファイル単位の bind**（read_only）。router は inotify で変更を見て読み直す（パースに失敗したら古い設定のまま）。ファイル単位の bind なので、**rename で置き換える編集（`mv`、一部のエディタの保存）はコンテナに届かない**。同じ inode に書き込む（`cp 新しい設定 strfry-router.config`）。

## 手順

以下、`LIVE=/srv/compose/yabu-me/repos/writepolicy`、入れる版のコミットを `REV`（マージ後の `origin/main` のコミット）とする。

### 0. 事前確認（読むだけ）

```sh
cd /srv/compose/yabu-me
LIVE=$PWD/repos/writepolicy
git -C $LIVE status --short          # 手元の変更が無いこと（あれば先に取り込む）
git -C $LIVE log --oneline -1        # 今の版（例: da60e58）。戻すときに使う
OLD=$(git -C $LIVE rev-parse HEAD)
cp -p config/strfry/strfry-router.config config/strfry/strfry-router.config.bak-$(date +%Y%m%d)
```

### 1. 新しい中身を bind の外に用意する

`git fetch` は `.git` だけを更新し、作業ツリー（strfry が読むファイル）には触らない。

```sh
git -C $LIVE fetch origin
REV=$(git -C $LIVE rev-parse origin/main)   # 入れる版
STAGE=/srv/compose/yabu-me/repos/writepolicy.stage-${REV:0:7}
mkdir $STAGE && git -C $LIVE archive $REV | tar -x -C $STAGE
mkdir -p $STAGE/node_modules $STAGE/maxmind   # 手順 2 でつなぐ先（読み取り専用の中には作れないため）
```

### 2. 本番のコンテナと同じ Node・同じ node_modules で確かめる

本番と同じイメージ（`local/strfry:custom`）の使い捨てのコンテナで、用意した中身を読み取り専用でつないで動かす（本番のプラグインには影響しない）。`docker compose run` は使わない（サービスの traefik のラベルが付き、本番の通信がそのコンテナに振られうるため）。

```sh
docker run --rm --entrypoint sh \
  -v $STAGE:/stage:ro -v $LIVE/node_modules:/stage/node_modules:ro -v $LIVE/maxmind:/stage/maxmind:ro \
  local/strfry:custom -c '
    node --version
    cd /stage
    printf "%s\n" \
      "{\"type\":\"new\",\"event\":{\"id\":\"1\",\"pubkey\":\"p\",\"kind\":1,\"tags\":[[\"-\"]]},\"receivedAt\":1,\"sourceType\":\"Stream\",\"sourceInfo\":\"wss://x\"}" \
      "{\"type\":\"new\",\"event\":{\"id\":\"2\",\"pubkey\":\"p\",\"kind\":1,\"tags\":[]},\"receivedAt\":1,\"sourceType\":\"IP4\",\"sourceInfo\":\"127.0.0.1\"}" \
      | timeout 5 node app.mjs
    echo "{\"type\":\"new\",\"event\":{\"id\":\"3\",\"kind\":1,\"tags\":[[\"-\"]]},\"receivedAt\":1,\"sourceType\":\"Stored\",\"sourceInfo\":\"\"}" \
      | node nip70.mjs'
```

（`app.mjs` は Redis につながらないまま 5 秒で止まる。上の 2 件はどちらも Redis を引かない経路。）

期待する出力（Redis に届かない旨のログが stderr に混じってもよい）:

```
{"id":"1","action":"reject","msg":"blocked: event marked as protected"}
{"audit":"accept",...,"id":"2",...}
{"id":"2","action":"accept"}
{"id":"3","action":"reject","msg":"blocked: event marked as protected"}
```

### 3. ファイルを入れ替える（入口は最後に rename）

`scripts/install.sh` が、ファイルを 1 つずつ同じディレクトリの一時ファイルに書いてから rename で置き換える。入口（`nip70.mjs` → `start-without-chat.sh` → `app.mjs`）は最後。中身が同じファイルは触らない（mtime を変えないので読み直しも起きない）。node_modules・maxmind・.env・.git には触らない。

```sh
$STAGE/scripts/install.sh $STAGE $LIVE --dry-run   # 何が入るか見る
$STAGE/scripts/install.sh $STAGE $LIVE
```

`app.mjs` の rename の次の 1 件で、relay と router（upstream・mirror の pluginDown）のプラグインがそれぞれ新しい版で起動し直す。

（`config/strfry/strfry-no-chat.conf` のように `start-without-chat.sh` をコマンドにしている場合、strfry が見るのは `start-without-chat.sh` の mtime なので、`app.mjs` を替えても読み直されない。今の compose はこの設定を使っていないが、使うときはプラグインを起動し直す（`touch start-without-chat.sh` で mtime を変えれば読み直される）。）

git の記録を合わせる（`reset --mixed` は HEAD と index だけを動かし、作業ツリーには触らない）:

```sh
git -C $LIVE reset --mixed $REV
git -C $LIVE status --short   # 空なら、置いた中身が REV と一致している
rm -rf $STAGE
```

### 4. 確かめる

```sh
cd /srv/compose/yabu-me
docker compose logs --since 5m strfry-relay strfry-router | grep -E 'Setting up write policy plugin|Plugin error|internal error'
```

- `Setting up write policy plugin: /writepolicy/app.mjs` がプラグインごとに 1 回ずつ出て、`Plugin error` が出ていないこと。
- Loki で監査ログ（`{"audit":"accept"`）が今まで通り流れていること。

### 5. router の設定に NIP-70 の検査を足す

**ファイル（`nip70.mjs`）を置いてから**設定を変える（設定が先だと、プラグインを起動できずにその stream の全件が reject になる）。

`config/strfry/strfry-router.config` の変更案（足すのは `pluginUp` / `pluginDown` の行だけ）:

```diff
   upstream {
     dir = "down"
-    pluginDown = "/writepolicy/app.mjs"
+    pluginDown = "/writepolicy/app.mjs"     # 変更なし。app.mjs が router 経由（Stream）の NIP-70 も見るようになった
     ...
   }

   zap {
     dir = "down"
+    pluginDown = "/writepolicy/nip70.mjs"   # NIP-70 だけ（GeoIP・Redis・rate limit は見ない）
     filter = { "kinds": [9735] }
     ...
   }

   downstream {
     dir = "up"
+    pluginUp = "/writepolicy/nip70.mjs"
     ...
   }

   global_downstream {
     dir = "up"
+    pluginUp = "/writepolicy/nip70.mjs"
     filter = { "kinds": [0, 1, 3, 5, 6, 7, 1111, 9735, 10002, 30023] }
     ...
   }

   mirror {
     dir = "both"
     pluginDown = "/writepolicy/app.mjs"
+    pluginUp = "/writepolicy/nip70.mjs"
     ...
   }

   directory {
     dir = "up"
+    pluginUp = "/writepolicy/nip70.mjs"
     filter = { "kinds": [0, 10002] }
     ...
   }
```

- 送信（up）では strfry は `sourceType: "Stored"`、`sourceInfo: ""` を渡す。`nip70.mjs` は sourceType を問わず保護イベントだけを reject し、ほかは accept する。ログ（監査ログを含む）は出さない（reject は router 自身が `pluginUp blocked event ...` とログに出す）。
- プラグインは stream と向きごとに 1 プロセス（Node 1 つで RSS 約 50MB）。上の案で 5 つ増える。1 件の処理は 0.1ms 程度（下の「性能」）。
- `app.mjs` を up に使ってはいけない（sourceInfo が空で GeoIP が例外を投げ、プロセスが落ちる。旧版から同じ）。

反映（同じ inode に書く）:

```sh
cd /srv/compose/yabu-me/config/strfry
cp strfry-router.config /tmp/strfry-router.config.new
vi /tmp/strfry-router.config.new                      # 上の変更を入れる
cp /tmp/strfry-router.config.new strfry-router.config # 上書き（inode はそのまま）
docker compose -f /srv/compose/yabu-me/compose.yaml logs --since 1m strfry-router | grep -E 'Loading router config|Failed to parse|Setting up'
```

`Loading router config file` のあとに `Failed to parse` が出ていなければ反映済み（各 stream のプラグインは次のイベントで起動する）。読み直されない場合は `docker compose restart strfry-router`。

## 戻し方

1. router の設定を戻す（**先に**。`nip70.mjs` を消すのはこのあと）:
   ```sh
   cd /srv/compose/yabu-me/config/strfry
   cp strfry-router.config.bak-YYYYMMDD strfry-router.config   # 上書き（inode はそのまま）
   ```
2. 旧版のファイルを同じ方法で入れる（旧 `app.mjs` は `lib/` を使わないので、入口の rename だけで旧版に戻る）:
   ```sh
   STAGE=/srv/compose/yabu-me/repos/writepolicy.stage-old
   mkdir $STAGE && git -C $LIVE archive $OLD | tar -x -C $STAGE
   # 旧版には scripts/install.sh が無いので、新版のものを使う（入れる中身は STAGE の旧版）
   $LIVE/scripts/install.sh $STAGE $LIVE
   git -C $LIVE reset --mixed $OLD
   ```
3. 旧版で動いていることを確かめてから、新版にだけあるファイルを消す（どの入口からも読まれていない）:
   ```sh
   git -C $LIVE status --short   # ?? で出る lib/ nip70.mjs scripts/ docs/ bench/ 設定ファイルなど
   git -C $LIVE clean -n         # 消えるものを確認してから -f
   rm -rf $STAGE
   ```

node_modules は触っていないので、戻すときも何もしない。

## 変更点（判断への影響）

- **router 経由（sourceType=Stream）で受け取る保護イベントを reject**: `["-"]` タグ（値付きも）があれば `blocked: event marked as protected`、kind 6 / 16 の content に保護イベントが埋め込まれていれば `blocked: reposts can't embed protected events`（どちらも strfry の relay と同じ文言、同じ順序）。埋め込みの判定は strfry と同じ「content に `["-"]` を含む」に加えて、整形された JSON（空白入り）も content を JSON として読んで見る。直接の書き込み（IP4 / IP6）は今まで通り strfry 本体の検査に任せ、プラグインでは見ない。
- **それ以外の判断（accept / reject と msg）・stdout の応答・監査ログの行は変えていない**。旧版（`test/legacy/`、da60e58 の写し）と依存をスタブにした上で同じ入力を流す比較テスト（`test/diff.test.mjs`）で確認している。
- stderr の運用ログの違い: Redis の問い合わせを必要なときだけにしたので、Redis が落ちているときのエラーログは拒否になる要求のときだけ出る（旧版は国内からの書き込みでも毎回出ていた）。GeoIP の失敗ログは旧版と同じ。
- 設定・リストは `lib/config.mjs` に移した（中身は同じ）。`.env` の読み込みは dotenv から Node 標準の `process.loadEnvFile` に替えた（既にある環境変数を上書きしない点も同じ）。

## 性能

`bench/run.mjs`（strfry と同じく 1 件ずつ応答を待つ。本物の GeoLite2 とローカルの Redis。7 割が日本の IP からの書き込み、2 割が router 経由、1 割が海外。2 万件 × 3 回の中央値）:

|            | 件/秒 |    p50 |    p99 | 起動から最初の応答 |
| ---------- | ----: | -----: | -----: | -----------------: |
| 旧 app.mjs |   902 | 1131µs | 2862µs |              232ms |
| 新 app.mjs |  4112 |  126µs | 1277µs |              228ms |
| nip70.mjs  | 10849 |   78µs |  261µs |               66ms |

主な理由: 1 件ごとの CIDR の作り直し（約 250µs）をやめて起動時に 1 回にし、IP ごとに結果を覚える／Redis（パスポート）の問い合わせを、結果が変わりうるとき（拒否になるとき）だけにする／GeoIP の検索結果を IP ごとに覚える（国の検索は 1 件約 60µs）。

## 既知の問題（今回は変えていない）

- ローカル IP の判定に使っている ip-cidr（中の ip-address）は、IPv4 の CIDR と IPv6 のアドレス（またはその逆）を同じアドレス空間として比べる（GHSA-j6r3-76f7-8jcv）。そのため `253.0.0.0/8` の IPv4 が `fd00::/8` に、`7f00::/8`・`0a00::/8`・`c0a8::/16`・`ac10::/12` の IPv6 がそれぞれ IPv4 のローカルの範囲に含まれると判定され、無条件に accept になる。どれも予約済み・未割り当てで、インターネットからの接続元にはならないはずだが、判断を変えないため今回はそのままにしている。直すなら Node 標準の `net.BlockList` に替える（判断が変わる変更として別に入れる）。`npm audit` の ip-address の指摘（修正版なし）も同じ依存。
