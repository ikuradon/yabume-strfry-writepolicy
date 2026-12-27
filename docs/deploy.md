# デプロイ手順（案）: 版ごとのディレクトリと current への切り替え

対象: 本番のホストの `/path/to/compose/repos/writepolicy`（以下 `LIVE`。strfry の relay と router のコンテナが `/writepolicy` として bind している）。

## しくみ

```
LIVE/                         （git のチェックアウト。.git・maxmind・.env・node_modules はここ）
├── releases/
│   ├── 1a2b3c4d5e6f/         版ごとのディレクトリ。完成してから rename で現れ、以後は変えない
│   │   ├── app.mjs nip70.mjs lib/ log.mjs ...
│   │   ├── node_modules/     LIVE/node_modules のコピー（または npm ci）
│   │   ├── maxmind -> ../../maxmind
│   │   └── .env -> ../../.env
│   └── 7f8e9d0c1b2a/
└── current -> releases/1a2b3c4d5e6f   strfry と router の設定のコマンドはここを通す
```

- strfry と router の設定のコマンドは `/writepolicy/current/app.mjs`・`/writepolicy/current/nip70.mjs`。
- **切り替えは `current` のシンボリックリンクの付け替え 1 回**（新しいリンクを作って `rename(2)` で置き換える。原子的）。
- strfry（`src/PluginEventSifter.h` の `acceptEvent`）は 1 件ごとにコマンドのパスを `stat(2)` し、起動したときの mtime と違えばプラグインを止めて起動し直す。`stat` はシンボリックリンクをたどるので、付け替えると次の 1 件で新しい版の入口の mtime が見えて起動し直す。版を作るとき（`scripts/build-release.sh`）に入口の mtime を今にするので、`lib/` だけが変わった版でも必ず読み直される。付け替える前の版と同じ mtime なら `scripts/switch-release.sh` が touch してから付け替える。
- プラグインは `/bin/sh -c /writepolicy/current/app.mjs` で起動し、Node は入口の実体のパス（`releases/<rev>/app.mjs`）を基準に `lib/` などを読む。版のディレクトリは作ったあと変えないので、**途中まで書き換えられた中身を読むことも、版が混ざることもない**。
- 戻すのも `current` の付け替え 1 回。古い版のディレクトリは残しておく。
- コマンドに空白を入れない（空白があると strfry は mtime を見ない）。

## 初回の移行（今の `/writepolicy/app.mjs` から）

今は設定のコマンドが `/writepolicy/app.mjs`（チェックアウトの中のファイル）を直接指している。移行では**チェックアウトのファイルには触らず**、版のディレクトリを作って設定のコマンドを `current` 経由に替える。移行を戻すときは設定を戻すだけでよい（旧 `app.mjs` はそのまま残っている）。

### 0. 事前確認と控え

```sh
cd /path/to/compose
LIVE=$PWD/repos/writepolicy
git -C $LIVE status --short        # 手元の変更が無いこと
cp -p config/strfry/strfry.conf          config/strfry/strfry.conf.bak-$(date +%Y%m%d)
cp -p config/strfry/strfry-router.config config/strfry/strfry-router.config.bak-$(date +%Y%m%d)
```

### 1–3. 版を作り、smoke テストし、current を作る

`git fetch` は `.git` だけを更新し、動いているファイルには触らない。スクリプトは入れる版の中のものを使う。**`scripts/update-release.sh` が「版を作る → smoke テスト → current の付け替え」を順に行い、どこかで失敗したら付け替えずに 0 以外で止まる**（貼り付けた手順の途中の失敗が後の行で隠れないよう、1 つのコマンドにしてある）。

```sh
git -C $LIVE fetch origin \
  && REV=$(git -C $LIVE rev-parse origin/main) \
  && T=$(mktemp -d) && git -C $LIVE archive $REV scripts | tar -x -C $T \
  && $T/scripts/update-release.sh $LIVE $REV \
  && R=releases/$(echo $REV | cut -c1-12) && echo "OK $R"
```

最後に `OK releases/<rev>` が出なければ、そこで止めて出力を見る。中身:

1. **版を作る**（`build-release.sh`）: `releases/<rev>` を一時ディレクトリで完成させてから rename で出す。package-lock.json の実行時の依存の一覧を、新しい版と `LIVE` の両方について**抽出の終了コードと中身（空でないこと）を確かめてから**比べ、同じときだけ `LIVE/node_modules` をコピーする（今回の版の実行時の依存は本番の node_modules と同じ 28 個・同じ版・同じ integrity）。違えば止まるので、そのときは `update-release.sh $LIVE $REV --npm-ci`（本番のイメージの npm で `npm ci --omit=dev`）。版のコミットを `REVISION` に書く。
2. **smoke テスト**（`smoke.mjs`）: 本番と同じイメージの使い捨てのコンテナで、`LIVE` を同じ `/writepolicy` に読み取り専用でつなぎ、**strfry と同じ起動のしかた**（`/bin/sh -c <コマンド>`。shebang `#!/usr/local/bin/node` と実行権限を含む）で動かして 1 件ずつ応答を照合する。1 件でも違えば（または 5 秒以内に応答が無ければ）そこで止まり、`SMOKE FAILED` と終了コード 1 になる。Redis に届くよう compose の内部ネットワーク（`NETWORK`。既定は `<project>_internal_network`。`<project>` は `LIVE` の 2 つ上のディレクトリ名で、compose の既定のプロジェクト名と同じ）につなぐ（`docker compose run` は使わない。サービスの traefik のラベルが付き、本番の通信が振られうるため）。
   - nip70.mjs: 保護イベント・保護イベントを埋め込んだリポスト（整形した JSON の埋め込みを含む）・一時イベント・NIP-29 のグループのイベント・DM を reject、普通のイベントと値が 256 バイトの `-` タグ（strfry の PackedEvent に入らない）を accept、`event: null` にすぐエラー行
   - Redis: app.mjs と同じ `.env`（dotenv）の `REDIS_URL` に PING して `+PONG` が返ること（パスワードがあれば AUTH）
   - app.mjs: router 経由の保護イベントとリポストを reject、整形した JSON を埋め込んだ直接の書き込みのリポストを reject、普通のものを accept、拒否リストの pubkey を reject、ローカル IP を accept、`event: null` にエラー行、国内 IP の accept、海外 IP の `blocked: Country US not allowed`、kind 7 の accept。照合の間に app.mjs が Redis のエラー（`[ioredis]`・`ECONNREFUSED`・`NOAUTH` など）を stderr に出したら失敗（Redis が落ちていてもパスポートを持たない pubkey の判断は同じになるため、応答だけでは分からない）
   - どちらも、起動時の 1 行（`writepolicy started: <入口> rev=<コミット> dir=<実体のディレクトリ>`）の版が `REVISION` と一致すること
3. **current を作る**（`switch-release.sh`）: 初回はまだどの設定も `current` を使っていないので、何も起動し直さない。

### 4. 設定の案を作り、反映する前に strfry で確かめる

`strfry.conf`:

```diff
     writePolicy {
         # If non-empty, path to an executable script that implements the writePolicy plugin logic
-        plugin = "/writepolicy/app.mjs"
+        plugin = "/writepolicy/current/app.mjs"
     }
```

`strfry-router.config`（パスに `current/` を入れ、`pluginUp` / `pluginDown` の行を足す）:

```diff
   upstream {
     dir = "down"
-    pluginDown = "/writepolicy/app.mjs"
+    pluginDown = "/writepolicy/current/app.mjs"      # router 経由の NIP-70 も見る
   zap {
     dir = "down"
+    pluginDown = "/writepolicy/current/nip70.mjs"    # router の検査だけ（GeoIP・Redis・rate limit は見ない。docs/router.md）
   downstream {
     dir = "up"
+    pluginUp = "/writepolicy/current/nip70.mjs"
   global_downstream {
     dir = "up"
+    pluginUp = "/writepolicy/current/nip70.mjs"
   mirror {
     dir = "both"
-    pluginDown = "/writepolicy/app.mjs"
+    pluginDown = "/writepolicy/current/app.mjs"
+    pluginUp = "/writepolicy/current/nip70.mjs"
   directory {
     dir = "up"
+    pluginUp = "/writepolicy/current/nip70.mjs"
```

- 送信（up）では strfry は `sourceType: "Stored"`・`sourceInfo: ""` を渡す。`nip70.mjs` は sourceType を問わず router で写さないもの（保護イベント・一時イベント・relay-local・DM。docs/router.md）だけを reject し、ほかは accept する。起動時の版の 1 行のほかはログを出さない（reject は router 自身が `pluginUp blocked event ...` と出す）。`app.mjs` を up に使ってはいけない（sourceInfo が空で GeoIP が IP として読めない）。
- プラグインは stream と向きごとに 1 プロセス（Node 1 つで RSS 約 50MB）。上の案で 5 つ増える。

案を一時ファイルに作って確かめる。`check-config.sh` は、設定に書かれたプラグインのコマンドがコンテナの中で実行できるファイルかを見て、使い捨てのコンテナ（ネットワークなし・空の一時 DB）で strfry router を 5 秒動かし、両方の設定を読めて各 stream ができ、落ちないことを見る。`CONFIG OK` で終わること。

```sh
cd /path/to/compose/config/strfry
cp strfry.conf /tmp/strfry.conf.new && vi /tmp/strfry.conf.new
cp strfry-router.config /tmp/strfry-router.config.new && vi /tmp/strfry-router.config.new
$LIVE/$R/scripts/check-config.sh $LIVE /tmp/strfry.conf.new /tmp/strfry-router.config.new
```

### 5. 反映する

設定のファイルは**ファイル単位の bind**（read_only）。rename で置き換える編集（`mv`、エディタの保存のしかたによる）はコンテナに届かないので、**同じ inode に上書きする**（`cp 新 旧`）。relay と router は inotify で変更を見て読み直す（読めなければ前の設定のまま `Error parsing config file, continuing with previous config` / `Failed to parse router config` を出す）。コマンドが変わったプラグインは、次の 1 件で新しいコマンドで起動し直す。

relay を先に、様子を見てから router:

```sh
cd /path/to/compose
# relay の設定だけ新しくした組み合わせを確かめてから上書きする（CONFIG OK でなければ cp しない）
$LIVE/$R/scripts/check-config.sh $LIVE /tmp/strfry.conf.new config/strfry/strfry-router.config \
  && cp /tmp/strfry.conf.new config/strfry/strfry.conf
docker compose logs --since 2m strfry-relay | grep -E 'CONFIG|Error parsing|Setting up write policy plugin|writepolicy started|Plugin error'
#   → "Setting up write policy plugin: /writepolicy/current/app.mjs" と
#     "writepolicy started: app.mjs rev=<REV>" が出て、Plugin error が無いこと

$LIVE/$R/scripts/check-config.sh $LIVE config/strfry/strfry.conf /tmp/strfry-router.config.new \
  && cp /tmp/strfry-router.config.new config/strfry/strfry-router.config
docker compose logs --since 2m strfry-router | grep -E 'Loading router config|Failed to parse|Setting up write policy plugin|writepolicy started|Plugin error'
#   → "Loading router config file" のあと Failed to parse が無く、各 stream の最初のイベントで
#     "Setting up write policy plugin: /writepolicy/current/..." が出ること
```

Loki で監査ログ（`{"audit":"accept"`）が流れ続けていることも見る。

### 初回の移行を戻す

控えた設定を、strfry で確かめてから同じ inode に戻す（チェックアウトの旧 `app.mjs` はそのまま。`CONFIG OK` でなければ戻さない）:

```sh
cd /path/to/compose
B=YYYYMMDD
$LIVE/$R/scripts/check-config.sh $LIVE config/strfry/strfry.conf.bak-$B config/strfry/strfry-router.config.bak-$B \
  && cp config/strfry/strfry-router.config.bak-$B config/strfry/strfry-router.config \
  && cp config/strfry/strfry.conf.bak-$B config/strfry/strfry.conf
docker compose logs --since 2m strfry-relay strfry-router | grep -E 'Loading router config|Failed to parse|Error parsing|Setting up write policy plugin'
#   → 次のイベントで "Setting up write policy plugin: /writepolicy/app.mjs" が出る（旧版に戻った）こと
```

## 2 回目以降の更新

設定は変えない（コマンドは `current` 経由のまま）。smoke テストが通ったときだけ付け替わる。

```sh
cd /path/to/compose && LIVE=$PWD/repos/writepolicy \
  && PREV=$(readlink $LIVE/current) \
  && git -C $LIVE fetch origin \
  && REV=$(git -C $LIVE rev-parse origin/main) \
  && T=$(mktemp -d) && git -C $LIVE archive $REV scripts | tar -x -C $T \
  && SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
  && $T/scripts/update-release.sh $LIVE $REV \
  && R=releases/$(echo $REV | cut -c1-12) && echo "OK $R (previous: $PREV)"
```

### 動いている版を確かめる

付け替えのあと、各プラグイン（relay の 1 つと、router の stream・向きごと）は次の 1 件で起動し直し、strfry の `Setting up write policy plugin` に続けて、プラグイン自身が起動時に**実際に読んだ版**を 1 行出す（`lib/revision.mjs`）。

```sh
sleep 60   # 各 stream にイベントが来るのを待つ
docker compose logs --since $SINCE strfry-relay strfry-router \
  | grep -oE 'writepolicy started: [^ ]+ rev=[^ ]+' | sort | uniq -c
#   → rev=$REV の行だけであること
```

付け替えと strfry の起動が重なると（strfry はプラグインを起動してから入口の mtime を記録するので、その間に付け替わると）、**前の版で動いているのに新しい版の mtime が記録され、以後読み直されない**ことがありうる。上で `$SINCE` 以降に前の版（`$PREV` のコミット）の `writepolicy started` が出ていたら、新しい版の入口の mtime を変えて全部のプラグインをもう一度読み直させる（中身は変わらない）:

```sh
touch -c $LIVE/$R/app.mjs $LIVE/$R/nip70.mjs $LIVE/$R/directory.mjs \
  && SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ) && sleep 60 \
  && docker compose logs --since $SINCE strfry-relay strfry-router | grep -oE 'writepolicy started: [^ ]+ rev=[^ ]+' | sort | uniq -c
```

イベントが来ない stream のプラグインは起動し直さないので行が出ない。それは次のイベントで新しい版になる（mtime が違うため）。

### 戻す

```sh
$LIVE/$R/scripts/switch-release.sh $LIVE ${PREV#releases/}
```

戻したあとも「動いている版を確かめる」と同じく、`writepolicy started` の版が前の版になっていることを確かめる（ずれていたら前の版の入口を touch する）。

消去のジョブ（docs/vanish.md）を動かしているときは、`lib/vanish.mjs` の無い版に戻さない（拒否が無くなり、消したものが戻りうる）。やむを得ず戻すなら、先に `docker compose stop vanish`。版を替えるとジョブは自分で起動し直すので、そのログの `writepolicy started: vanish.mjs rev=` も確かめる。

**一覧だけを集めるリレー（[directory.md](directory.md)）も同じ `current` を使っているとき**は、切り替えも戻しも両方に効く。`directory.mjs` の無い版に戻すと、そのリレーと router はすべてのイベントを拒否する（`switch-release.sh` が WARNING を出す）。どうしても戻すなら、先にそのリレーの設定を戻す。動いている版は、そのリレーのログでも確かめる。

古い版のディレクトリは、戻す必要が無くなってから消す（`readlink $LIVE/current` が指していないことを確かめて `rm -rf $LIVE/releases/<rev>`）。

## 確認したこと

- strfry のソース（本番の fork 177497d と同じ内容）: `PluginEventSifter.h` は `stat(pluginCmd)` で mtime を比べる（`lstat` ではない）。router の pluginUp は `EventSourceType::Stored`・`sourceInfo ""`、pluginDown は `Stream`・相手の URL。relay（`cmd_relay.cpp`）と router（`cmd_router.cpp`）は設定ファイルの変更を inotify で見て読み直し、読めなければ前の設定のまま動く。
- ローカルでビルドした strfry（同じ Dockerfile、上流の 4cd3cf6）の router を動かし、pluginUp を `current` 経由にして、`current` の付け替えでプラグインが起動し直すこと（`lib/` だけ違う版への付け替えを含む）と、`check-config.sh` が正しい設定を通し、壊れた設定・存在しないコマンドを止めることを確かめた。
- `scripts/smoke.mjs` を `node:24`（本番のイメージと同じく `/usr/local/bin/node`）のコンテナで、版のディレクトリの入口に対して実行した。

## 変更点（判断への影響）

- **router 経由（sourceType=Stream）で受け取る保護イベントを reject**。strfry の relay の検査と同じ msg・同じ順序。保護タグの判定は同じで、リポストの判定は strfry より広い:
  1. kind 6 / 16 で content に `["-"]` という文字列を含むか、content を JSON として読んだイベントが保護タグを持つ（`tags` のキーの重複はどれでも、`content` の重複は最初と最後、リポストの入れ子 3 段（JSON として走査するのは全段の合計で 64KB まで）、前後の空白を含む） → `blocked: reposts can't embed protected events`（整形された JSON、値付きの `["-","x"]`、エスケープの埋め込みも該当する。条件は [router.md](router.md)）
  2. 名前が `-` のタグがあり、その値（2 番目の要素、無ければ ""）が UTF-8 で 255 バイト以下 → `blocked: event marked as protected`（strfry の PackedEvent に入るタグと同じ条件）

  直接の書き込み（`Stream` 以外: IP4 / IP6 / Sync）の保護イベントそのもの（2）は、今まで通り strfry 本体の検査に任せる。

- **直接の書き込み（`Stream` 以外: IP4 / IP6 / Sync）でも、1 の保護イベントを埋め込んだリポストを reject**。strfry の文字列検索に掛からない埋め込みは、本体では拒否されないため。ローカル IP からも拒否し、Redis・GeoIP は引かない。rate limit（プロセス内のメモリ）の後で調べるので、拒否するリポストも rate limit を消費し、制限中の pubkey には走査させない。

- **それ以外の判断は旧版と同じ**。監査ログの行と GeoIP の失敗ログも同じ。
- **結果がパスポートによらない書き込みでは Redis に問い合わせない**（判断は変わらない）。パスポートの後の段階（pubkey の許可リスト・ASN・kind・国）だけで accept になる書き込み（許可リストの pubkey、拒否されない ASN からの一時イベント・許可リストの kind、国内からの書き込み）は、パスポートの有無によらず accept なので、Redis を引かずに accept する。GeoIP で見つからない IP（旧版ではパスポートが無いときだけ失敗のログが出る）や IP として読めない接続元も、結果やログがパスポートで変わるので旧版と同じ順で判断する。Redis に問い合わせるときの位置と時刻の取り方は旧版のまま（Redis が遅ければ応答も遅れ、strfry の期限切れで reject になるのも同じ）。**判断が旧版と変わるのは、Redis が遅い・応答しないときだけ**: 結果がパスポートによらない書き込みは、待たずに accept になる（旧版は strfry の期限切れで reject）。判断のほかに変わるのは、Redis を引かない書き込みで Redis のエラーのログ（`[ioredis]` など）が出なくなることだけ。応答しないときの違いは test/policy-equivalence.test.mjs の 5 で固定している。
- **不正な入力に必ず応答する**。router の pluginDown は検証前のイベントを渡すので、旧版では `event: null` などで応答せず strfry を 10 秒待たせることがあった。新版は、イベントの id があれば必ず応答し（判断の途中の例外は `error: internal error` で reject。旧版はここでプロセスが落ち、strfry が同じ msg で reject していた）、id が無ければすぐに id の無いエラー行を出す（strfry は照合できずにプラグインの異常として reject し、起動し直す）。行は `\n` だけで分ける（`lib/lines.mjs`。U+2028・U+2029 を含むイベントも 1 件として読む）。JSON として読めない行でも、文字列として id が取れれば、その id で reject する（id が合えば、起動し直させない）。想定外の type は `error: unexpected request type` で reject。lookback（今の strfry は送らない）には旧版と同じく応答しない。
- 実行時の依存は本番の node_modules と同じ版に固定した（ioredis 5.3.2・rate-limiter-flexible 5.0.0・dotenv 16.3.1・@maxmind/geoip2-node 4.2.0・ip-cidr 3.1.0、推移的な依存も同じ）。ioredis の family は明示的に 4（5.3.2 の既定と同じ）にした。

## 性能

`bench/run.mjs`（strfry と同じく 1 件ずつ応答を待つ。本物の GeoLite2 とローカルの Redis。7 割が日本の IP からの書き込み、2 割が router 経由、1 割が海外。2 万件 × 3 回の中央値）:

|            | 件/秒 |    p50 |    p99 | 起動から最初の応答 |
| ---------- | ----: | -----: | -----: | -----------------: |
| 旧 app.mjs |   902 | 1148µs | 2990µs |              236ms |
| 新 app.mjs |  1685 |  544µs | 1945µs |              293ms |
| nip70.mjs  |  9759 |   81µs |  347µs |               88ms |

旧版と同じく 1 件ごとに Redis に問い合わせる（判断の互換を優先）。速くなった分は、CIDR を起動時に 1 回だけ作ること（旧版は 1 件ごとに作り直して約 250µs）と、ローカル IP・GeoIP の結果を IP ごとに覚えること（国の検索は 1 件約 60µs）による。

リポストの埋め込みを JSON として調べる検査を足した分は、`bench/nip70.mjs`（`npm run bench:nip70`。プロセス内で検査だけを計る。1 件あたりの中央値）で比べた。上の表は足す前の値で、取り直していない。計ったマシンは Xeon Gold 6140 で、ほかの負荷がある状態（load average 3〜5）。値は目安で、同じ条件で計り直しても数割は動く。

| `routerViolation` の入力（敵対的なものは約 64KB 以下） | 足す前 | 足した後 |
| ------------------------------------------------------ | -----: | -------: |
| 上の表の入力と同じ kind の構成                         | 0.03µs |   0.04µs |
| 小さいリポスト                                         |  0.1µs |    0.2µs |
| 約 60KB のリポスト（本文が長い）                       |  5.5µs |    7.4µs |
| 約 60KB のリポスト（タグが多い）                       |   12µs |    3.8µs |
| 敵対的: 配列の深い入れ子                               |  340µs |    560µs |
| 敵対的: オブジェクトの深い入れ子                       |  1.0µs |    230µs |
| 敵対的: 大量のキー                                     |  0.9µs |    230µs |
| 敵対的: 大量のタグ                                     |  110µs |    550µs |
| 敵対的: 小さいオブジェクトの列                         |  1.0µs |    390µs |
| 敵対的: エスケープだけの長い文字列                     |  0.9µs |    120µs |
| 敵対的: 3 段のリポストで、内側が配列の深い入れ子       |  330µs |    260µs |
| 敵対的: エスケープしたキー                             |  1.0µs |    580µs |
| 敵対的: エスケープした長いキー                         |  0.9µs |    170µs |
| 敵対的: エスケープした 256 バイトを超える値の保護タグ  |  1.9µs |    280µs |
| 敵対的: kind のキーの重複（長い数値）                  |  0.9µs |    480µs |
| 敵対的: 対になっていないサロゲートと配列の深い入れ子   |  340µs |    510µs |
| 敵対的: 似た並び（`[["-x`）                            |  240µs |     66µs |
| 敵対的: 似た並び（`x-"]`）                             |  0.9µs |     75µs |
| 敵対的: 似た並び（`,"-"]`）                            |  1.1µs |     88µs |
| 敵対的: 似た並び（`"`）                                |  1.0µs |    2.9µs |
| 敵対的: 似た並び（`\"-\"x`）                           |  0.9µs |    170µs |
| 敵対的: content のキーの重複（2000 個）                |  0.8µs |    260µs |

- 普通の入力は 1µs 未満から数十 µs。
- 計った中の最悪は 1 件約 0.6ms（エスケープしたキー・配列の深い入れ子など）。走査の量は content の長さに比例し、入れ子のリポストを追っても全段の合計で 64KB を超えない。負荷の揺れで、計り直すと最悪の行は 0.6〜1.1ms の間で動いた。
- 直接の書き込みのリポストの検査も同じ程度の時間。rate limit の後で調べる。

比べるための、この検査と関係なく同じ大きさの要求に掛かる時間（同じ bench の「参考」の行）:

| 処理                                                                        |  時間 |
| --------------------------------------------------------------------------- | ----: |
| 配列の深い入れ子の content への文字列検索 `["-"]`（足す前からしている検査） | 0.3ms |
| 入口の JSON.parse（p タグ 850 個、61KB の要求。どの kind でも掛かる）       | 0.2ms |
| 入口の JSON.parse（短いタグ 8000 個、71KB の要求。どの kind でも掛かる）    | 1.2ms |

## 既知の問題（今回は変えていない）

- ローカル IP の判定に使っている ip-cidr（中の ip-address）は、IPv4 の CIDR と IPv6 のアドレス（またはその逆）を同じアドレス空間として比べる（GHSA-j6r3-76f7-8jcv）。そのため `253.0.0.0/8` の IPv4 が `fd00::/8` に、`7f00::/8`・`0a00::/8`・`c0a8::/16`・`ac10::/12` の IPv6 がそれぞれ IPv4 のローカルの範囲に含まれると判定され、無条件に accept になる。どれも予約済み・未割り当てで、インターネットからの接続元にはならないはずだが、判断を変えないため今回はそのままにしている。直すなら Node 標準の `net.BlockList` に替える（判断が変わる変更として別に入れる）。
