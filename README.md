# yabume-strfry-writepolicy

やぶみ（yabu.me）の strfry 用 write policy プラグイン（Node 24）。

## 入口

| ファイル                | 使う場所                                                                                      | 判断                                                                                                                                                                                                                                                      |
| ----------------------- | --------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `app.mjs`               | relay の `writePolicy.plugin`、router の受信（`pluginDown`）                                  | 拒否リスト・rate limit・ローカル IP・パスポート（Redis）・ASN・国・kind。直接の書き込み（`Stream` 以外: IP4 / IP6 / Sync）は、保護イベントを埋め込んだリポストも拒否。router 経由（`sourceType: "Stream"`）は router の検査（nip70.mjs と同じ）だけを見る |
| `nip70.mjs`             | router の送信（`pluginUp`）、GeoIP・Redis の要らない受信（`pluginDown`）                      | router で写さないものだけを reject（NIP-70 の保護イベントとその埋め込み、一時イベント、NIP-29・NIP-43 の relay-local。[docs/router.md](docs/router.md)）。node_modules に依存しない                                                                       |
| `directory.mjs`         | プロフィール・フォロー・リレーの一覧だけを集めるリレーの `writePolicy.plugin` と `pluginDown` | kind 0・3・10002 と消去の要求（kind 62）だけを受け付け、要求をした人のイベントを reject（[docs/directory.md](docs/directory.md)）。node_modules に依存しない                                                                                              |
| `start-without-chat.sh` | `CHAT=deny` で `app.mjs` を動かす                                                             | DM・チャンネルの kind も拒否                                                                                                                                                                                                                              |
| `vanish.mjs`            | compose のサービス（strfry からは呼ばない）                                                   | 消去の要求（NIP-62）に従うジョブ。既定では何もしない（[docs/vanish.md](docs/vanish.md)）                                                                                                                                                                  |
| `requests.mjs`          | compose のサービス（strfry からは呼ばない）                                                   | 消去の要求（kind 62）を、要求を持つほかのリレーから 1 日 1 回集める（[docs/directory.md](docs/directory.md)）                                                                                                                                             |

strfry は入口のファイルの mtime が変わると自動で読み直す。本番では版ごとのディレクトリ（`releases/<rev>`）を作り、設定のコマンドが通る `current` のシンボリックリンクを付け替えて入れ替える（[docs/deploy.md](docs/deploy.md)）。

## 構成

- `lib/config.mjs` 設定とリスト（kind・IP・pubkey・ASN・国）
- `lib/policy.mjs` 書き込みの判断（外部は引数で受け取る）
- `lib/nip70.mjs` NIP-70 の検査（保護タグは strfry と同じ判定。リポストの埋め込みは strfry より広い）
- `lib/event-scan.mjs` リポストの content の JSON を調べるスキャナ
- `lib/router.mjs` router で写さないイベントの検査（NIP-70・一時イベント・relay-local・DM。docs/router.md）
- `lib/vanish.mjs` 消去の要求（NIP-62）をした人のイベントの検査。`lib/vanish-job.mjs`・`lib/strfry-cli.mjs` は消去のジョブ（docs/vanish.md）、`lib/requests.mjs` は要求を集めるサービス（docs/directory.md）
- `lib/plugin-io.mjs` strfry との入出力（1 行 1 件の JSON）と監査ログ
- `lib/lines.mjs` strfry の出力を `\n` だけで行に分ける（プラグインの入力と、消去のジョブの `strfry scan`）
- `lib/geoip.mjs`・`lib/local-ip.mjs`・`lib/passport.mjs`・`lib/rate-limit.mjs` 外部（GeoLite2・ip-cidr・Redis・rate-limiter-flexible）
- `log.mjs` 監査ログと GeoIP の失敗ログの組み立て
- `test/legacy/` 旧実装（d4183db）の写し。新旧比較テスト用で、手を入れない
- `scripts/` 本番への入れ方（`update-release.sh` が `build-release.sh` → `smoke.mjs` → `switch-release.sh` を順に行う。`check-config.sh`。docs/deploy.md）
- `lib/revision.mjs` 起動時に自分の版（`REVISION`）を stderr に 1 行出す。動き続けるサービスが、版の切り替えに気づく

## 開発

```sh
npm ci
npm run check      # lint・整形の確認・型チェック（tsc --checkJs）・テスト
npm run format     # 整形
npm run test:diff  # 新旧比較を 5 万件 × 2 で
```

洪水の計測（strfry・Redis・合成の一時イベントの洪水。docker が要る）は `harness/`（`prepare.sh` → `measure.sh`）。結果と結論は [docs/flood-measurement.md](docs/flood-measurement.md)。

ベンチマーク（GeoLite2 の .mmdb と Redis が要る）:

```sh
docker run -d --rm --name wp-bench-redis -p 127.0.0.1:16379:6379 redis:alpine
BENCH_MAXMIND_DIR=/path/to/maxmind npm run bench
npm run bench:nip70 # 検査だけのマイクロベンチ（GeoIP・Redis は要らない）
```
