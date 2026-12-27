# 消去の要求（NIP-62）

kind 62 の要求をした人のイベントを、要求の時刻まで消し、二度と受け取らない。strfry には手を入れず、write policy（拒否）と、`strfry delete` を動かすジョブ（消去）で行う。**既定では何もしない**（`vanish/` ディレクトリが無ければ、判断も今までと同じ）。

消したものは戻せない。初めて有効にするときは、必ず下の「段階」の順に進める。

## しくみ

```
strfry の DB ──(kind 62 を読む)──> vanish.mjs ──書く──> vanish/record.json ──読む──> app.mjs / nip70.mjs（拒否）
      ^                                │
      └────(strfry delete で少しずつ消す)┘
```

- **従う要求**: `relay` タグが `ALL_RELAYS` か、設定の `relay_urls` のどれか。URL は、大文字小文字・`ws`/`wss`・既定のポート・末尾の `/` と点・クエリの違いを無視して比べる（検索（Argus）の `relay_url_key` と同じ規則。片方だけを変えない）。
- **消す範囲**: その公開鍵が作った、`created_at` が要求の `created_at` 以下のイベント。kind 5 も消す。要求が複数あれば、いちばん新しい時刻まで。kind 62 は控えとして消さない。要求より後のイベントは残り、これからも受け付ける。
- **記録**（`record.json`）: 公開鍵、時刻、いちばん新しい要求の id と名指ししたもの（`ALL_RELAYS` か URL）。要求が DB から無くなっても（期限切れなど）、記録は残る。書くのはジョブだけ。外れるのは、`protected_pubkeys` に入れた人と、`relay_urls` から外した URL だけを名指ししていた人（URL の書き間違いを直せば、間違って記録した人は消されない）。**リレーの名前を変えたときは、前の URL も `relay_urls` に残す**。正しい URL を書き間違えると、その URL で要求した人の拒否が解けるので、`relay_urls` を変えるときは先に `dry_run` で `authors_dropped` が 0 なのを確かめる。
- **プラグインは記録を読むだけで、通ったイベントからは学ばない**。router の受信（`pluginDown`）には署名を確かめる前のイベントが来るので、偽の要求で他人の書き込みを止められてしまうため。ジョブは strfry が検証して保存した要求を読む（`strfry import --no-verify` で入れたものは検証されていないので、この DB には使わない）。
- **拒否が先、消去が後**: プラグインは 1 秒に 1 回まで記録の変化を見る。ジョブは記録を書いてから `settle_seconds` 待って消し始める。毎回、記録の全員について残りを探すので、行き違いで入ったものも次の回で消える。

### どの書き込みが拒否を通るか

| 経路                                                           | プラグイン                                       | 拒否                                          |
| -------------------------------------------------------------- | ------------------------------------------------ | --------------------------------------------- |
| クライアント（WebSocket）、ほかのリレーの `strfry sync` の送信 | relay の `writePolicy.plugin`                    | する                                          |
| router の受信                                                  | stream の `pluginDown`（`app.mjs`・`nip70.mjs`） | する。**`pluginDown` の無い stream はしない** |
| router の送信                                                  | stream の `pluginUp`（`nip70.mjs`）              | する（消す前のものを新しく送らない）          |
| `strfry sync`・`strfry stream` の受信                          | relay の `writePolicy.plugin`                    | する                                          |
| `strfry sync`・`strfry stream` の送信                          | 通らない                                         | しない（まだ消していないものは送られる）      |
| `strfry import`、DB のファイルの差し替え                       | 通らない                                         | しない。ジョブが次の回で消す                  |

DB をバックアップから戻したときは、記録（`vanish/`）があることを確かめ、クライアントと router をつなぐ前に `node vanish.mjs --once --offline` で消し終える。`mode` が `apply` でないか、確認待ちなどで消し残しがあれば終了コード 1 になるので、0 になるまでリレーを開かない（消さないと決めた人の分だけなら、件数を見て判断する）。`--offline` は新しいイベントを待たず、間も空けない（下の「番号」の理由で、終わったら relay と router を起動し直す）。動いているリレーでは使わない。

### 記録が読めないとき

最後に読めた記録を使い続け、1 分に 1 回 `vanish record unreadable` を strfry のログに出す。一度も読めていなければ誰も拒否しない（すべての書き込みを止めるより、後で消す方を選ぶ）。ジョブは次の回に、1 つ前の記録（`record.json.prev`）と DB の要求から作り直し、壊れたものを `record.json.bad` に残す。

### kind 5 と要求

要求に対する kind 5 は効かない（NIP-62）。strfry 自身は kind 5 で kind 62 を消してしまうので、記録にある要求への kind 5 は `app.mjs` が拒否する。ジョブが要求を読むのは各回の始めだけなので、新しい要求に従い始めるのは、動いている回が終わって `interval_seconds` が過ぎた後になる（ふだんは 1 分あまり。大量に消している回の間は、数時間のこともある）。それまでに届いた kind 5 は、要求を取り消せてしまう。

## 設定

`vanish/config.json`（リポジトリには入れない）。知らない項目があると、何もせずにエラーを出す。

| 項目                            | 既定    | 意味                                                                                                                        |
| ------------------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------- |
| `mode`                          | `off`   | `off` / `dry_run`（件数だけ） / `refuse`（記録を書き、拒否だけ） / `apply`（消す）                                          |
| `relay_urls`                    | `[]`    | このリレーの公開の URL                                                                                                      |
| `gift_wraps`                    | `false` | 消えた人あてのギフトラップ（kind 1059）も、要求の時刻まで消して拒否する                                                     |
| `accept_requests_from_anywhere` | `false` | このリレーか `ALL_RELAYS` を名指しする要求を、国・ASN・拒否リストによらず受け付ける（rate limit はかける）                  |
| `protected_pubkeys`             | `[]`    | 要求に従わない公開鍵（自分で動かしているサービスなど）。記録に入っていれば外す                                              |
| `max_events_per_author`         | `10000` | 1 人でこれを超えたら、その人の分は確認されるまで消さない（拒否は始まる）                                                    |
| `max_events_per_pass`           | `50000` | 1 回の合計（確認済みの人を除く）がこれを超えたら、確認済みの人の分しか消さない                                              |
| `confirmed`                     | `{}`    | 上限を超えて消してよいと確かめた人: `{"<公開鍵>": <要求の時刻>}`。`held.json` の `until` を書く。後の新しい要求には効かない |
| `interval_seconds`              | `60`    | 次の回までの間                                                                                                              |
| `settle_seconds`                | `30`    | 記録を書いてから消し始めるまでの間                                                                                          |
| `batch_events`                  | `100`   | 1 回の書き込みトランザクションで消す数の上限（1000 まで）。10 件から始めて、速ければ増やす                                  |
| `max_batch_ms`                  | `500`   | 1 回がこれより長く掛かったら、次の数を半分にする                                                                            |
| `pause_ms`                      | `1000`  | トランザクションの間の休み。実際は、これと掛かった時間の 4 倍の長い方                                                       |

`mode` を `off` に戻しても、記録があるかぎり拒否は続く。拒否もやめるなら、ジョブを止めて `record.json` と `record.json.prev` をよそへ移し、プラグインを起動し直す（読み込んだ記録は、ファイルが消えても使い続けるため）。

## 動かし方

ジョブは compose のサービスにする。relay と**同じイメージ**を使い、**relay の PID 名前空間に入れる**（LMDB は読み手を PID で区別するので、別の名前空間から同じ DB を開くと、PID が重なったときに relay が落ちたり、読んでいる途中のページが使い回されたりする）。

```yaml
vanish:
  image: <relay と同じイメージ>
  user: <relay と同じ利用者> # 違うと、relay が開けないファイルを DB に作ることがある
  pid: "service:<relay のサービス名>"
  network_mode: none
  restart: unless-stopped
  stop_grace_period: 60s # 読み取りの途中で止めると、LMDB の読み手の枠が relay の再起動まで残る
  depends_on:
    <relay のサービス名>: { condition: service_started, restart: true }
  entrypoint: ["node", "/writepolicy/current/vanish.mjs"]
  environment:
    VANISH_DIR: /writepolicy/vanish
  volumes:
    - <relay と同じ DB>:/app/strfry-db
    - <relay と同じ strfry.conf>:/etc/strfry.conf:ro
    - <LIVE>:/writepolicy:ro
    - <LIVE>/vanish:/writepolicy/vanish
```

`LIVE/vanish/` は先に作る。版のディレクトリからは `vanish -> ../../vanish` のリンクで見える（`scripts/build-release.sh`）。relay と router は `LIVE` を読み取り専用でつないでいるので、記録を書けるのはジョブだけになる。公開鍵が入るので、ホストのほかの利用者に見せない。

`docker compose run` で strfry のコマンドを直接動かさない（別の PID 名前空間の PID 1 になり、relay と重なる）。`docker compose exec` を使う。

`current` が別の版を指すと、ジョブは今の小分けが済んだところで `{"vanish":"new_release"}` を出して終わり、Docker が新しい版で起動し直す（古い規則で消し続けない）。ジョブの無い版に戻すと、起動できずに繰り返すので、サービスも止める。その版では拒否も無くなるので、`apply` の後は戻さない。

relay が落ちて Docker が起動し直したとき、同じ PID 名前空間に入るコンテナ（router とこのジョブ）は、relay より先に起動しようとして `failed to join PID namespace` で止まったままになることがある。`docker compose up -d` で戻る。ジョブが止まっている間も拒否は続き、新しい要求に従うのだけが遅れる。

### 段階

検索（Argus）と合わせて行う。順番の理由: 拒否が先でないと、消したものがほかのリレーから戻る。検索が先に覚えていないと、リレーからまとめて消えたことを検索が異常とみなし、削除を保留する。

1. `mode: "dry_run"`: 件数を見る。1 回だけなら `docker compose exec vanish node /writepolicy/current/vanish.mjs --dry-run`。
2. `mode: "refuse"`: 拒否を始める（何も消さないので、戻せる）。
3. 検索を `[vanish] mode = "apply"` にする（**戻せない**）。
4. `mode: "apply"`: リレーから消す（**戻せない**）。

### ログ

ジョブは標準出力に JSON を 1 行ずつ出す。件数だけで、公開鍵・id・本文は出さない。同じ結果は 1 時間に 1 回だけ出すので、**1 時間あまり何も出なければ、ジョブが止まっている**。

- `{"vanish":"pass", ...}`: `requests_*`（要求の数）、`authors`（記録の人数）、`authors_with_events`・`events`・`largest_author_events`（今消えるはずの件数）、`authors_held`・`events_held`・`pass_held`（確認待ち）、`authors_dropped`（`relay_urls` から外れて記録から除いた人数。その回にだけ出る。0 でなければ警報にする）、`deleted`、`slowest_batch_ms`。`waiting_for_newer_event` は、番号の使い回し（下）を避けるために待っている。
- `{"vanish":"recorded"}`: 記録が変わった。`{"vanish":"error"}`: その回は失敗した。次の回でやり直す。

確認待ちがあれば、`vanish/held.json` に公開鍵・時刻・件数がある（`pass_held` なら、確認済みでない全員）。見て、消してよければ `confirmed` に書く。`pass_held` は、全員を見たうえで `max_events_per_pass` を上げてもよい。確認待ちの間も、その人のイベントは毎回数え直す（読み取りの負荷が残る）ので、長く置くなら `interval_seconds` を延ばす。

## strfry の削除について（ソースで確かめたこと）

- `strfry delete` は、当たるものを読み取りトランザクションで集めてから、**1 つの書き込みトランザクションで全部消す**。その間 relay は書き込めない（読み出しはできる）。1 件あたりの時間は、消すイベントのページがキャッシュにあるかで何十倍も違うので、id を指定して小分けにし、掛かった時間を見て件数を変える。filter に「kind 62 以外」と書けないことも、id で消す理由。
- negentropy の木は、同じトランザクションで直される（通し試験で、作り直した木と一致することを確かめた）。
- 消した印は残らない。strfry が「消された」と覚えているのは kind 5 のイベントそのものの索引だけで、消えた人の kind 5 も消えるので、その人が前に消したイベントも、strfry だけなら入り直せる。拒否は記録だけが頼り。
- 消したイベントは negentropy の木から外れるので、`strfry sync` のたびに「相手だけが持つ」として取り寄せ、拒否する。戻りはしないが、その分の通信は毎回かかる。
- イベントの番号（levId）は「いちばん大きい番号 + 1」なので、最後に入ったイベントを消すと次のイベントが同じ番号になり、購読者と router に届かない。strfry の期限切れの削除は最後の 1 件を避けるが、`strfry delete` は避けない。ジョブは、消すものを決めた後にほかの人のイベントが 1 件入るのを確かめてから消す（1 分待っても入らなければ、次の回にする）。
- 消えた中身は LMDB の空いたページに残り、次に使われるまで読み出せる形で存在する。DB のファイルは小さくならない（`strfry compact` の写しには入らない）。

## 残るもの

- 要求そのもの（kind 62）と、記録の公開鍵・時刻。
- 監査ログ（`{"audit":"accept"`。書き込みの IP とイベント id・公開鍵・kind・時刻）と strfry のログ。このジョブは DB だけを触り、ログの行も出し方も変えない。残る期間は、ログの保存先の設定による。
- バックアップと、router や利用者がほかへ写したもの。バックアップから戻すときは、記録（`vanish/`）を失わないこと。
- ほかの人が書いたもの: 消えた人への返信、引用、埋め込んだリポスト、kind 4 の DM。

プロフィールなどの一覧だけを集める別のリレーで使うときは [directory.md](directory.md)。

## 試験と計測

```sh
npm run check
HARNESS_IMAGE=<strfry と node 24 の入ったイメージ> node harness/vanish/e2e.mjs        # 約 1 分
HARNESS_IMAGE=<同上> node harness/vanish/load.mjs build 1500000                      # 計測用の DB
node harness/vanish/load.mjs prepare                                                # その写し（計るたびに）
HARNESS_IMAGE=<同上> COLD=1 node harness/vanish/load.mjs run                         # 約 1 分
```

署名器のイメージは `docker build -t wp-harness-signer -f harness/signer.Dockerfile harness`。どれも合成のイベントと使い捨ての DB だけを使う。
