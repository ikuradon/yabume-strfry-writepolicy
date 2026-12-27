# 一覧だけを集めるリレー（ディレクトリ）

プロフィール（kind 0）・フォロー（kind 3）・リレーの一覧（kind 10002）だけを、ほかのリレーから router で集める strfry のための構成。このリポジトリのプラグイン（`directory.mjs`）と消去のジョブ（`vanish.mjs`）を、書き込みのリレーと同じ版のまま使う。消去の要求（NIP-62）のしくみ・設定・ログは [vanish.md](vanish.md) と同じで、ここには違いだけを書く。

## 判断

`directory.mjs` は relay の `writePolicy.plugin` と router の `pluginDown` の両方に使う。

1. kind 0・3・10002・62 のほかは `blocked: the kind of the event is not in the whitelist`
2. 記録（`vanish/record.json`）にある人の、要求の時刻までのイベントは `blocked: the author requested to vanish (NIP-62)`
3. ほかは accept

国・IP・rate limit は見ない。記録が無ければ、1 だけになる。

## 要求の集め方

ジョブは自分の DB にある kind 62 だけを読む。strfry が署名を確かめて保存したものなので、ほかのリレーの記録を写したり、確かめる処理を別に作ったりしなくてよい。

- これから来るもの: router の filter に 62 を足す（`{"kinds":[0,3,10002,62]}`）。直接の書き込みも受け付ける。
- 溜まっているもの: router は新しいものしか受け取らない（`limit: 0`）ので、要求を持っているリレーから 1 回移す。`import` は署名を確かめ、同じものは二度入らない。ただし、相手との接続が切れていた間の要求は、数秒でも届かない。**1 日 1 回、定期に行う**（同じものは増えない）。

```sh
docker exec <要求を持つ relay> /app/strfry scan '{"kinds":[62]}' \
  | docker exec -i <ディレクトリの relay> /app/strfry import
```

従うのは `ALL_RELAYS` か、`relay_urls` に書いた URL を名指しする要求。集めた元のリレーだけを名指しした要求には従わない（保存はする）。従うなら `relay_urls` にそのリレーの URL を足す。

`protected_pubkeys` は設定ごとに別なので、元のリレーと同じものを書く。

## node の無いイメージ

古い strfry の公開のイメージには node が無い。strfry とそのライブラリはそのままに、node だけを足す。relay・router・ジョブの 3 つとも、できたイメージで動かす。

```sh
docker build -t <新しい名前> --build-arg BASE=<今のイメージ> - < scripts/add-node.Dockerfile
```

node を持つイメージの strfry に上げたら、この手順は要らなくなる。

strfry 1.0.4 での違い:

- `--set` が無い（使い方を出して正常終了する）。ジョブに `STRFRY_ARGS: ""` を渡す。ジョブのコンテナの、開けるファイルの数の上限（`ulimits`）は relay と同じにする。
- プラグインの応答に期限が無い。応答が来ないか、8191 バイトを超えると、書き込みがそこで止まる（長すぎる id は `lib/plugin-io.mjs` が返さない）。
- 版の切り替え（入口の mtime）でプラグインを起動し直すのは同じ。

## 置き方

版は書き込みのリレーと同じ `LIVE`（[deploy.md](deploy.md)）を読み取り専用でつなぎ、`vanish/` だけを自分のディレクトリで覆う。版の切り替えは 1 回で両方のリレーに効き、記録と設定は混ざらない。`.env` は要らないので見せない。

```yaml
# relay と router
volumes:
  - <LIVE>:/writepolicy:ro
  - <ディレクトリの vanish>:/writepolicy/vanish:ro
  - /dev/null:/writepolicy/.env:ro

# ジョブ（ほかは vanish.md の例と同じ）
vanish:
  environment:
    VANISH_DIR: /vanish
    STRFRY_ARGS: "" # strfry 1.0.4
  ulimits: <relay と同じ>
  volumes:
    - <relay と同じ DB と strfry.conf>
    - <LIVE>:/writepolicy:ro
    - /dev/null:/writepolicy/.env:ro
    - <ディレクトリの vanish>:/writepolicy/vanish:ro # VANISH_DIR を落としても、よその設定で動かないように
    - <ディレクトリの vanish>:/vanish
```

`LIVE/vanish/` と `LIVE/.env` が無いと、読み取り専用の中に重ねる場所が作れず、コンテナが起動しない。

設定のコマンドは `/writepolicy/current/directory.mjs`。`directory.mjs` の無い版に `current` を切り替えると、すべてのイベントを拒否する（[deploy.md](deploy.md) の「戻す」）。**`vanish` を重ね忘れると、書き込みのリレーの記録で拒否する**ので、起動した後に `vanish record loaded: authors=N` の人数を確かめる。

## 試験

```sh
docker build -t wp-directory --build-arg BASE=<strfry 1.0.4 のイメージ> - < scripts/add-node.Dockerfile
DIRECTORY_IMAGE=wp-directory HARNESS_IMAGE=<元のリレーの strfry> node harness/vanish/directory.mjs   # 約 1 分
```
