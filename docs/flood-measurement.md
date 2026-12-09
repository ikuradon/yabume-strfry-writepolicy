# 一時イベントの洪水と write policy の費用（計測）

一時イベントの洪水（10,000〜13,000 EVENT/s、accept のほぼすべてが一時イベント）で strfry の WebSocket のスレッドが止まる件について、write policy だけでどこまで軽くできるかを測った。strfry 本体は変えていない。

## 何を変えたか

`lib/policy.mjs` の `canAcceptWithoutPassport`（commit 55d873f）: パスポート（Redis の GET）の後の段階だけで accept になる書き込み（拒否されない ASN からの一時イベント・許可リストの kind、国内からの書き込み、許可リストの pubkey）では Redis を引かない。判断（action と msg）と GeoIP の失敗ログは変えない（`test/policy-equivalence.test.mjs`・`test/diff.test.mjs`）。rate limit の位置と動きは変えない。

reject の経路（`lib/plugin-io.mjs`）は変えていない。下の「判断をしないプラグイン」との差から、node 側をゼロにしても reject の処理量は最大 1 割ほどしか増えないため（プラグインの中の処理は 1 件約 6µs: JSON.parse 2µs・rate limit 2µs。stdout は strfry が 1 件ずつ応答を待つので、まとめて書く余地もない）。

## 計測の環境

- `harness/`（`prepare.sh` → `measure.sh`）。1 台（32 コア）の上に、strfry（fork の ikuradon/privileged-readers、ab75cfb を `harness/strfry.Dockerfile` で build）、Redis（別のコンテナ、同じ docker network）、負荷をかける側（`harness/flood.mjs`）を置いた。本番には触れていない
- strfry の設定は fork の既定に、`realIpHeader = "x-real-ip"`・write policy のプラグイン・`compression.slidingWindow` を変えたもの（`harness/strfry.conf.in`）
- イベントは kind 20001（一時イベント）で、その場で作った合成の鍵で署名したもの。pubkey は normal 10,000 個（rate limit にかからない速さ）と hot 100 個（すぐ rate limit にかかる）。接続元は x-real-ip に、GeoLite2 から選んだ海外で拒否リストに無い ASN の IP を付けた（ローカル IP 扱いにならないように）
- 変更前は 7be18fe、変更後は 55d873f の app.mjs。「判断をしない」は `harness/noop-plugin.mjs`（すぐ accept か reject を返すだけ。どんなポリシーでもこれより速くはならない）
- 1 件ごとの費用は、プラグインの中で測った（`harness/timing.mjs` を `node --import` で読み込む）。node 側 = 要求が届いてから応答を書き終えるまで、strfry 側 = 応答を書き終えてから次の要求が届くまで（strfry の処理・ログ・パイプの往復。Writer が詰まっている間だけ）
- WebSocket の止まりは、200ms ごとに何も当たらない REQ を送り EOSE までの時間を測った（probe）。3 秒以上を「止まり」とし、続いたものは 1 回と数えた
- 負荷をかける側も同じ機械で CPU を使うので、絶対値はこの機械でのもの。前後の比は意味がある

## 結果

### プラグイン単体（`harness/plugin-rtt.mjs`。node から 1 件ずつ、2 万件の後半の中央値）

| 入力                             | 変更前 | 変更後 | 何もしないプラグイン |
| -------------------------------- | -----: | -----: | -------------------: |
| 海外からの一時イベント（accept） |  574µs |  108µs |                 70µs |
| rate limit の reject             |  101µs |   95µs |                 71µs |
| 海外からの kind 1（国で reject） |  561µs |  576µs |                 68µs |
| 国内からの kind 1（accept）      |  567µs |  109µs |                 67µs |

国で reject になるものは、パスポートで結果が変わるので今まで通り Redis を引く。

### Writer の処理量（購読者なし、15,000 件/秒を 20 秒）

| 入力                       | プラグイン       | 処理量（件/秒） | node 側 | strfry 側 |
| -------------------------- | ---------------- | --------------: | ------: | --------: |
| accept（normal の pubkey） | 変更前           |           2,137 |   210µs |     247µs |
|                            | 変更後           |       **3,614** |    46µs |     223µs |
|                            | 判断をしない     |           4,054 |    18µs |     221µs |
|                            | 変更後 + WARNING |           3,614 |    46µs |     223µs |
| reject（hot の pubkey）    | 変更前           |           2,703 |    64µs |     299µs |
|                            | 変更後           |       **2,804** |    52µs |     298µs |
|                            | 判断をしない     |           3,261 |    19µs |     286µs |
|                            | 変更後 + WARNING |           3,125 |    49µs |     265µs |

処理量 = プラグインを通った件数 ÷ 1 件以上通った秒数（commit の時間を含む）。WARNING は strfry を `--verbosity=WARNING` で起動したもの（INFO のログ、つまり 1 件ごとの `Inserted event` と `write policy blocked event` の行を出さない。起動の引数だけで、コードの変更ではない。strfry の `--help` は `WARN` と書くが、受け付けるのは `WARNING`）。

- accept の処理量は 1.7 倍になり、判断をしないプラグインの 89% に届いた。reject はもともと Redis を引かないのでほぼ同じ（判断をしないプラグインの 86%）
- どちらも 1 件の費用の大半は strfry 側（220〜300µs）で、write policy では変えられない。どんなポリシーでも Writer は 1 本で accept 約 4,000 件/秒・reject 約 3,300 件/秒が上限

### 洪水（normal と hot を混ぜる。購読者は permessage-deflate で kind 20001 を購読）

| 速さ・購読者                    | プラグイン・設定                       | 処理量 | 1 秒の最大の Inserted | accept の OK（p50 / p99） | 3 秒以上の止まり（回・最長） | 購読者の最長の空白 |
| ------------------------------- | -------------------------------------- | -----: | --------------------: | ------------------------: | ---------------------------: | -----------------: |
| 2,600 件/秒 × 60 秒、購読者 10  | 変更前                                 |  2,167 |                20,800 |         11.1 秒 / 22.8 秒 |                 3 回・8.2 秒 |             6.6 秒 |
|                                 | **変更後**                             |  2,557 |                 3,139 |         0.39 秒 / 0.73 秒 |             **0 回**・0.6 秒 |             0.6 秒 |
| 10,000 件/秒 × 60 秒、購読者 10 | 変更前                                 |  2,347 |                34,502 |             58 秒 / 63 秒 |                2 回・13.7 秒 |            38.5 秒 |
|                                 | 変更後                                 |  3,081 |                43,245 |             63 秒 / 70 秒 |                4 回・19.0 秒 |             9.1 秒 |
|                                 | 変更後 + slidingWindow=false           |  3,085 |                37,160 |             63 秒 / 70 秒 |                4 回・20.1 秒 |            37.4 秒 |
|                                 | 変更後 + WARNING                       |  3,241 |          （ログなし） |            50 秒 / 157 秒 |                3 回・26.4 秒 |            29.3 秒 |
|                                 | 変更後 + slidingWindow=false + WARNING |  3,227 |          （ログなし） |            54 秒 / 161 秒 |                4 回・20.4 秒 |            34.7 秒 |
| 10,000 件/秒 × 60 秒、購読者 40 | 変更前                                 |  2,098 |                22,340 |           132 秒 / 264 秒 |                 2 回・166 秒 |             3.7 秒 |
|                                 | 変更後                                 |  2,637 |                28,478 |           137 秒 / 259 秒 |                 1 回・139 秒 |             0.8 秒 |
|                                 | 変更前 + slidingWindow=false           |  2,290 |                49,465 |            94 秒 / 280 秒 |                 3 回・141 秒 |            20.9 秒 |
|                                 | 変更後 + slidingWindow=false           |  2,653 |                23,263 |           130 秒 / 252 秒 |                 1 回・135 秒 |             0.8 秒 |

（10,000 件/秒の計測は、送り終えてから 2〜4 分で打ち切った。その時点で OK の届いていないものが残っている。）

- **Writer の処理量を下回る速さ（2,600 件/秒）では、変更後は止まりが無くなった。** 変更前は Writer が遅れ、2 万件をまとめて commit して WebSocket のスレッドが最長 8.2 秒止まった。変更後は Writer が遅れず、commit は小さいまま（1 秒あたり最大 3,139 件）で、accept の OK も 0.4 秒で返る
- **報告にある洪水の速さ（10,000 件/秒）では、変更後も止まる。** Writer の上限（判断をしないプラグインでも accept 約 4,000・reject 約 3,300 件/秒）を大きく超えるので、Writer の受け取りの列が伸び続け、まとめての commit（1 秒に 3〜4 万件）で WebSocket のスレッドが止まる
- `compression.slidingWindow = false` は、この計測では止まりを減らさなかった（Writer が詰まっているのが先）。購読者 40 では配った件数が 3 割ほど増えた（6.6M → 8.9M）
- `--verbosity=WARNING` は reject の処理量を 1 割ほど上げる（accept は変わらない）が、止まりは無くならない。1 件ごとの INFO のログ（分析に使っている `Inserted event` と `write policy blocked event`）も消える

## 結論

- write policy の変更（Redis を引かない accept）は、判断を変えずに Writer の accept の処理量を 1.7 倍にし、write policy で届く上限（判断をしないプラグイン）の 9 割に近づけた。Writer の処理量より遅い洪水（この機械で約 2,500 件/秒まで）なら、まとめての commit と WebSocket の止まりは起きなくなる。入れる価値はある
- ただし報告の洪水（10,000〜13,000 件/秒）は、どんなポリシーでも Writer 1 本の上限（この機械で 3,000〜4,000 件/秒）を超える。**write policy だけでは足りない。** 設定（slidingWindow・verbosity）も止まりを無くさない
- 残る手は strfry の側: Writer の 1 回の commit の上限（調査報告の 2）か、Writer の前での安い reject（調査報告の 4）、または WebSocket の配送を区切ること（調査報告の 3a）。あるいは一時イベントの量そのものを減らす判断（今回はしない）
