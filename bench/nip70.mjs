// NIP-70 と router の検査だけの、プロセス内のマイクロベンチ（GeoIP・Redis は要らない）。
//
//   npm run bench:nip70
//
// 1 件あたりの時間（ns）を出す。router は routerViolation（lib/router.mjs）、direct は直接の書き込みの
// リポストの検査（lib/nip70.mjs の repostEmbedViolation）。
//
// 環境変数: BENCH_LIB（比べる版の lib ディレクトリ。既定はこのリポジトリの lib。repostEmbedViolation の
// 無い版では direct は "-"）、BENCH_ROUNDS（既定 7）

import { loadavg } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createRandom } from "../test/support/cases.mjs";

const LIB = resolve(
  process.env.BENCH_LIB ?? fileURLToPath(new URL("../lib", import.meta.url)),
);
const ROUNDS = Number(process.env.BENCH_ROUNDS ?? 7);
/** 1 回の計測の長さ（ms） */
const ROUND_MS = 100;

/** @param {string} file */
const load = (file) => import(pathToFileURL(join(LIB, file)).href);

const r = createRandom(42);

/** @param {object} fields */
const event = (fields) => ({
  id: r.hex(64),
  pubkey: r.hex(64),
  created_at: 1700000000,
  kind: 1,
  tags: [["p", r.hex(64)]],
  content: "hello",
  sig: r.hex(128),
  ...fields,
});

/**
 * strfry から届くのと同じく、JSON から読んだイベントにする。
 * @param {number} n
 * @param {() => object} make
 */
const pool = (n, make) =>
  Array.from({ length: n }, () => JSON.parse(JSON.stringify(make())));

/** @param {object} inner */
const repost = (inner) => event({ kind: 6, content: JSON.stringify(inner) });

const KINDS = [1, 1, 1, 1, 7, 7, 6, 0, 3, 5, 10002, 30023, 22242, 1111];

/** @param {string} text */
const content = (text) => pool(8, () => event({ kind: 6, content: text }));

/** @param {string} value 事前の文字列検索を抜けるように "-" を足して、値を 1 つ持つ content にする */
const adversarial = (value) => content(`{"x":"-","a":${value}}`);

/** @param {number} n */
const deepArray = (n) => `${"[".repeat(n)}${"]".repeat(n)}`;

/** @param {string} text */
const nest = (text) => JSON.stringify({ kind: 6, content: text });

/** @type {Array<[string, any[]]>} */
const scenarios = [
  [
    // bench/run.mjs の入力と同じ割合（kind と保護タグ）
    "bench/run.mjs の構成",
    pool(2000, () =>
      event({
        kind: r.pick(KINDS),
        tags: r.chance(0.01) ? [["-"]] : [["p", r.hex(64)]],
      }),
    ),
  ],
  ["小さいリポスト", pool(500, () => repost(event({})))],
  [
    "約 60KB のリポスト（本文が長い）",
    pool(50, () => repost(event({ content: "あいうえお ".repeat(10000) }))),
  ],
  [
    "約 60KB のリポスト（タグが多い）",
    pool(50, () =>
      repost(
        event({
          kind: 3,
          tags: Array.from({ length: 820 }, () => ["p", r.hex(64)]),
        }),
      ),
    ),
  ],
  // 以下は、事前の文字列検索を抜けて content をすべて読ませる、敵対的な content（どれも約 64KB 以下）。
  // キー・kind の場合は、ルート（呼ぶ側が値を調べる段）に置く
  ["敵対的: 配列の深い入れ子", adversarial(deepArray(32000))],
  [
    "敵対的: オブジェクトの深い入れ子",
    adversarial(`${'{"":'.repeat(13000)}1${"}".repeat(13000)}`),
  ],
  [
    "敵対的: 大量のキー",
    content(
      `{"x":"-",${Array.from({ length: 6500 }, (_, i) => `"k${i}":1`).join()}}`,
    ),
  ],
  ["敵対的: 大量のタグ", content(`{"tags":[${'["-",1],'.repeat(8000)}["p"]]}`)],
  ["敵対的: 小さいオブジェクトの列", adversarial(`[${"{},".repeat(20000)}{}]`)],
  [
    "敵対的: エスケープだけの長い文字列",
    adversarial(`"${"\\n".repeat(32000)}"`),
  ],
  [
    "敵対的: 3 段のリポストで、内側が配列の深い入れ子",
    content(nest(nest(`{"x":"-","a":${deepArray(31000)}}`))),
  ],
  [
    "敵対的: エスケープしたキー",
    content(`{"x":"-",${'"\\u0063":1,'.repeat(5900)}"":1}`),
  ],
  [
    "敵対的: エスケープした長いキー",
    content(
      `{"x":"-",${`"${[..."content"].map((c) => `\\u00${c.charCodeAt(0).toString(16)}`).join("")}x":1,`.repeat(1300)}"":1}`,
    ),
  ],
  [
    "敵対的: エスケープした 256 バイトを超える値の保護タグ",
    content(
      `{"tags":[${`["-","${"\\u00e9".repeat(128)}"],`.repeat(80)}["p"]]}`,
    ),
  ],
  [
    "敵対的: kind のキーの重複（長い数値）",
    content(`{"x":"-",${'"kind":1234567890123456789,'.repeat(2400)}"":1}`),
  ],
  [
    "敵対的: 対になっていないサロゲートと配列の深い入れ子",
    adversarial(`[["\ud800"],${deepArray(31000)}]`),
  ],
  // 文字列の検索（["-"]・"-・\u00）の照合をやり直させる、似た並びの content
  ['敵対的: 似た並び（[["-x）', content('[["-x'.repeat(13000))],
  ['敵対的: 似た並び（x-"]）', content('x-"]'.repeat(16000))],
  ['敵対的: 似た並び（,"-"]）', content(',"-"]'.repeat(13000))],
  ['敵対的: 似た並び（"）', content(`{${'"'.repeat(64000)}`)],
  [
    '敵対的: 似た並び（\\"-\\"x）',
    content(`{"a":"${'\\"-\\"x'.repeat(9000)}"}`),
  ],
  [
    "敵対的: content のキーの重複",
    content(`{"kind":6,${'"content":"{\\"x\\":\\"-\\"}",'.repeat(2000)}"x":1}`),
  ],
];

for (const [name, events] of scenarios) {
  if (events.some((ev) => ev.content.length > 65536)) {
    throw new Error(`${name}: content が上限より長い`);
  }
}

/**
 * @param {(event: any) => unknown} check
 * @param {any[]} events
 * @returns {number} 1 件あたりの ns（中央値）
 */
const measure = (check, events) => {
  let rejected = 0;
  const pass = () => {
    for (const ev of events) if (check(ev) !== null) rejected++;
  };
  const times = [];
  // 最初の 1 回は暖気運転として捨てる
  for (let i = 0; i <= ROUNDS; i++) {
    let count = 0;
    const start = performance.now();
    let elapsed = 0;
    while (elapsed < ROUND_MS) {
      pass();
      count += events.length;
      elapsed = performance.now() - start;
    }
    if (i > 0) times.push((elapsed * 1e6) / count);
  }
  if (rejected < 0) throw new Error("unreachable"); // 結果を使って、検査が省かれないようにする
  times.sort((a, b) => a - b);
  return times[Math.floor(times.length / 2)];
};

const { routerViolation } = await load("router.mjs");
const { repostEmbedViolation } = await load("nip70.mjs");

console.log(`lib=${LIB} rounds=${ROUNDS} (median, ns/件)`);
console.log(
  `load average=${loadavg()[0].toFixed(1)}（負荷があると値は大きくなる）`,
);
let worst = 0;
for (const [name, events] of scenarios) {
  const router = Math.round(measure(routerViolation, events));
  worst = Math.max(worst, router);
  const direct = repostEmbedViolation
    ? Math.round(measure(repostEmbedViolation, events))
    : "-";
  console.log(`${name}\trouter=${router}\tdirect=${direct}`);
}
console.log(`最悪（router）\t${worst}`);

// 参考: この検査の外で、同じ大きさの要求にもともと掛かる時間
console.log("--- 参考（検査の版に依らない） ---");

/**
 * 値を返せば null でないとみなして数える measure に合わせる
 * @param {(input: any) => unknown} run
 * @param {any[]} inputs
 */
const reference = (run, inputs) =>
  Math.round(measure((input) => (run(input) ? input : null), inputs));

// strfry と同じ文字列検索だけ（今までの版もリポストでは行う）
const deep = adversarial(deepArray(32000));
console.log(
  `文字列検索 ["-"]（配列の深い入れ子の content）\t${reference((ev) => ev.content.includes('["-"]'), deep)}`,
);

// 入口（lib/plugin-io.mjs）が 1 行を読む JSON.parse。どの kind でも掛かる
for (const [name, tags] of /** @type {Array<[string, string[][]]>} */ ([
  ["p タグ 850 個", Array.from({ length: 850 }, () => ["p", r.hex(64)])],
  ["短いタグ 8000 個", Array.from({ length: 8000 }, () => ["t", ""])],
])) {
  const line = JSON.stringify({ type: "new", event: event({ tags }) });
  console.log(
    `入口の JSON.parse（${name}、${Math.round(line.length / 1024)}KB の要求）\t${reference(JSON.parse, [line])}`,
  );
}
