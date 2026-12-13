// NIP-70 と router の検査だけの、プロセス内のマイクロベンチ（GeoIP・Redis は要らない）。
//
//   npm run bench:nip70
//
// 1 件あたりの時間（ns）を出す。router は routerViolation（lib/router.mjs）、direct は直接の書き込みの
// リポストの検査（lib/nip70.mjs の repostEmbedViolation）。
//
// 環境変数: BENCH_LIB（比べる版の lib ディレクトリ。既定はこのリポジトリの lib。repostEmbedViolation の
// 無い版では direct は "-"）、BENCH_ROUNDS（既定 7）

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
  [
    "約 60KB の最悪に近い content（小さいオブジェクトの列。事前の文字列検索を抜ける）",
    pool(20, () =>
      event({ kind: 6, content: `{"b":"-","a":[${"{},".repeat(20000)}{}]}` }),
    ),
  ],
];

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
for (const [name, events] of scenarios) {
  const router = Math.round(measure(routerViolation, events));
  const direct = repostEmbedViolation
    ? Math.round(measure(repostEmbedViolation, events))
    : "-";
  console.log(`${name}\trouter=${router}\tdirect=${direct}`);
}
