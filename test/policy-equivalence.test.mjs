// 高速経路（Redis を引く前の判断）を入れた lib/policy.mjs が、入れる前の判断（test/support/policy-reference.mjs）と
// 食い違わないことを、入力の組み合わせをすべて試して確かめる。
//
// 組み合わせ: CHAT × type × sourceType × kind × pubkey × ローカル IP × rate limit × ASN の結果 × 国の結果
// × パスポートの答え。同じ入力について次を確かめる:
//   1. 判断（action と msg、または例外）が同じ
//   2. 外から見える副作用（rate limit の消費、GeoIP の失敗ログ）の順序と回数が同じ
//   3. パスポートを問い合わせるときは、旧実装と同じ位置で問い合わせる
//   4. パスポートを問い合わせないのは、旧実装の判断とログがパスポートの答えによらないときだけ。
//      逆に、パスポートの答えによらないときは必ず問い合わせない（Redis を引くのは結果が変わり得るときだけ）
//   5. Redis が応答しないとき: 旧実装は応答せず（strfry の期限切れで reject）、新実装は問い合わせない
//      要求にだけ応答する（accept）。これが判断の変わる唯一の入力（docs/deploy.md）

import assert from "node:assert/strict";
import { test } from "node:test";
import { pubkeyAllowList, pubkeyDenyList } from "../lib/config.mjs";
import { createWritePolicy } from "../lib/policy.mjs";
import { routerViolation } from "../lib/router.mjs";
import { createReferencePolicy } from "./support/policy-reference.mjs";

const KINDS = [
  1,
  4,
  7,
  42,
  1111,
  8000,
  13534,
  33534,
  19999,
  20000,
  22242,
  29999,
  30000,
  30023,
  39000,
  "7",
  "22242",
  // プロトタイプのプロパティ名・数でない kind（`kindAllowList[kind]` が旧実装と同じに引かれるか）
  "constructor",
  "__proto__",
  undefined,
  null,
  20000.5,
];
/** kind と content の組。リポストは保護イベントを埋め込んだものも混ぜる */
const EVENTS = [
  ...KINDS.map((kind) => ({ kind, content: "" })),
  { kind: 6, content: "" },
  { kind: 6, content: '{"tags": [["-"]]}' },
  { kind: 16, content: '{"tags":[["-","x"]]}' },
];
const PUBKEYS = [
  "a".repeat(64),
  Object.keys(pubkeyAllowList)[0],
  Object.keys(pubkeyDenyList)[0],
  // pubkeyDenyList["constructor"] も真なので、拒否リストの段階で落ちる（旧実装と同じ msg になることだけを見る）
  "constructor",
];
/** ASN の検索の結果。undefined は見つからない（失敗のログが出る）、"throw" は IP として読めない */
const ASNS = [
  { autonomousSystemNumber: 2516 },
  { autonomousSystemNumber: 16509 }, // asnDenyList
  { autonomousSystemNumber: "constructor" }, // asnDenyList のプロトタイプが真
  {},
  undefined,
  "throw",
];
const COUNTRIES = [
  { country: { isoCode: "JP" } },
  { country: { isoCode: "US" } },
  { country: { isoCode: "constructor" } }, // countryAllowList のプロトタイプが真
  { country: null },
  {},
  undefined,
  "throw",
];
/** パスポートの答え（false は Redis のエラー） */
const PASSPORTS = [true, undefined, false];
const HANG = Symbol("hang");
const PENDING = "pending";
// IP6 は IP4 と同じ経路を通る（判断の中で分けない）ので、実行時間を抑えるため IP4 だけにする
const REQUEST_SHAPES = [
  { type: "new", sourceType: "IP4" },
  { type: "new", sourceType: "Stream" },
  { type: "lookback", sourceType: "IP4" },
  { type: "other", sourceType: "IP4" },
];

/**
 * @param {any} result
 * @returns {(ip: string) => any}
 */
const geo = (result) => (ip) => {
  if (result === "throw") throw new Error(`invalid ip ${ip}`);
  return result;
};

/**
 * @typedef {object} Case
 * @property {boolean} chatDeny
 * @property {boolean} local
 * @property {boolean} rateLimited
 * @property {any} asn
 * @property {any} country
 * @property {any} req
 */

/** @typedef {{ verdict: any, trace: string[] }} Outcome */

/**
 * @param {typeof createWritePolicy} create
 * @param {Case} c
 * @param {any} passport
 * @returns {Promise<Outcome>}
 */
const run = async (create, c, passport) => {
  /** @type {string[]} */
  const trace = [];
  const asn = geo(c.asn);
  const country = geo(c.country);
  const decide = create({
    chatDeny: c.chatDeny,
    isRateLimited: async () => {
      trace.push("rate");
      return c.rateLimited;
    },
    isLocalIp: () => c.local,
    isPassportHolder: () => {
      trace.push("passport");
      // HANG は Redis が応答しない（解決しない Promise）
      return passport === HANG
        ? new Promise(() => {})
        : Promise.resolve(passport);
    },
    lookupAsn: (ip) => {
      const r = asn(ip);
      if (r === undefined) trace.push("log:asn");
      return r;
    },
    lookupCountry: (ip) => {
      const r = country(ip);
      if (r === undefined) trace.push("log:country");
      return r;
    },
    peekAsn: asn,
    peekCountry: country,
  });
  /** @type {any} */
  let verdict;
  try {
    // 応答しないものは、マクロタスクを 1 つ待っても決まらないことで見分ける
    verdict =
      passport === HANG
        ? await Promise.race([
            decide(c.req),
            new Promise((resolve) => setImmediate(() => resolve(PENDING))),
          ])
        : await decide(c.req);
  } catch (error) {
    verdict = { thrown: String(error) };
  }
  return { verdict, trace };
};

/** @param {string[]} trace */
const withoutPassport = (trace) => trace.filter((t) => t !== "passport");

/** @returns {Generator<Case>} */
function* cases() {
  for (const chatDeny of [false, true])
    for (const shape of REQUEST_SHAPES)
      for (const { kind, content } of EVENTS)
        for (const pubkey of PUBKEYS)
          for (const local of [false, true])
            for (const rateLimited of [false, true])
              for (const asn of ASNS)
                for (const country of COUNTRIES) {
                  const req = {
                    ...shape,
                    event: { id: "e", pubkey, kind, tags: [], content },
                    receivedAt: 1700000000,
                    sourceInfo:
                      shape.sourceType === "Stream"
                        ? "wss://relay.example"
                        : "198.51.100.7",
                  };
                  yield { chatDeny, local, rateLimited, asn, country, req };
                }
}

/**
 * 新しい判断に期待するもの。基準と同じだが、router 経由（Stream）で基準が accept するもののうち、
 * あとから足した router の検査（一時イベント・relay-local・DM。lib/router.mjs）に当たるものは reject。
 * @param {Case} c
 * @param {any} refVerdict
 */
const expectedVerdict = (c, refVerdict) => {
  if (c.req.sourceType !== "Stream" || refVerdict?.action !== "accept") {
    return refVerdict;
  }
  const msg = routerViolation(c.req.event);
  return msg === null ? refVerdict : { action: "reject", msg };
};

test("判断・ログ・Redis の問い合わせが高速経路を入れる前と食い違わない（全組み合わせ）", async (t) => {
  t.mock.method(console, "error", () => {});
  let total = 0;
  let skipped = 0;
  for (const c of cases()) {
    const label = JSON.stringify(c);
    /** @type {Outcome[]} */
    const refs = [];
    /** @type {Outcome[]} */
    const news = [];
    for (const passport of PASSPORTS) {
      refs.push(await run(createReferencePolicy, c, passport));
      news.push(await run(createWritePolicy, c, passport));
    }
    for (let i = 0; i < PASSPORTS.length; i++) {
      const ref = refs[i];
      const cur = news[i];
      assert.deepEqual(cur.verdict, expectedVerdict(c, ref.verdict), label);
      assert.deepEqual(
        withoutPassport(cur.trace),
        withoutPassport(ref.trace),
        label,
      );
      if (cur.trace.includes("passport")) {
        assert.deepEqual(cur.trace, ref.trace, label);
      }
    }
    const asked = news.map((r) => r.trace.includes("passport"));
    assert.ok(
      asked.every((a) => a === asked[0]),
      label,
    );
    const refAsked = refs[0].trace.includes("passport");
    /** @param {Outcome} r */
    const observed = (r) =>
      JSON.stringify({ v: r.verdict, l: withoutPassport(r.trace) });
    const dependsOnPassport = refs.some(
      (r) => observed(r) !== observed(refs[0]),
    );
    assert.equal(asked[0], refAsked && dependsOnPassport, label);
    // 5. Redis が応答しないとき
    const refHang = await run(createReferencePolicy, c, HANG);
    const curHang = await run(createWritePolicy, c, HANG);
    if (refAsked) assert.equal(refHang.verdict, PENDING, label);
    else assert.deepEqual(refHang, refs[0], label);
    if (asked[0]) assert.equal(curHang.verdict, PENDING, label);
    else assert.deepEqual(curHang, news[0], label);
    total++;
    if (refAsked && !asked[0]) skipped++;
  }
  console.log(JSON.stringify({ cases: total, redisSkipped: skipped }));
  assert.ok(skipped > 0);
});
