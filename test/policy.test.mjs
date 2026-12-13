import assert from "node:assert/strict";
import { test } from "node:test";
import { createPassportChecker } from "../lib/passport.mjs";
import { createWritePolicy } from "../lib/policy.mjs";

const JP_IP = "203.0.113.1";
const US_IP = "198.51.100.1";
const AWS_IP = "192.0.2.1";
const UNKNOWN_IP = "192.0.2.99";

/** @param {{ passport?: boolean, chatDeny?: boolean, rateLimited?: boolean }} [opts] */
const setup = ({
  passport = false,
  chatDeny = false,
  rateLimited = false,
} = {}) => {
  /** @type {string[]} */
  const order = [];
  const decide = createWritePolicy({
    chatDeny,
    isRateLimited: async () => {
      order.push("rate");
      return rateLimited;
    },
    isLocalIp: (ip) => {
      order.push("local");
      return ip.startsWith("10.");
    },
    isPassportHolder: async () => {
      order.push("passport");
      return passport;
    },
    lookupAsn: (ip) => {
      order.push("asn");
      if (ip === "bad") throw new Error("invalid ip");
      if (ip === UNKNOWN_IP) return undefined;
      return { autonomousSystemNumber: ip === AWS_IP ? 16509 : 2516 };
    },
    lookupCountry: (ip) => {
      order.push("country");
      if (ip === UNKNOWN_IP) return undefined;
      return { country: { isoCode: ip === JP_IP ? "JP" : "US" } };
    },
    peekAsn: (ip) => {
      order.push("peekAsn");
      if (ip === "bad") throw new Error("invalid ip");
      if (ip === UNKNOWN_IP) return undefined;
      return { autonomousSystemNumber: ip === AWS_IP ? 16509 : 2516 };
    },
    peekCountry: (ip) => {
      order.push("peekCountry");
      if (ip === UNKNOWN_IP) return undefined;
      return { country: { isoCode: ip === JP_IP ? "JP" : "US" } };
    },
  });
  return { decide, order };
};

const req = (/** @type {object} */ event, sourceInfo = JP_IP, extra = {}) => ({
  type: "new",
  event: {
    id: "1",
    pubkey: "p".repeat(64),
    kind: 1,
    tags: [],
    content: "",
    ...event,
  },
  receivedAt: 1700000000,
  sourceType: "IP4",
  sourceInfo,
  ...extra,
});

test("結果がパスポートで変わるときは、旧実装と同じ順（rate limit → ローカル → パスポート → ASN → 国）で判断する", async () => {
  const { decide, order } = setup();
  assert.deepEqual(await decide(req({}, US_IP)), {
    action: "reject",
    msg: "blocked: Country US not allowed",
  });
  assert.deepEqual(order, [
    "rate",
    "local",
    "peekAsn",
    "peekCountry",
    "passport",
    "asn",
    "country",
  ]);
});

test("パスポートが無くても accept になるとき（国内・許可リストの pubkey）は Redis に問い合わせない", async () => {
  const me = "b707d6be7fd9cc9e1aee83e81c3994156cfcf74ded5b09111930fdeeeb5a0c20";
  const { decide, order } = setup();
  assert.deepEqual(await decide(req({ pubkey: me }, US_IP)), {
    action: "accept",
  });
  assert.deepEqual(order, ["rate", "local"]);
  order.length = 0;
  assert.deepEqual(await decide(req({})), { action: "accept" });
  assert.deepEqual(order, ["rate", "local", "peekAsn", "peekCountry"]);
});

test("パスポートを持てば ASN・国を見ずに accept、持たなければ拒否", async () => {
  const on = setup({ passport: true });
  assert.deepEqual(await on.decide(req({}, AWS_IP)), { action: "accept" });
  assert.deepEqual(await on.decide(req({}, "bad")), { action: "accept" });
  assert.ok(!on.order.includes("asn"));
  const off = setup();
  assert.deepEqual(await off.decide(req({}, US_IP)), {
    action: "reject",
    msg: "blocked: Country US not allowed",
  });
  assert.deepEqual(await off.decide(req({}, AWS_IP)), {
    action: "reject",
    msg: "blocked: ASN 16509 not allowed",
  });
  assert.deepEqual(await off.decide(req({}, UNKNOWN_IP)), {
    action: "reject",
    msg: "blocked: Country unknown not allowed",
  });
  await assert.rejects(off.decide(req({}, "bad")), /invalid ip/);
});

test("kind の許可リストと一時イベントは国もパスポートも見ずに accept", async () => {
  const { decide, order } = setup();
  assert.deepEqual(await decide(req({ kind: 7 }, US_IP)), { action: "accept" });
  assert.deepEqual(await decide(req({ kind: 22242 }, US_IP)), {
    action: "accept",
  });
  assert.ok(!order.includes("country") && !order.includes("peekCountry"));
  assert.ok(!order.includes("passport"));
});

test("ASN で拒否される IP や GeoIP で見つからない IP からの一時イベントは、パスポートを問い合わせる", async () => {
  const { decide, order } = setup();
  assert.deepEqual(await decide(req({ kind: 22242 }, AWS_IP)), {
    action: "reject",
    msg: "blocked: ASN 16509 not allowed",
  });
  assert.deepEqual(order, ["rate", "local", "peekAsn", "passport", "asn"]);
  order.length = 0;
  assert.deepEqual(await decide(req({ kind: 22242 }, UNKNOWN_IP)), {
    action: "accept",
  });
  assert.deepEqual(order, ["rate", "local", "peekAsn", "passport", "asn"]);
});

test("結果がパスポートで変わるとき、Redis が応答しなければ応答も返さない（旧実装と同じく strfry の期限切れで reject になる）", async () => {
  const asn = () => ({ autonomousSystemNumber: 2516 });
  const country = () => ({ country: { isoCode: "US" } });
  const decide = createWritePolicy({
    chatDeny: false,
    isRateLimited: async () => false,
    isLocalIp: () => false,
    isPassportHolder: createPassportChecker({
      get: () => new Promise(() => {}),
    }),
    lookupAsn: asn,
    lookupCountry: country,
    peekAsn: asn,
    peekCountry: country,
  });
  /** @param {object} event */
  const race = (event) =>
    Promise.race([
      decide(req(event, US_IP)),
      new Promise((resolve) => setTimeout(() => resolve("pending"), 50)),
    ]);
  assert.equal(await race({ kind: 1 }), "pending");
  // 結果がパスポートによらないなら Redis を待たない
  assert.deepEqual(await race({ kind: 7 }), { action: "accept" });
});

test("パスポートの期限は問い合わせの前の時刻と比べる（境界のちょうど今は期限内）", async (t) => {
  let now = 1700000000000;
  t.mock.method(Date, "now", () => now);
  const RealDate = Date;
  t.mock.property(
    globalThis,
    "Date",
    /** @type {DateConstructor} */ (
      /** @type {unknown} */ (
        class extends RealDate {
          /** @param {any[]} args */
          constructor(...args) {
            // @ts-ignore
            super(...(args.length ? args : [now]));
          }
        }
      )
    ),
  );
  /** @param {(at: number) => string | null} value */
  const checker = (value) =>
    createPassportChecker({
      get: async () => {
        const v = value(now);
        now += 10; // 問い合わせに 10ms かかる
        return v;
      },
    });
  assert.equal(await checker((at) => String(at))("p"), true);
  assert.equal(await checker((at) => String(at - 1))("p"), undefined);
  assert.equal(await checker((at) => String(at + 5))("p"), true);
  assert.equal(await checker(() => null)("p"), undefined);
  const errors = createPassportChecker({
    get: async () => {
      throw new Error("down");
    },
  });
  t.mock.method(console, "error", () => {});
  assert.equal(await errors("p"), false);
});

test("ローカル・rate limit・拒否リスト", async () => {
  const { decide } = setup();
  assert.deepEqual(await decide(req({}, "10.0.0.1")), { action: "accept" });
  const deny =
    "f1ea91eeab7988ed00e3253d5d50c66837433995348d7d97f968a0ceb81e0929";
  assert.deepEqual(await decide(req({ pubkey: deny }, "10.0.0.1")), {
    action: "reject",
    msg: `blocked: pubkey ${deny} not allowed`,
  });
  const limited = setup({ rateLimited: true });
  assert.deepEqual(await limited.decide(req({}, "10.0.0.1")), {
    action: "reject",
    msg: `blocked: pubkey ${"p".repeat(64)} is rate limited. Please slow down.`,
  });
});

test("CHAT=deny は DM・チャンネルの kind を拒否（router 経由も）", async () => {
  const { decide } = setup({ chatDeny: true });
  for (const kind of [4, 40, 42, 49]) {
    assert.deepEqual(
      await decide(req({ kind }, "wss://x", { sourceType: "Stream" })),
      {
        action: "reject",
        msg: "blocked: Event not allowed",
      },
    );
  }
  assert.deepEqual(await decide(req({ kind: 50 }, "10.0.0.1")), {
    action: "accept",
  });
});

test("router 経由（Stream）は NIP-70 だけを見る", async () => {
  const { decide, order } = setup();
  const stream = (/** @type {object} */ event) =>
    req(event, "wss://relay.example", { sourceType: "Stream" });
  assert.deepEqual(await decide(stream({})), { action: "accept" });
  assert.deepEqual(await decide(stream({ tags: [["-"]] })), {
    action: "reject",
    msg: "blocked: event marked as protected",
  });
  assert.deepEqual(
    await decide(stream({ kind: 16, content: '{"tags":[["-"]]}' })),
    {
      action: "reject",
      msg: "blocked: reposts can't embed protected events",
    },
  );
  assert.deepEqual(order, []);
});

test("router 経由（Stream）では一時イベント・relay-local のイベント・DM を受け取らない（GeoIP・Redis は見ない）", async () => {
  const { decide, order } = setup();
  const stream = (/** @type {object} */ event) =>
    req(event, "wss://relay.example", { sourceType: "Stream" });
  const EPHEMERAL = "blocked: ephemeral events are not routed";
  const NIP29 = "blocked: NIP-29 group events are not routed";
  const NIP43 = "blocked: NIP-43 relay membership events are not routed";
  const DM = "blocked: direct messages are not routed";
  for (const [event, msg] of /** @type {Array<[object, string]>} */ ([
    [{ kind: 20001 }, EPHEMERAL],
    [{ kind: 22242 }, EPHEMERAL],
    [{ kind: 24133 }, EPHEMERAL],
    [{ kind: 9, tags: [["h", "g"]] }, NIP29],
    [{ kind: 1, tags: [["h", "g"]] }, NIP29],
    [{ kind: 39001 }, NIP29],
    [{ kind: 8000 }, NIP43],
    [{ kind: 13534 }, NIP43],
    [{ kind: 33534 }, NIP43],
    [{ kind: 4 }, DM],
    [{ kind: 1059 }, DM],
  ])) {
    assert.deepEqual(await decide(stream(event)), { action: "reject", msg });
  }
  // NIP-62 の消去の要求は受け取る
  assert.deepEqual(await decide(stream({ kind: 62 })), { action: "accept" });
  assert.deepEqual(order, []);
  // 直接の書き込み（IP4）の一時イベントは今まで通り受け付ける
  assert.deepEqual(await decide(req({ kind: 20001 }, US_IP)), {
    action: "accept",
  });
  assert.deepEqual(await decide(req({ kind: 9, tags: [["h", "g"]] })), {
    action: "accept",
  });
  // 直接の書き込みの DM は今まで通り受け付ける
  for (const kind of [4, 1059]) {
    assert.deepEqual(await decide(req({ kind })), { action: "accept" });
  }
});

test("直接の書き込み（IP4/IP6）の保護イベントは strfry 本体の検査に任せる", async () => {
  const { decide } = setup();
  assert.deepEqual(await decide(req({ tags: [["-"]] })), { action: "accept" });
});

test("Stream 以外（IP4 / IP6 / Sync）でも保護イベントを埋め込んだリポストは拒否（rate limit の後、Redis・GeoIP より前）", async () => {
  const { decide, order } = setup();
  const msg = "blocked: reposts can't embed protected events";
  const inner = { kind: 1, tags: [["-", "x"]], content: "" };
  for (const content of [
    JSON.stringify(inner),
    JSON.stringify(inner, null, 2),
    '{"tags":[[ "-" ]]}',
    '{"tags":[["\\u002d"]]}',
    '{"tags":[["-"]]}',
  ]) {
    for (const kind of [6, 16]) {
      for (const [sourceType, sourceInfo] of [
        ["IP4", US_IP],
        ["IP4", "10.0.0.1"],
        ["IP6", "2001:db8::1"],
        ["Sync", "wss://relay.example"],
      ]) {
        order.length = 0;
        assert.deepEqual(
          await decide(req({ kind, content }, sourceInfo, { sourceType })),
          { action: "reject", msg },
        );
        // rate limit を 1 回だけ引き、ローカル IP の判定・Redis・GeoIP には進まない
        assert.deepEqual(order, ["rate"]);
      }
    }
  }
});

test("rate limit に掛かる pubkey は、リポストを調べる前に rate limit の msg で拒否する", async () => {
  const { decide, order } = setup({ rateLimited: true });
  let read = false;
  const request = req({ kind: 6 });
  Object.defineProperty(request.event, "content", {
    get: () => {
      read = true;
      return '{"tags": [["-"]]}';
    },
  });
  assert.deepEqual(await decide(request), {
    action: "reject",
    msg: `blocked: pubkey ${"p".repeat(64)} is rate limited. Please slow down.`,
  });
  assert.equal(read, false);
  assert.deepEqual(order, ["rate"]);
});

test("直接の書き込みのリポスト自体の - タグと、保護イベントを埋め込まないリポストは今まで通り", async () => {
  const { decide } = setup();
  for (const event of [
    { kind: 6, tags: [["-"]] },
    { kind: 6, content: '{"tags": []}' },
    { kind: 1, content: '{"tags": [["-"]]}' },
  ]) {
    assert.deepEqual(await decide(req(event)), { action: "accept" });
  }
});

test("lookback には応答せず、想定外の type は reject", async (t) => {
  t.mock.method(console, "error", () => {});
  const { decide } = setup();
  assert.equal(await decide(req({}, JP_IP, { type: "lookback" })), null);
  assert.deepEqual(await decide(req({}, JP_IP, { type: "other" })), {
    action: "reject",
    msg: "error: unexpected request type",
  });
});
