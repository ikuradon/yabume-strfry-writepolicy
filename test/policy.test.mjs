import assert from "node:assert/strict";
import { test } from "node:test";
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
  const calls = {
    passport: 0,
    asn: 0,
    country: 0,
    logs: /** @type {string[]} */ ([]),
  };
  const decide = createWritePolicy({
    chatDeny,
    isRateLimited: async () => rateLimited,
    isLocalIp: (ip) => ip.startsWith("10."),
    isPassportHolder: async () => {
      calls.passport++;
      return passport;
    },
    lookupAsn: (ip, deferred) => {
      calls.asn++;
      if (ip === "bad") throw new Error("invalid ip");
      if (ip === UNKNOWN_IP) {
        deferred.push(() => calls.logs.push(`asn ${ip}`));
        return undefined;
      }
      return { autonomousSystemNumber: ip === AWS_IP ? 16509 : 2516 };
    },
    lookupCountry: (ip, deferred) => {
      calls.country++;
      if (ip === UNKNOWN_IP) {
        deferred.push(() => calls.logs.push(`country ${ip}`));
        return undefined;
      }
      return { country: { isoCode: ip === JP_IP ? "JP" : "US" } };
    },
  });
  return { decide, calls };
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

test("日本からの普通の投稿は Redis を引かずに accept", async () => {
  const { decide, calls } = setup();
  assert.deepEqual(await decide(req({})), { action: "accept" });
  assert.equal(calls.passport, 0);
  assert.equal(calls.country, 1);
});

test("kind の許可リストは国を引かずに accept", async () => {
  const { decide, calls } = setup();
  assert.deepEqual(await decide(req({ kind: 7 }, US_IP)), { action: "accept" });
  assert.deepEqual(await decide(req({ kind: 22242 }, US_IP)), {
    action: "accept",
  });
  assert.equal(calls.country, 0);
  assert.equal(calls.passport, 0);
});

test("拒否になるときだけパスポートを確かめ、持っていれば accept", async () => {
  const off = setup();
  assert.deepEqual(await off.decide(req({}, US_IP)), {
    action: "reject",
    msg: "blocked: Country US not allowed",
  });
  assert.deepEqual(await off.decide(req({}, AWS_IP)), {
    action: "reject",
    msg: "blocked: ASN 16509 not allowed",
  });
  assert.equal(off.calls.passport, 2);
  const on = setup({ passport: true });
  assert.deepEqual(await on.decide(req({}, US_IP)), { action: "accept" });
  assert.deepEqual(await on.decide(req({}, AWS_IP)), { action: "accept" });
});

test("GeoIP の失敗ログはパスポートを持たないときだけ出す（旧実装と同じ）", async () => {
  const off = setup();
  assert.deepEqual(await off.decide(req({}, UNKNOWN_IP)), {
    action: "reject",
    msg: "blocked: Country unknown not allowed",
  });
  assert.deepEqual(off.calls.logs, [
    `asn ${UNKNOWN_IP}`,
    `country ${UNKNOWN_IP}`,
  ]);
  const on = setup({ passport: true });
  assert.deepEqual(await on.decide(req({ kind: 7 }, UNKNOWN_IP)), {
    action: "accept",
  });
  assert.deepEqual(on.calls.logs, []);
  const off2 = setup();
  assert.deepEqual(await off2.decide(req({ kind: 7 }, UNKNOWN_IP)), {
    action: "accept",
  });
  assert.deepEqual(off2.calls.logs, [`asn ${UNKNOWN_IP}`]);
});

test("GeoIP の例外はパスポートを持たないときだけ投げる", async () => {
  await assert.rejects(setup().decide(req({}, "bad")), /invalid ip/);
  assert.deepEqual(await setup({ passport: true }).decide(req({}, "bad")), {
    action: "accept",
  });
});

test("ローカル・許可リストの pubkey・rate limit・拒否リスト", async () => {
  const { decide, calls } = setup();
  assert.deepEqual(await decide(req({}, "10.0.0.1")), { action: "accept" });
  const me = "b707d6be7fd9cc9e1aee83e81c3994156cfcf74ded5b09111930fdeeeb5a0c20";
  assert.deepEqual(await decide(req({ pubkey: me }, US_IP)), {
    action: "accept",
  });
  assert.equal(calls.passport, 0);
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
  const { decide, calls } = setup();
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
  assert.equal(calls.asn + calls.passport, 0);
});

test("直接の書き込み（IP4/IP6）の保護イベントは strfry 本体の検査に任せる", async () => {
  const { decide } = setup();
  assert.deepEqual(await decide(req({ tags: [["-"]] })), { action: "accept" });
});

test("lookback と想定外の type には応答しない", async () => {
  const { decide } = setup();
  assert.equal(await decide(req({}, JP_IP, { type: "lookback" })), null);
  assert.equal(await decide(req({}, JP_IP, { type: "other" })), null);
});
