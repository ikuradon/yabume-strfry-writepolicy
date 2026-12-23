import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pubkeyDenyList } from "../lib/config.mjs";
import { createWritePolicy } from "../lib/policy.mjs";
import {
  MSG_VANISHED,
  MSG_VANISHED_RECIPIENT,
  MSG_VANISH_UNDO,
  createVanishCheck,
  parseRecord,
  relayUrlKey,
  renderRecord,
  vanishReach,
} from "../lib/vanish.mjs";

const GONE = "a".repeat(64);
const OTHER = "b".repeat(64);
const REQUEST = "c".repeat(64);

/** @param {Partial<import("../lib/vanish.mjs").VanishRecord>} [fields] */
const record = (fields = {}) =>
  renderRecord({
    authors: new Map([
      [GONE, { until: 1000, request: REQUEST, relay: "ALL_RELAYS" }],
    ]),
    giftWraps: false,
    openRequests: null,
    ...fields,
  });

/** @param {import("node:test").TestContext} t */
const setup = (t) => {
  const dir = mkdtempSync(join(tmpdir(), "vanish-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const path = join(dir, "record.json");
  const clock = { now: 0 };
  /** @type {string[]} */
  const log = [];
  const check = createVanishCheck({
    path,
    now: () => clock.now,
    log: (line) => log.push(line),
  });
  return { path, clock, log, check };
};

const ev = (/** @type {object} */ fields = {}) => ({
  id: "1",
  pubkey: GONE,
  kind: 1,
  created_at: 1000,
  tags: [],
  content: "",
  ...fields,
});

test("リレーの URL の比べ方は検索（Argus）と同じ", () => {
  // Argus の crates/argus-obs/tests/observability.rs と同じ例
  for (const same of [
    "wss://relay.example.com",
    "wss://relay.example.com/",
    "ws://relay.example.com:80",
    " WSS://Relay.Example.COM:443/ ",
    "wss://relay.example.com./?x=1#y",
    "ws://relay.example.com:443",
    "\u0085wss://relay.example.com\u3000",
  ]) {
    assert.equal(relayUrlKey(same), "relay.example.com", same);
  }
  for (const other of [
    "wss://relay.example.com:4848",
    "wss://relay.example.com/inbox",
    "wss://example.com",
    "wss://relay.example.com.example.org",
  ]) {
    assert.notEqual(relayUrlKey(other), "relay.example.com", other);
    assert.notEqual(relayUrlKey(other), null, other);
  }
  for (const none of [
    "",
    "ALL_RELAYS",
    "relay.example.com",
    "https://relay.example.com",
    "\ufeffwss://relay.example.com",
  ]) {
    assert.equal(relayUrlKey(none), null, none);
  }
});

test("要求が名指しするもの", () => {
  const keys = new Set(["relay.example.com"]);
  const reach = (/** @type {any} */ tags) => vanishReach({ tags }, keys);
  assert.equal(
    reach([
      ["relay", "wss://x.example"],
      ["relay", "ALL_RELAYS"],
    ]),
    "ALL_RELAYS",
  );
  assert.equal(
    reach([["relay", "wss://Relay.example.com/"]]),
    "relay.example.com",
  );
  assert.equal(reach([["relay", "all_relays"]]), null);
  assert.equal(reach([["r", "ALL_RELAYS"]]), null);
  assert.equal(reach([["relay"], ["relay", 1], null, "relay"]), null);
  assert.equal(reach([]), null);
  assert.equal(reach(undefined), null);
});

test("記録が無ければ何もしない", (t) => {
  const { check, log } = setup(t);
  assert.equal(check.violation(ev()), null);
  assert.equal(check.opensRequest(ev({ kind: 62 })), false);
  assert.deepEqual(log, []);
});

test("記録にある人の、要求の時刻までのイベントを拒否する", (t) => {
  const { check, path } = setup(t);
  writeFileSync(path, record());
  assert.equal(check.violation(ev()), MSG_VANISHED);
  assert.equal(check.violation(ev({ created_at: 1 })), MSG_VANISHED);
  assert.equal(check.violation(ev({ kind: 5 })), MSG_VANISHED);
  assert.equal(
    check.violation(ev({ pubkey: "0x" + "A".repeat(64) })),
    MSG_VANISHED,
    "strfry が受け付ける 16 進の書き方",
  );
  assert.equal(check.violation(ev({ created_at: 1001 })), null);
  assert.equal(check.violation(ev({ pubkey: OTHER })), null);
  assert.equal(check.violation(ev({ kind: 62 })), null, "要求そのもの");
  assert.equal(check.violation(null), null);
  assert.equal(check.violation({ id: "1" }), null);
});

test("要求への kind 5 は拒否し、ほかの kind 5 は通す", (t) => {
  const { check, path } = setup(t);
  writeFileSync(path, record());
  const del = (/** @type {string} */ id, pubkey = GONE) =>
    check.violation(
      ev({ kind: 5, created_at: 2000, pubkey, tags: [["e", id]] }),
    );
  assert.equal(del(REQUEST), MSG_VANISH_UNDO);
  assert.equal(del("d".repeat(64)), null);
  assert.equal(del(REQUEST, OTHER), null, "他人の kind 5 はもともと効かない");
});

test("消えた人あてのギフトラップは、設定したときだけ拒否する", (t) => {
  const { check, path, clock } = setup(t);
  const wrap = (created_at = 1000) =>
    check.violation(
      ev({ kind: 1059, pubkey: OTHER, created_at, tags: [["p", GONE]] }),
    );
  writeFileSync(path, record());
  assert.equal(wrap(), null);
  clock.now += 1000;
  writeFileSync(path, record({ giftWraps: true }));
  assert.equal(wrap(), MSG_VANISHED_RECIPIENT);
  assert.equal(wrap(1001), null);
  assert.equal(
    check.violation(ev({ kind: 4, pubkey: OTHER, tags: [["p", GONE]] })),
    null,
    "他人の書いた kind 4",
  );
});

test("記録の変化は 1 秒で効き、読めなくなったら最後の記録を使い続ける", (t) => {
  const { check, path, clock, log } = setup(t);
  assert.equal(check.violation(ev()), null);
  writeFileSync(path, record());
  clock.now += 999;
  assert.equal(check.violation(ev()), null);
  clock.now += 1;
  assert.equal(check.violation(ev()), MSG_VANISHED);
  writeFileSync(path, '{"version":1,"authors":{"' + GONE);
  for (let i = 0; i < 5; i++) {
    clock.now += 1000;
    assert.equal(check.violation(ev()), MSG_VANISHED);
  }
  rmSync(path);
  clock.now += 60_000;
  assert.equal(check.violation(ev()), MSG_VANISHED);
  assert.deepEqual(log, [
    "vanish record loaded: authors=1",
    "vanish record unreadable (not JSON): keeping the last one, authors=1",
    "vanish record unreadable (missing): keeping the last one, authors=1",
  ]);
  // 直れば読み直す
  writeFileSync(path, record({ authors: new Map() }));
  clock.now += 1000;
  assert.equal(check.violation(ev()), null);
});

test("一度も読めていなければ誰も拒否せず、公開鍵を出さずにログに残す", (t) => {
  const { check, path, log } = setup(t);
  writeFileSync(path, record().replace('"until": 1000', '"until": "x"'));
  assert.equal(check.violation(ev()), null);
  assert.deepEqual(log, [
    "vanish record unreadable (invalid author entry): nobody is refused",
  ]);
});

test("記録の書き方と読み方は対になる", () => {
  const text = record({ giftWraps: true, openRequests: new Set(["b", "a"]) });
  const parsed = parseRecord(text);
  assert.deepEqual(parsed.authors.get(GONE), {
    until: 1000,
    request: REQUEST,
    relay: "ALL_RELAYS",
  });
  assert.equal(renderRecord(parsed), text);
  for (const bad of ["null", "[]", '{"version":2}', '{"version":1}']) {
    assert.throws(() => parseRecord(bad), bad);
  }
});

/** @param {import("../lib/vanish.mjs").VanishCheck} vanish */
const policy = (vanish, rateLimited = false) =>
  createWritePolicy({
    chatDeny: false,
    isRateLimited: async () => rateLimited,
    isLocalIp: (ip) => ip.startsWith("10."),
    isPassportHolder: async () => false,
    lookupAsn: () => ({ autonomousSystemNumber: 16509 }), // 拒否リストの ASN
    lookupCountry: () => ({ country: { isoCode: "US" } }),
    peekAsn: () => ({ autonomousSystemNumber: 16509 }),
    peekCountry: () => ({ country: { isoCode: "US" } }),
    vanish,
  });

/** @param {object} event @param {string} [sourceType] @param {string} [sourceInfo] */
const req = (event, sourceType = "IP4", sourceInfo = "192.0.2.1") => ({
  type: "new",
  event,
  receivedAt: 1,
  sourceType,
  sourceInfo,
});

test("policy: どの経路の書き込みも拒否し、要求は今まで通りに扱う", async (t) => {
  const { check, path } = setup(t);
  writeFileSync(path, record());
  const decide = policy(check);
  for (const [type, info] of [
    ["IP4", "10.0.0.1"],
    ["IP6", "2001:db8::1"],
    ["Stream", "wss://relay.example.com"],
    ["Sync", "wss://relay.example.com"],
  ]) {
    assert.deepEqual(await decide(req(ev(), type, info)), {
      action: "reject",
      msg: MSG_VANISHED,
    });
  }
  const request = ev({ kind: 62, tags: [["relay", "ALL_RELAYS"]] });
  assert.equal(
    (await decide(req(request, "Stream", "wss://relay.example.com")))?.action,
    "accept",
  );
  assert.equal(
    (await decide(req(request)))?.msg,
    "blocked: ASN 16509 not allowed",
  );
});

test("policy: accept_requests_from_anywhere なら、このリレーへの要求をどこからでも受け付ける", async (t) => {
  const { check, path } = setup(t);
  writeFileSync(path, record({ openRequests: new Set(["relay.example.com"]) }));
  const [denied] = Object.keys(pubkeyDenyList);
  const to = (/** @type {string} */ url, kind = 62) =>
    req(ev({ kind, pubkey: denied, tags: [["relay", url]] }));
  const decide = policy(check);
  assert.equal((await decide(to("ALL_RELAYS")))?.action, "accept");
  assert.equal((await decide(to("wss://relay.example.com")))?.action, "accept");
  assert.equal((await decide(to("wss://x.example")))?.action, "reject");
  assert.equal((await decide(to("ALL_RELAYS", 1)))?.action, "reject");
  const limited = policy(check, true);
  assert.match((await limited(to("ALL_RELAYS")))?.msg ?? "", /rate limited/);
});
