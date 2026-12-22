// 消去のジョブを、strfry の代わりの小さい店（メモリ）で動かす。本物の strfry との通しは harness/vanish/。

import assert from "node:assert/strict";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createStrfry } from "../lib/strfry-cli.mjs";
import { DEFAULTS, parseConfig, runLoop, runPass } from "../lib/vanish-job.mjs";
import { parseRecord } from "../lib/vanish.mjs";

const T = 1_700_000_000;
const RELAY = "wss://relay.example.com";
let serial = 0;
const hex = (/** @type {number} */ n) => n.toString(16).padStart(64, "0");
const key = (/** @type {number} */ n) => hex(0xaaaa0000 + n);
/** @param {string} pubkey @param {object} [fields] */
const ev = (pubkey, fields = {}) => ({
  id: hex(++serial),
  pubkey,
  kind: 1,
  created_at: T - 100,
  tags: [],
  content: "SECRET",
  sig: "",
  ...fields,
});
/** @param {string} pubkey @param {number} [at] @param {string} [relay] */
const ask = (pubkey, at = T, relay = "ALL_RELAYS") =>
  ev(pubkey, { kind: 62, created_at: at, tags: [["relay", relay]] });

/** @typedef {ReturnType<typeof ev>} Event */

/**
 * @param {import("node:test").TestContext} t
 * @param {Event[]} events
 */
const setup = (t, events) => {
  const dir = mkdtempSync(join(tmpdir(), "vanish-job-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const clock = { ms: T * 1000 };
  const store = new Map(events.map((e) => [e.id, e]));
  /** @type {object[]} */
  const lines = [];
  /** @type {string[]} 起きた順 */
  const order = [];
  const state = { quiet: false, onSleep: () => {} };
  /** @param {any} f @param {any} e */
  const matches = (f, e) =>
    (!f.authors || f.authors.includes(e.pubkey)) &&
    (!f.kinds || f.kinds.includes(e.kind)) &&
    (!f.since || e.created_at >= f.since) &&
    (!f.until || e.created_at <= f.until) &&
    (!f["#p"] ||
      e.tags.some(
        (/** @type {any} */ tag) => tag[0] === "p" && f["#p"].includes(tag[1]),
      ));
  /** @type {import("../lib/strfry-cli.mjs").Strfry} */
  const strfry = {
    scan: async (filter, onEvent) => {
      const filters = [filter].flat();
      // 新しい書き込みが続いているリレー
      if (!state.quiet) {
        const e = ev(key(99), { created_at: Math.floor(clock.ms / 1000) });
        store.set(e.id, e);
      }
      for (const e of [...store.values()]) {
        if (filters.some((f) => matches(f, e))) onEvent(structuredClone(e));
      }
    },
    deleteIds: async (ids) => {
      order.push(`delete ${ids.length}`);
      for (const id of ids) store.delete(id);
    },
  };
  /**
   * @param {Partial<import("../lib/vanish-job.mjs").Config>} config
   * @param {boolean} [offline]
   */
  const pass = (config, offline = false) =>
    runPass(
      {
        ...DEFAULTS,
        mode: "apply",
        relay_urls: [RELAY],
        ...config,
      },
      {
        dir,
        strfry,
        offline,
        now: () => clock.ms,
        log: (line) => lines.push(line),
        sleep: async (ms) => {
          order.push(`sleep ${ms}`);
          clock.ms += ms;
          state.onSleep();
        },
      },
    );
  const record = () =>
    parseRecord(readFileSync(join(dir, "record.json"), "utf8"));
  return {
    dir,
    clock,
    store,
    lines,
    order,
    state,
    pass,
    record,
    strfry,
  };
};

test("dry_run は件数だけを返し、何も書かず、何も消さない", async (t) => {
  const events = [
    ask(key(1)),
    ask(key(2), T, "wss://Relay.example.com:443/"),
    ask(key(3), T, "wss://x.example"),
    ev(key(1)),
    ev(key(1), { kind: 5 }),
    ev(key(1), { created_at: T + 1 }),
    ev(key(2)),
    ev(key(3)),
  ];
  const { dir, store, pass, order } = setup(t, events);
  const report = await pass({ mode: "dry_run" });
  assert.deepEqual(
    {
      all: report.requests_all_relays,
      relay: report.requests_relay,
      other: report.requests_other,
      authors: report.authors,
      withEvents: report.authors_with_events,
      events: report.events,
      largest: report.largest_author_events,
      deleted: report.deleted,
    },
    {
      all: 1,
      relay: 1,
      other: 1,
      authors: 2,
      withEvents: 2,
      events: 3,
      largest: 2,
      deleted: 0,
    },
  );
  assert.ok(!existsSync(join(dir, "record.json")));
  assert.ok(events.every((e) => store.has(e.id)));
  assert.deepEqual(order, []);
  assert.doesNotMatch(JSON.stringify(report), /[0-9a-f]{16}|SECRET/);
});

test("refuse は記録だけを書く", async (t) => {
  const post = ev(key(1));
  const request = ask(key(1));
  const { store, pass, record, order } = setup(t, [request, post]);
  const report = await pass({ mode: "refuse" });
  assert.equal(report.events, 1);
  assert.deepEqual(record().authors.get(key(1)), {
    until: T,
    request: request.id,
  });
  assert.ok(store.has(post.id));
  assert.deepEqual(order, []);
});

test("apply は記録を書いてから待ち、要求より後のもの・要求・他人のものを残して消す", async (t) => {
  const gone = [ev(key(1), { created_at: T }), ev(key(1), { kind: 5 })];
  const kept = [
    ask(key(1)),
    ask(key(1), T - 50, "wss://x.example"),
    ev(key(1), { created_at: T + 1 }),
    ev(key(2)),
    ev(key(2), { kind: 1059, tags: [["p", key(1)]] }),
  ];
  const { store, pass, order, state, dir, lines } = setup(t, [
    ...gone,
    ...kept,
  ]);
  let recordedFirst = false;
  state.onSleep = () => {
    recordedFirst ||=
      existsSync(join(dir, "record.json")) && store.has(gone[0].id);
  };
  const report = await pass({});
  assert.ok(recordedFirst);
  assert.match(order[0], /^sleep /);
  assert.equal(order.at(-1), "delete 2");
  assert.equal(report.deleted, 2);
  assert.ok(gone.every((e) => !store.has(e.id)));
  assert.ok(kept.every((e) => store.has(e.id)));
  assert.doesNotMatch(JSON.stringify([report, lines]), /[0-9a-f]{16}|SECRET/);
  // 2 回目は何も消さない
  assert.equal((await pass({})).deleted, 0);
});

test("記録は残り続け、後から入ったものも次の回で消える", async (t) => {
  const request = ask(key(1));
  const { store, pass, record } = setup(t, [request]);
  await pass({});
  store.delete(request.id); // 期限切れや kind 5 で要求が無くなった
  const late = ev(key(1)); // プラグインを通らない strfry import など
  store.set(late.id, late);
  assert.equal((await pass({})).deleted, 1);
  assert.equal(record().authors.get(key(1))?.until, T);
});

test("1 人が何度も要求したら、いちばん新しい時刻を使う", async (t) => {
  const { pass, record, store } = setup(t, [
    ask(key(1), T),
    ask(key(1), T - 500),
  ]);
  await pass({});
  assert.equal(record().authors.get(key(1))?.until, T);
  const again = ask(key(1), T + 10);
  store.set(again.id, again);
  await pass({});
  assert.deepEqual(record().authors.get(key(1)), {
    until: T + 10,
    request: again.id,
  });
});

test("15 分より先の日付の要求は、時刻が来てから従う", async (t) => {
  const { pass, clock } = setup(t, [ask(key(1), T + 901), ev(key(1))]);
  const report = await pass({ mode: "refuse" });
  assert.equal(report.requests_future, 1);
  assert.equal(report.authors, 0);
  clock.ms += 1000;
  assert.equal((await pass({ mode: "refuse" })).authors, 1);
});

test("守る公開鍵の要求には従わず、記録からも外す", async (t) => {
  const { pass, record, store } = setup(t, [ask(key(1)), ev(key(1))]);
  await pass({ mode: "refuse" });
  assert.equal(record().authors.size, 1);
  const report = await pass({ protected_pubkeys: [key(1)] });
  assert.equal(report.requests_protected, 1);
  assert.equal(report.deleted, 0);
  assert.equal(record().authors.size, 0);
  assert.equal(
    [...store.values()].filter((e) => e.kind === 1 && e.pubkey === key(1))
      .length,
    1,
  );
});

test("1 人の上限を超えたら、その人の分だけ、確認されるまで消さない（拒否は始まる）", async (t) => {
  const many = Array.from({ length: 5 }, () => ev(key(1)));
  const { pass, dir, store, record } = setup(t, [
    ask(key(1)),
    ...many,
    ask(key(2)),
    ev(key(2)),
  ]);
  const limits = { max_events_per_author: 4 };
  const report = await pass(limits);
  assert.equal(report.deleted, 1);
  assert.equal(report.authors_held, 1);
  assert.equal(report.events_held, 5);
  assert.ok(record().authors.has(key(1)));
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "held.json"), "utf8")), [
    { pubkey: key(1), until: T, events: 5 },
  ]);
  // 前の要求への確認は、新しい要求には効かない
  assert.equal(
    (await pass({ ...limits, confirmed: { [key(1)]: T - 1 } })).deleted,
    0,
  );
  assert.equal(
    (await pass({ ...limits, confirmed: { [key(1)]: T } })).deleted,
    5,
  );
  assert.ok(!existsSync(join(dir, "held.json")));
  assert.ok(many.every((e) => !store.has(e.id)));
});

test("合計の上限を超えたら、誰の分も消さない。確認済みの人は数えない", async (t) => {
  const { pass } = setup(t, [
    ...[1, 2, 3].flatMap((n) => [ask(key(n)), ev(key(n))]),
  ]);
  const report = await pass({ max_events_per_pass: 2 });
  assert.equal(report.pass_held, true);
  assert.equal(report.deleted, 0);
  assert.equal(
    (await pass({ max_events_per_pass: 2, confirmed: { [key(1)]: T } }))
      .deleted,
    3,
  );
});

test("少しずつ消し、間に休む", async (t) => {
  const { pass, order } = setup(t, [
    ask(key(1)),
    ...Array.from({ length: 5 }, () => ev(key(1))),
  ]);
  await pass({ batch_events: 2, pause_ms: 700, settle_seconds: 0 });
  assert.deepEqual(
    order.filter((s) => s.startsWith("delete") || s === "sleep 700"),
    ["delete 2", "sleep 700", "delete 2", "sleep 700", "delete 1"],
  );
});

test("消すものより後に入ったイベントが無ければ、その回は消さない（番号の使い回しを避ける）", async (t) => {
  const { pass, state } = setup(t, [ask(key(1)), ev(key(1))]);
  state.quiet = true;
  const report = await pass({});
  assert.equal(report.waiting_for_newer_event, true);
  assert.equal(report.deleted, 0);
  state.quiet = false;
  assert.equal((await pass({})).deleted, 1);
});

test("offline なら、リレーに書き込みが無くても、休まずに全部消す", async (t) => {
  const { pass, state, order } = setup(t, [
    ask(key(1)),
    ...Array.from({ length: 3 }, () => ev(key(1))),
  ]);
  state.quiet = true;
  const report = await pass({ batch_events: 1, settle_seconds: 0 }, true);
  assert.equal(report.deleted, 3);
  // 記録のファイルの時刻は偽の時計と合わないので、0 ミリ秒の待ちが入ることがある
  assert.deepEqual(
    order.filter((s) => s !== "sleep 0"),
    ["delete 1", "delete 1", "delete 1"],
  );
});

test("ギフトラップは設定したときだけ消す", async (t) => {
  const wrap = ev(key(2), { kind: 1059, tags: [["p", key(1)]] });
  const later = ev(key(2), {
    kind: 1059,
    created_at: T + 1,
    tags: [["p", key(1)]],
  });
  const dm = ev(key(2), { kind: 4, tags: [["p", key(1)]] });
  const { pass, store, record } = setup(t, [ask(key(1)), wrap, later, dm]);
  assert.equal((await pass({})).events, 0);
  const report = await pass({ gift_wraps: true });
  assert.equal(report.gift_wraps, 1);
  assert.equal(report.deleted, 1);
  assert.ok(!store.has(wrap.id) && store.has(later.id) && store.has(dm.id));
  assert.equal(record().giftWraps, true);
});

test("記録が壊れていたら、1 つ前の記録と要求から作り直す", async (t) => {
  const first = ask(key(1));
  const { pass, dir, store, record, lines } = setup(t, [first]);
  await pass({ mode: "refuse" });
  const second = ask(key(2));
  store.set(second.id, second);
  await pass({ mode: "refuse" });
  store.delete(first.id);
  writeFileSync(join(dir, "record.json"), "{");
  await pass({ mode: "refuse" });
  assert.deepEqual([...record().authors.keys()], [key(1), key(2)]);
  assert.ok(existsSync(join(dir, "record.json.bad")));
  assert.deepEqual(lines.at(-2), {
    vanish: "record_unreadable",
    recovered: true,
  });
});

test("設定は、知らない項目や形の違う値を断る", () => {
  assert.deepEqual(parseConfig("{}"), DEFAULTS);
  for (const bad of [
    "",
    "[]",
    '{"mode":"on"}',
    '{"mode":"apply"}',
    '{"relay_url":"wss://relay.example.com"}',
    '{"relay_urls":["relay.example.com"]}',
    '{"batch_events":0}',
    '{"batch_events":1001}',
    '{"max_events_per_author":-1}',
    '{"protected_pubkeys":["npub1"]}',
    '{"confirmed":{"x":1}}',
    '{"gift_wraps":1}',
  ]) {
    assert.throws(() => parseConfig(bad), /^Error: config: /, bad);
  }
});

test("繰り返しは、設定が無くても壊れていても動き続け、直れば従う", async (t) => {
  const { dir, strfry } = setup(t, [ask(key(1)), ev(key(1))]);
  const stop = new AbortController();
  /** @type {any[]} */
  const lines = [];
  let turn = 0;
  const path = join(dir, "config.json");
  await runLoop({
    dir,
    strfry,
    signal: stop.signal,
    now: () => T * 1000,
    log: (line) => lines.push(line),
    sleep: async () => {
      turn++;
      if (turn === 2) writeFileSync(path, "{}");
      if (turn === 3) writeFileSync(path, "{");
      if (turn === 4) {
        writeFileSync(
          path,
          JSON.stringify({ mode: "refuse", relay_urls: [RELAY] }),
        );
      }
      if (turn === 5) stop.abort();
    },
  });
  assert.deepEqual(
    lines.map((l) => l.error ?? l.mode ?? l.vanish),
    ["ENOENT", "off", "config: not JSON", "recorded", "refuse"],
  );
});

test("strfry のコマンドが失敗したら例外にし、公開鍵や id をログに出さない", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "strfry-cli-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const bin = join(dir, "strfry");
  const script = (/** @type {string} */ body) => {
    writeFileSync(bin, `#!/bin/sh\n${body}\n`);
    chmodSync(bin, 0o755);
    return createStrfry({ bin, args: [] });
  };
  /** @type {any[]} */
  const got = [];
  await script(`echo '{"id":"1"}'; printf '%s' "$2" >&2`).scan({}, (e) =>
    got.push(e),
  );
  assert.deepEqual(got, [{ id: "1" }]);
  await assert.rejects(
    script(`echo '{"id":"1"}'; echo "bad ${key(1)}" >&2; exit 3`).scan(
      {},
      () => {},
    ),
    /^Error: strfry scan: exit 3: bad <hex>$/,
  );
  await assert.rejects(
    script(`echo '{"id":"1"'`).scan({}, () => {}),
    /unreadable output/,
  );
  await assert.rejects(
    createStrfry({ bin: join(dir, "none") }).deleteIds(["1"]),
    /^Error: strfry delete: ENOENT$/,
  );
});
