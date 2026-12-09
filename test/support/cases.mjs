// 新旧比較用の入力（1 行の文字列）を、シードから決定的に作る。

import { pubkeyAllowList, pubkeyDenyList } from "../../lib/config.mjs";

/** @param {number} seed */
export const createRandom = (seed) => {
  let a = seed >>> 0;
  /** 0 以上 1 未満（mulberry32） */
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  /** @param {number} n */
  const int = (n) => Math.floor(next() * n);
  /** @template T @param {readonly T[]} list @returns {T} */
  const pick = (list) => list[int(list.length)];
  /** @param {number} p */
  const chance = (p) => next() < p;
  /** @param {number} len */
  const hex = (len) => {
    let s = "";
    for (let i = 0; i < len; i++) s += "0123456789abcdef"[int(16)];
    return s;
  };
  return { next, int, pick, chance, hex };
};

/** @typedef {ReturnType<typeof createRandom>} Random */

export const PROBE_PUBKEY = Object.keys(pubkeyDenyList)[0];

/**
 * 応答の順序を確かめるための「同期で reject になる」要求。
 * @param {number} n
 */
export const probeLine = (n) =>
  JSON.stringify({
    type: "new",
    event: { id: `probe-${n}`, pubkey: PROBE_PUBKEY, kind: 1, tags: [] },
    receivedAt: 1700000000,
    sourceType: "IP4",
    sourceInfo: "198.51.100.200",
  });

/** @param {Random} r */
const makePools = (r) => {
  const ip4 = [
    "127.0.0.1",
    "127.255.0.9",
    "10.1.2.3",
    "192.168.1.10",
    "172.16.5.4",
    "172.31.255.255",
    "172.32.0.1",
    "253.1.2.3", // ip-cidr が fd00::/8 に含まれると判定する（既知の問題）
    "0.0.0.0",
    "255.255.255.255",
  ];
  for (let i = 0; i < 400; i++) {
    ip4.push(`${1 + r.int(223)}.${r.int(256)}.${r.int(256)}.${r.int(256)}`);
  }
  const ip6 = [
    "::1",
    "fd12:3456::1",
    "fdff::1",
    "fe80::1",
    "7f00::1", // ip-cidr が 127.0.0.0/8 に含まれると判定する（既知の問題）
    "c0a8::1",
    "0a00::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "2001:db8::1",
  ];
  for (let i = 0; i < 200; i++) {
    ip6.push(`240${r.int(10)}:${r.hex(4)}:${r.hex(4)}::${r.hex(3)}`);
  }
  const pubkeys = [];
  for (let i = 0; i < 60; i++) pubkeys.push(r.hex(64));
  return {
    ip4,
    ip6,
    invalidIp: ["not-an-ip", "", "1.2.3", "fd00::1/64"],
    urls: [
      "wss://relay-jp.nostr.wirednet.jp",
      "wss://nostr.fediverse.jp",
      "wss://r.kojira.io",
      "wss://relay.damus.io",
    ],
    pubkeys,
    hotPubkeys: [r.hex(64), r.hex(64)],
    specialPubkeys: [
      ...Object.keys(pubkeyAllowList),
      ...Object.keys(pubkeyDenyList),
      "__proto__",
      "constructor",
      "toString",
    ],
  };
};

const KINDS = [
  0, 1, 1, 1, 1, 1, 2, 3, 4, 5, 6, 6, 7, 7, 7, 8, 16, 40, 41, 42, 44, 49, 50,
  1111, 1984, 8000, 9734, 9735, 10000, 10001, 10002, 10003, 13534, 19999, 20000,
  22242, 33534, 39000, 39002, 29999, 30000, 30001, 30008, 30009, 30023, 30311,
  31990,
];

/** @param {Random} r */
const makeTags = (r) => {
  /** @type {any[][]} */
  const tags = [];
  const n = r.int(4);
  for (let i = 0; i < n; i++) {
    tags.push(
      r.pick([
        ["p", r.hex(64)],
        ["e", r.hex(64)],
        ["t", "-"],
        ["client", "x"],
        ["-x"],
        ["h", "group"],
      ]),
    );
  }
  if (r.chance(0.1)) {
    // 値の長さは strfry の上限（UTF-8 で 255 バイト）の前後も混ぜる
    const tag = r.pick([
      ["-"],
      ["-"],
      ["-", ""],
      ["-", "x"],
      ["-", "x".repeat(255)],
      ["-", "x".repeat(256)],
      ["-", "あ".repeat(85)],
      ["-", "あ".repeat(86)],
      ["-", "😀".repeat(64)],
      ["-", 1],
    ]);
    tags.splice(r.int(tags.length + 1), 0, tag);
  }
  return tags;
};

/** @param {Random} r */
const makeContent = (r) => {
  if (!r.chance(0.3)) return r.pick(["", "hello", "テスト", '["-"]は文字列']);
  const embedded = {
    id: r.hex(64),
    pubkey: r.hex(64),
    kind: 1,
    created_at: 1700000000,
    tags: makeTags(r),
    content: "x",
    sig: r.hex(128),
  };
  return r.chance(0.2)
    ? JSON.stringify(embedded, null, 1)
    : JSON.stringify(embedded);
};

/**
 * @param {number} seed
 * @param {number} count
 * @returns {string[]}
 */
export const generateCases = (seed, count) => {
  const r = createRandom(seed);
  const pools = makePools(r);
  const lines = [];
  for (let i = 0; i < count; i++) {
    // 壊れた入力（どちらもプロセスが落ちる・応答しない）
    if (r.chance(0.001)) {
      lines.push(r.pick(["{not json", "null", "5", '{"type":"new"}']));
      continue;
    }

    const sourceType = r.chance(0.003)
      ? r.pick(["Import", "Stored"]) // 実際には来ない（Stored は sourceInfo が空で GeoIP が例外）
      : r.pick(["IP4", "IP4", "IP4", "IP4", "IP6", "IP6", "Stream", "Stream"]);
    let sourceInfo;
    if (sourceType === "Stream") sourceInfo = r.pick(pools.urls);
    else if (sourceType === "Stored") sourceInfo = "";
    else if (r.chance(0.001)) sourceInfo = r.pick(pools.invalidIp);
    else if (sourceType === "IP6") sourceInfo = r.pick(pools.ip6);
    else sourceInfo = r.pick(pools.ip4);

    let pubkey;
    if (r.chance(0.12)) pubkey = r.pick(pools.hotPubkeys);
    else if (r.chance(0.03)) pubkey = r.pick(pools.specialPubkeys);
    else pubkey = r.pick(pools.pubkeys);

    /** @type {any} */
    let kind = r.pick(KINDS);
    if (r.chance(0.002)) kind = String(kind);

    const event = {
      id: r.hex(64),
      pubkey,
      created_at: 1700000000 + i,
      kind,
      tags: makeTags(r),
      content:
        kind === 6 || kind === 16 || r.chance(0.05) ? makeContent(r) : "hello",
      sig: r.hex(128),
    };
    if (r.chance(0.002)) /** @type {any} */ (event).tags = null;

    let type = "new";
    if (r.chance(0.004)) type = "lookback";
    else if (r.chance(0.002)) type = "unknown";

    lines.push(
      JSON.stringify({
        type,
        event,
        receivedAt: 1700000000 + i,
        sourceType,
        sourceInfo,
      }),
    );
  }
  return lines;
};
