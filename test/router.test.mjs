// router で写さないイベントの判定（lib/router.mjs）。送信（nip70.mjs）と受信（app.mjs の Stream）の
// 両方がこの判定を使う。入口ごとの確認は nip70-entry.test.mjs と policy.test.mjs。

import assert from "node:assert/strict";
import { test } from "node:test";
import { MSG_PROTECTED, MSG_REPOST_EMBEDS_PROTECTED } from "../lib/nip70.mjs";
import {
  MSG_DIRECT_MESSAGE,
  MSG_EPHEMERAL,
  MSG_NIP29_GROUP,
  MSG_NIP43_MEMBERSHIP,
  routerViolation,
} from "../lib/router.mjs";

const ev = (/** @type {object} */ fields = {}) => ({
  id: "e".repeat(64),
  pubkey: "b".repeat(64),
  created_at: 1700000000,
  kind: 1,
  tags: [],
  content: "",
  ...fields,
});

/** @type {Array<[string, object, string | null]>} 説明・イベント・期待する msg（null は写す） */
const TABLE = [
  // 写すもの
  ["kind 1", {}, null],
  ["kind 0", { kind: 0 }, null],
  ["kind 3", { kind: 3 }, null],
  ["kind 7", { kind: 7 }, null],
  ["kind 10002（NIP-65）", { kind: 10002 }, null],
  ["kind 19999（一時イベントの直前）", { kind: 19999 }, null],
  ["kind 30000（一時イベントの直後）", { kind: 30000 }, null],
  ["kind 30023", { kind: 30023 }, null],
  ["kind 38999（NIP-29 の直前）", { kind: 38999 }, null],
  ["kind 39010（NIP-29 の直後）", { kind: 39010 }, null],
  ["kind 7999・8002", { kind: 7999 }, null],
  ["kind 13533・13535", { kind: 13535 }, null],
  ["H タグ（大文字）", { tags: [["H", "x"]] }, null],
  ["hh タグ", { tags: [["hh", "x"]] }, null],
  ["値が h の別のタグ", { tags: [["t", "h"]] }, null],
  ["kind 3・5（DM の前後）", { kind: 5 }, null],
  ["kind 1058・1060（ギフトラップの前後）", { kind: 1060 }, null],
  ["kind 14（NIP-17 の DM の中身。単独では写す）", { kind: 14 }, null],
  ["kind 13（NIP-59 の seal。単独では写す）", { kind: 13 }, null],
  ["kind 10050（NIP-17 の DM 用のリレー）", { kind: 10050 }, null],
  // NIP-62 の消去の要求は写す（docs/router.md）
  ["消去の要求 kind 62", { kind: 62, tags: [["relay", "wss://x"]] }, null],
  [
    "消去の要求 kind 62（ALL_RELAYS）",
    { kind: 62, tags: [["relay", "ALL_RELAYS"]] },
    null,
  ],
  // DM
  ["DM kind 4", { kind: 4, tags: [["p", "a".repeat(64)]] }, MSG_DIRECT_MESSAGE],
  [
    "ギフトラップ kind 1059",
    { kind: 1059, tags: [["p", "a".repeat(64)]] },
    MSG_DIRECT_MESSAGE,
  ],
  ['文字列の kind "4" は当たらない', { kind: "4" }, null],
  [
    "DM の - タグ付きは NIP-70 の msg",
    { kind: 4, tags: [["-"]] },
    MSG_PROTECTED,
  ],
  [
    "DM の h タグ付きは NIP-29 の msg",
    { kind: 1059, tags: [["h", "g"]] },
    MSG_NIP29_GROUP,
  ],
  // NIP-70（今まで通り）
  ["NIP-70 保護イベント", { tags: [["-"]] }, MSG_PROTECTED],
  [
    "NIP-70 を埋め込んだリポスト",
    { kind: 6, content: '{"tags":[["-"]]}' },
    MSG_REPOST_EMBEDS_PROTECTED,
  ],
  [
    "NIP-70 を整形して埋め込んだリポスト",
    { kind: 16, content: '{\n  "tags": [\n    ["-", "x"]\n  ]\n}' },
    MSG_REPOST_EMBEDS_PROTECTED,
  ],
  [
    "NIP-70 は一時イベントより先",
    { kind: 20001, tags: [["-"]] },
    MSG_PROTECTED,
  ],
  // 一時イベント（NIP-01）
  ["kind 20000", { kind: 20000 }, MSG_EPHEMERAL],
  ["kind 20001", { kind: 20001 }, MSG_EPHEMERAL],
  ["kind 22242（NIP-42 AUTH）", { kind: 22242 }, MSG_EPHEMERAL],
  ["kind 23194（NIP-47）", { kind: 23194 }, MSG_EPHEMERAL],
  ["kind 24133（NIP-46）", { kind: 24133 }, MSG_EPHEMERAL],
  ["kind 28934（NIP-43 参加の要求）", { kind: 28934 }, MSG_EPHEMERAL],
  ["kind 29999", { kind: 29999 }, MSG_EPHEMERAL],
  [
    "一時イベントは h タグより先",
    { kind: 20001, tags: [["h", "g"]] },
    MSG_EPHEMERAL,
  ],
  // NIP-29
  ["h タグ付きの kind 1", { tags: [["h", "group"]] }, MSG_NIP29_GROUP],
  ["h タグ（値なし）", { tags: [["h"]] }, MSG_NIP29_GROUP],
  [
    "h タグ（ほかのタグの後）",
    {
      tags: [
        ["p", "x"],
        ["h", "g"],
      ],
    },
    MSG_NIP29_GROUP,
  ],
  [
    "kind 9（グループのチャット）",
    { kind: 9, tags: [["h", "g"]] },
    MSG_NIP29_GROUP,
  ],
  [
    "kind 9000（モデレーション）",
    { kind: 9000, tags: [["h", "g"]] },
    MSG_NIP29_GROUP,
  ],
  [
    "kind 9021（参加の要求）",
    { kind: 9021, tags: [["h", "g"]] },
    MSG_NIP29_GROUP,
  ],
  [
    "kind 39000（グループのメタデータ）",
    { kind: 39000, tags: [["d", "g"]] },
    MSG_NIP29_GROUP,
  ],
  ["kind 39003（役割）", { kind: 39003 }, MSG_NIP29_GROUP],
  ["kind 39009", { kind: 39009 }, MSG_NIP29_GROUP],
  // NIP-43
  ["kind 13534（参加者の一覧）", { kind: 13534 }, MSG_NIP43_MEMBERSHIP],
  [
    "kind 33534（役割の定義）",
    { kind: 33534, tags: [["d", "admin"]] },
    MSG_NIP43_MEMBERSHIP,
  ],
  ["kind 10010（参加者が署名する。写す）", { kind: 10010 }, null],
  ["kind 33533・33535", { kind: 33535 }, null],
  ["kind 8000（参加者の追加）", { kind: 8000 }, MSG_NIP43_MEMBERSHIP],
  ["kind 8001（参加者の削除）", { kind: 8001 }, MSG_NIP43_MEMBERSHIP],
  [
    "NIP-43 の - タグ付きは NIP-70 の msg",
    { kind: 13534, tags: [["-"]] },
    MSG_PROTECTED,
  ],
];

test("router で写さないイベントの判定表", () => {
  for (const [label, fields, msg] of TABLE) {
    assert.equal(routerViolation(ev(fields)), msg, label);
  }
});

test("壊れたイベントでも例外を出さない", () => {
  for (const event of [
    null,
    undefined,
    5,
    "x",
    {},
    { kind: "20001" },
    { tags: null },
    { tags: "h" },
    { tags: [null, 5, "h", []] },
  ]) {
    assert.doesNotThrow(() => routerViolation(event));
  }
  assert.equal(routerViolation({ tags: [null, ["h", "g"]] }), MSG_NIP29_GROUP);
});
