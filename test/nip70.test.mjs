// 期待値は strfry の判定から導いたもの:
//   - src/apps/relay/RelayIngester.cpp:120-127 kind 6/16 の content に `["-"]` の文字列があれば
//     "blocked: reposts can't embed protected events"（文字列検索だけ。JSON としては読まない）
//   - src/apps/relay/RelayIngester.cpp:131-138 PackedEvent に名前 '-' のタグがあれば
//     "blocked: event marked as protected"
//   - src/events.cpp:30-50 PackedEvent に入るのは名前が 1 文字で、値（2 番目の要素、無ければ ""）が
//     UTF-8 で MAX_INDEXED_TAG_VAL_SIZE（src/constants.h、255）バイト以下のタグだけ

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  MSG_PROTECTED,
  MSG_REPOST_EMBEDS_PROTECTED,
  nip70Violation,
} from "../lib/nip70.mjs";

const event = (/** @type {object} */ fields) => ({
  id: "a".repeat(64),
  pubkey: "b".repeat(64),
  created_at: 1700000000,
  kind: 1,
  tags: [],
  content: "",
  sig: "c".repeat(128),
  ...fields,
});

/** @type {Array<[string, any, string | null]>} */
const tagCases = [
  ["値なし", [["-"]], MSG_PROTECTED],
  ["空の値", [["-", ""]], MSG_PROTECTED],
  ["値あり・3 番目以降あり", [["-", "x", "y"]], MSG_PROTECTED],
  ["ほかのタグの後", [["p", "x"], ["-"]], MSG_PROTECTED],
  ["ASCII 255 バイト", [["-", "x".repeat(255)]], MSG_PROTECTED],
  [
    "ASCII 256 バイト（PackedEvent に入らない）",
    [["-", "x".repeat(256)]],
    null,
  ],
  ["3 バイト文字 × 85 = 255 バイト", [["-", "あ".repeat(85)]], MSG_PROTECTED],
  ["3 バイト文字 × 86 = 258 バイト", [["-", "あ".repeat(86)]], null],
  ["4 バイト文字 × 63 = 252 バイト", [["-", "😀".repeat(63)]], MSG_PROTECTED],
  ["4 バイト文字 × 64 = 256 バイト", [["-", "😀".repeat(64)]], null],
  ["長すぎる値の後に短い値", [["-", "x".repeat(300)], ["-"]], MSG_PROTECTED],
  ["値が文字列でない", [["-", 1]], null],
  ["名前が 2 文字", [["-x"]], null],
  ["値が -", [["t", "-"]], null],
  ["空のタグ", [[]], null],
  ["タグが配列でない", ["-"], null],
  ["tags が null", null, null],
];

for (const [name, tags, expected] of tagCases) {
  test(`タグ: ${name}`, () => {
    assert.equal(nip70Violation(event({ tags })), expected);
  });
}

test("リポスト: content の文字列検索だけで判定する", () => {
  const embedded = JSON.stringify(event({ tags: [["-"]] }));
  assert.equal(
    nip70Violation(event({ kind: 6, content: embedded })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  assert.equal(
    nip70Violation(event({ kind: 16, content: embedded })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  // 埋め込みでなくても文字列があれば該当する
  assert.equal(
    nip70Violation(event({ kind: 6, content: 'see ["-"]' })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  // 整形された JSON（空白入り）は strfry の検索に掛からないので通す（広げない）
  const pretty = JSON.stringify(event({ tags: [["-"]] }), null, 2);
  assert.ok(!pretty.includes('["-"]'));
  assert.equal(nip70Violation(event({ kind: 6, content: pretty })), null);
  // 保護タグの値付き（["-","x"]）の埋め込みも文字列 ["-"] を含まないので通す
  const valued = JSON.stringify(event({ tags: [["-", "x"]] }));
  assert.equal(nip70Violation(event({ kind: 6, content: valued })), null);
  // リポスト以外は content を見ない
  assert.equal(nip70Violation(event({ kind: 1, content: embedded })), null);
  assert.equal(nip70Violation(event({ kind: "6", content: embedded })), null);
});

test("リポストの検査が先（strfry と同じ順序）", () => {
  assert.equal(
    nip70Violation(event({ kind: 6, content: '["-"]', tags: [["-"]] })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  assert.equal(
    nip70Violation(event({ kind: 6, content: "", tags: [["-"]] })),
    MSG_PROTECTED,
  );
});

test("イベントでないものは通す（id の無い要求の扱いは入出力側）", () => {
  for (const ev of [null, undefined, 1, "x"]) {
    assert.equal(nip70Violation(ev), null);
  }
});
