// 期待値は strfry の判定から導いたもの:
//   - src/apps/relay/RelayIngester.cpp:120-127 kind 6/16 の content に `["-"]` の文字列があれば
//     "blocked: reposts can't embed protected events"（文字列検索だけ。JSON としては読まない）
//     これはここでは意図して広げていて、content を JSON として読んだイベントが保護タグを持つ場合も拒否する
//   - src/apps/relay/RelayIngester.cpp:131-138 PackedEvent に名前 '-' のタグがあれば
//     "blocked: event marked as protected"
//   - src/events.cpp:30-50 PackedEvent に入るのは名前が 1 文字で、値（2 番目の要素、無ければ ""）が
//     UTF-8 で MAX_INDEXED_TAG_VAL_SIZE（src/constants.h、255）バイト以下のタグだけ

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  MAX_PARSED_REPOST_CONTENT_LENGTH,
  MSG_PROTECTED,
  MSG_REPOST_EMBEDS_PROTECTED,
  nip70Violation,
  repostEmbedViolation,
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

test("リポスト: content の文字列検索に掛かるものは拒否（strfry と同じ）", () => {
  const embedded = JSON.stringify(event({ tags: [["-"]] }));
  for (const kind of [6, 16]) {
    assert.equal(
      nip70Violation(event({ kind, content: embedded })),
      MSG_REPOST_EMBEDS_PROTECTED,
    );
  }
  // 埋め込みでなくても文字列があれば該当する
  assert.equal(
    nip70Violation(event({ kind: 6, content: 'see ["-"]' })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  // リポスト以外は content を見ない
  assert.equal(nip70Violation(event({ kind: 1, content: embedded })), null);
  assert.equal(nip70Violation(event({ kind: "6", content: embedded })), null);
});

const inner = event({ tags: [["-"]] });
const valued = JSON.stringify(event({ tags: [["-", "x"]] }));
const overCap = JSON.stringify(
  event({
    tags: [["-", "x"]],
    content: "a".repeat(MAX_PARSED_REPOST_CONTENT_LENGTH),
  }),
);

/** strfry の文字列検索に掛からない埋め込み @type {Array<[string, string]>} */
const missedByStringCheck = [
  ["空白入り", '{"tags":[[ "-" ]]}'],
  ["整形した JSON", JSON.stringify(inner, null, 2)],
  ["改行だけ", '{"tags":[[\n"-"\n]]}'],
  ["値付き", valued],
  ["\\u002d のエスケープ", '{"tags":[["\\u002d"]]}'],
  ["キーのエスケープ", '{"\\u0074ags":[["\\u002D"]]}'],
  [
    "保護タグが先頭でない",
    JSON.stringify(
      event({
        tags: [
          ["p", "x"],
          ["-", ""],
        ],
      }),
    ),
  ],
  [
    "埋め込んだイベントの content に引用符と括弧",
    JSON.stringify(
      event({
        content: '"}]{["',
        tags: [
          ["t", '"]'],
          ["-", "x"],
        ],
      }),
    ),
  ],
  ['"{" の前の空白・改行', ` \r\n\t${valued}`],
  ["前後の空白", `\n${valued}\n`],
];

for (const [name, content] of missedByStringCheck) {
  test(`リポスト: 文字列検索に掛からない埋め込みも拒否（${name}）`, () => {
    assert.ok(!content.includes('["-"]'));
    for (const kind of [6, 16]) {
      const repost = event({ kind, content });
      assert.equal(nip70Violation(repost), MSG_REPOST_EMBEDS_PROTECTED);
      assert.equal(repostEmbedViolation(repost), MSG_REPOST_EMBEDS_PROTECTED);
    }
    // リポスト以外は content を読まない
    for (const kind of [1, 7, 1111]) {
      assert.equal(nip70Violation(event({ kind, content })), null);
      assert.equal(repostEmbedViolation(event({ kind, content })), null);
    }
  });
}

/** @type {Array<[string, unknown]>} */
const notEmbedding = [
  ["空", ""],
  ["JSON でない", "hello"],
  ["壊れた JSON", '{"tags":[["-", "x"]]'],
  ["JSON の後に余分な文字", `${valued} x`],
  ["配列", `[${valued}]`],
  ["文字列", JSON.stringify(valued)],
  ["数", "1"],
  ["null", "null"],
  ["tags が無い", '{"content":"-"}'],
  ["tags が配列でない", '{"tags":"-"}'],
  ["タグが配列でない", '{"tags":[ "-" ]}'],
  ["名前が - でない", '{"tags":[["t", "-"]]}'],
  [
    "値が 256 バイト（PackedEvent に入らない）",
    JSON.stringify(event({ tags: [["-", "x".repeat(256)]] })),
  ],
  ["入れ子の tags だけが保護タグを持つ", `{"tags":[],"e":${valued}}`],
  ["上限より長い", overCap],
  ["content が文字列でない", { tags: [["-"]] }],
];

for (const [name, content] of notEmbedding) {
  test(`リポスト: 埋め込みとみなさない（${name}）`, () => {
    for (const kind of [6, 16]) {
      assert.equal(nip70Violation(event({ kind, content })), null);
    }
  });
}

test("リポスト: content の長さが上限ちょうどまでは JSON として読む", () => {
  const content = valued.padStart(MAX_PARSED_REPOST_CONTENT_LENGTH);
  assert.equal(
    nip70Violation(event({ kind: 6, content })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  assert.equal(
    nip70Violation(event({ kind: 6, content: ` ${content}` })),
    null,
  );
});

test("上限より長くても文字列検索に掛かれば拒否", () => {
  const content = '["-"]'.padStart(MAX_PARSED_REPOST_CONTENT_LENGTH + 1);
  assert.equal(
    nip70Violation(event({ kind: 6, content })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
});

test("repostEmbedViolation はリポスト自体の保護タグを見ない", () => {
  assert.equal(repostEmbedViolation(event({ kind: 6, tags: [["-"]] })), null);
  assert.equal(repostEmbedViolation(event({ tags: [["-"]] })), null);
  for (const ev of [null, undefined, 1, "x"]) {
    assert.equal(repostEmbedViolation(ev), null);
  }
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
