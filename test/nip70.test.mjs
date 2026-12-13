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

const protectedJson = '{"tags":[["-","x"]]}';

/** 保護タグを持つイベントを、リポストで times 回包んだ content */
const nested = (/** @type {number} */ times, innermost = protectedJson) => {
  let content = innermost;
  for (let i = 0; i < times; i++) {
    content = JSON.stringify({ kind: i % 2 === 0 ? 6 : 16, content });
  }
  return content;
};

test("リポストの入れ子は 3 段まで追う", () => {
  const rejected = (/** @type {string} */ content) =>
    nip70Violation(event({ kind: 6, content }));
  // 段数は、content のイベント（1 段目）から数える
  for (const content of [nested(0), nested(1), nested(2)]) {
    assert.ok(!content.includes('["-"]'));
    assert.equal(rejected(content), MSG_REPOST_EMBEDS_PROTECTED);
  }
  assert.equal(rejected(nested(3)), null);
  // 内側のリポストが strfry の文字列検索に掛かる
  assert.equal(rejected(nested(1, 'see ["-"]')), MSG_REPOST_EMBEDS_PROTECTED);
  // 内側がリポストでなければ、その content は読まない
  assert.equal(
    rejected(JSON.stringify({ kind: 1, content: protectedJson })),
    null,
  );
  // kind が重複していれば、どれか 1 つでもリポストなら読む
  const content = JSON.stringify(protectedJson);
  assert.equal(
    rejected(`{"kind":1,"content":${content},"kind":16,"kind":1}`),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  assert.equal(rejected(`{"kind":"6","content":${content}}`), null);
});

test("リポストの入れ子: 内側の書き方を変えても事前の文字列検索で落ちない", () => {
  /** 引用符・バックスラッシュ・ハイフン・u を \u00xx で書く */
  const unicode = (/** @type {string} */ s) =>
    `"${[...s]
      .map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`)
      .join("")}"`;
  for (const body of [
    '{"tags":[["-","x"]]}',
    '{"tags":[["\\u002d"]]}',
    '{"tags":[ [ "-" ] ]}',
  ]) {
    for (const encode of [JSON.stringify, unicode]) {
      for (const content of [
        `{"kind":6,"content":${encode(body)}}`,
        `{"kind":6,"content":${encode(`{"kind":16,"content":${encode(body)}}`)}}`,
      ]) {
        assert.equal(
          nip70Violation(event({ kind: 6, content })),
          MSG_REPOST_EMBEDS_PROTECTED,
          content,
        );
      }
    }
  }
});

test("キーが重複していれば、どれか 1 つの tags に保護タグがあれば拒否", () => {
  for (const content of [
    '{"tags":[["-","x"]],"tags":[]}',
    '{"tags":[],"tags":[["-","x"]]}',
    '{"tags":[["-","x"]],"tags":null}',
    '{"\\u0074ags":[["-","x"]],"tags":[]}',
  ]) {
    assert.equal(
      nip70Violation(event({ kind: 6, content })),
      MSG_REPOST_EMBEDS_PROTECTED,
      content,
    );
  }
});

test("content のキーの重複は、最初と最後の文字列だけを調べる", () => {
  const benign = JSON.stringify('{"x":"-"}');
  const embedding = JSON.stringify(protectedJson);
  /** 2000 個の "content" のうち at 番目だけが保護イベントを埋め込むリポスト */
  const duplicated = (/** @type {number} */ at) => {
    const entries = Array.from(
      { length: 2000 },
      (_, i) => `"content":${i === at ? embedding : benign}`,
    );
    const content = `{"kind":6,${entries.join()}}`;
    assert.ok(content.length <= MAX_PARSED_REPOST_CONTENT_LENGTH);
    return event({ kind: 6, content });
  };
  assert.equal(nip70Violation(duplicated(0)), MSG_REPOST_EMBEDS_PROTECTED);
  assert.equal(nip70Violation(duplicated(1999)), MSG_REPOST_EMBEDS_PROTECTED);
  // 既知の限界: 間の値は、最初の値を読むパーサーも最後の値を読むパーサーも使わないので調べない
  assert.equal(nip70Violation(duplicated(1000)), null);
});

test("前後の Unicode の空白は除いて読む", () => {
  for (const space of ["\u00a0", "\u3000", "\u2028", "\ufeff", "\v\f"]) {
    for (const content of [
      `${space}${protectedJson}`,
      `${protectedJson}${space}`,
    ]) {
      assert.equal(
        nip70Violation(event({ kind: 6, content })),
        MSG_REPOST_EMBEDS_PROTECTED,
      );
    }
  }
  // 値の間の空白は JSON の 4 種類だけ
  assert.equal(
    nip70Violation(event({ kind: 6, content: '{"tags":\u00a0[["-","x"]]}' })),
    null,
  );
});

test("JSON として不正な content は拒否しない", () => {
  const tags = '"tags":[["-","x"]]';
  for (const content of [
    `{${tags},}`,
    `{${tags},"a":[1,]}`,
    `{${tags},"a":[,1]}`,
    `{${tags},"a":"`,
    `{${tags},"a":"\\x"}`,
    `{${tags},"a":"\\u12g4"}`,
    `{${tags},"a":"\n"}`,
    `{${tags},"a":"\u0000"}`,
    `{${tags}} x`,
    `{${tags}}}`,
    `{${tags}}{}`,
    `{${tags},'a':1}`,
    `{${tags},a:1}`,
    `{${tags},"a" 1}`,
    `{${tags},"a":}`,
    `{${tags},"a":NaN}`,
    `{${tags},"a":01}`,
    `{${tags},"a":1.}`,
    `{${tags},"a":.1}`,
    `{${tags},"a":+1}`,
    `{${tags},"a":1e}`,
    `{${tags},"a":-}`,
    `{${tags},"a":tru}`,
    `{${tags},"a":[}`,
    `{${tags},"a":{]}`,
    `{${tags}`,
    '{"tags":[["-","x"]',
    '{"tags":[["-","x"],]}',
    '{,"tags":[["-","x"]]}',
  ]) {
    assert.equal(nip70Violation(event({ kind: 6, content })), null, content);
  }
});

/** 64KB 近い、調べるのに時間のかかる content（どれも事前の文字列検索を抜ける） */
const adversarial = {
  配列の深い入れ子: `{"x":"-","a":${"[".repeat(32000)}${"]".repeat(32000)}}`,
  オブジェクトの深い入れ子: `{"x":"-","a":${'{"":'.repeat(13000)}1${"}".repeat(13000)}}`,
  大量のキー: `{"x":"-",${Array.from({ length: 6500 }, (_, i) => `"k${i}":1`).join()}}`,
  大量のタグ: `{"tags":[${'["-",1],'.repeat(8000)}["p"]]}`,
  小さいオブジェクトの列: `{"x":"-","a":[${"{},".repeat(20000)}{}]}`,
  エスケープだけの長い文字列: `{"x":"-","a":"${"\\n".repeat(32000)}"}`,
  長い文字列: `{"x":"-","a":"${"a".repeat(65000)}"}`,
  入れ子のリポスト: nested(2, `{"x":"-","a":"${"\\n".repeat(7000)}"}`),
  "大量の content": `{"kind":6,${'"content":"{\\"x\\":\\"-\\"}",'.repeat(2000)}"x":1}`,
};

for (const [name, content] of Object.entries(adversarial)) {
  test(`時間のかかる content でも拒否せず、10ms 未満で調べる（${name}）`, () => {
    assert.ok(content.length <= MAX_PARSED_REPOST_CONTENT_LENGTH);
    // strfry から届くのと同じく、JSON から読んだ文字列にする
    const repost = JSON.parse(JSON.stringify(event({ kind: 6, content })));
    // 上限は、桁の違う遅さ（長さの 2 乗の処理など）を見つけるためのもの。実際の時間は bench/nip70.mjs で計る。
    // 実行の揺れ（JIT の前・ほかのテストの負荷）を除くため、10ms を切るまで繰り返して最短を見る
    let best = Infinity;
    for (let i = 0; i < 300 && !(i >= 3 && best < 10); i++) {
      const start = performance.now();
      assert.equal(nip70Violation(repost), null);
      best = Math.min(best, performance.now() - start);
    }
    assert.ok(best < 10, `${best}ms`);
  });
}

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
