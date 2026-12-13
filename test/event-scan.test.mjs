// lib/event-scan.mjs のスキャナを、JSON.parse と突き合わせる（乱数はシードから決定的に作る）。

import assert from "node:assert/strict";
import { test } from "node:test";
import { scanEventJson } from "../lib/event-scan.mjs";
import { embedsProtectedEvent, hasProtectedTag } from "../lib/nip70.mjs";
import { createRandom } from "./support/cases.mjs";

const r = createRandom(20261213);

const space = () =>
  r.chance(0.8) ? "" : r.pick([" ", "\n", "\t", "\r", "  \n "]);

/**
 * 文字列を、ランダムにエスケープして JSON の文字列にする。対になっていないサロゲートは \u で書く
 * （strfry から届く UTF-8 には、生では現れない）。
 */
const string = (
  /** @type {string} */ s,
  escapeRate = r.pick([0, 0, 0.3, 1]),
) => {
  let out = '"';
  for (const c of s) {
    const code = /** @type {number} */ (c.codePointAt(0));
    if (r.chance(escapeRate) || (code >= 0xd800 && code <= 0xdfff)) {
      for (let i = 0; i < c.length; i++) {
        const hex = c.charCodeAt(i).toString(16).padStart(4, "0");
        out += `\\u${r.chance(0.5) ? hex : hex.toUpperCase()}`;
      }
    } else if (c === '"' || c === "\\") out += `\\${c}`;
    else if (c === "/" && r.chance(0.5)) out += "\\/";
    else if (code < 0x20) out += JSON.stringify(c).slice(1, -1);
    else out += c;
  }
  return `${out}"`;
};

const word = () =>
  r.pick([
    "",
    "-",
    "-x",
    "--",
    "p",
    "tags",
    "kind",
    "content",
    "あ",
    "😀",
    "\ud800",
    '"-"',
    '["-"]',
    "\\",
    "/\b\f\n\r\t",
    "x".repeat(r.pick([23, 24, 25, 26, 60])),
    `${"y".repeat(30)}"${"z".repeat(30)}`,
  ]);

/** タグの値。strfry の上限（UTF-8 で 255 バイト）の前後 */
const tagValue = () =>
  r.pick([
    word(),
    "x".repeat(r.pick([85, 86, 254, 255, 256, 1600])),
    "あ".repeat(r.pick([84, 85, 86])),
    "é".repeat(r.pick([127, 128])),
    "😀".repeat(r.pick([63, 64])),
  ]);

const number = () =>
  r.pick(["0", "-0", "1", "6", "16", "-12.5", "6.0", "1e3", "1E+3", "2.5e-7"]);

/** @returns {string} */
const value = (depth = 0) => {
  const n = r.int(depth > 3 ? 3 : 5);
  if (n === 0) return string(word());
  if (n === 1) return number();
  if (n === 2) return r.pick(["true", "false", "null"]);
  if (n === 3) return array(() => value(depth + 1));
  return object(
    Array.from({ length: r.int(3) }, () => [word(), value(depth + 1)]),
  );
};

/** @param {() => string} item */
const array = (item, n = r.int(4)) =>
  `[${space()}${Array.from({ length: n }, () => `${space()}${item()}${space()}`).join(",")}]`;

/** @param {Array<[string, string]>} entries キーの重複は先のものを残して除く */
const object = (entries) => {
  const unique = [...new Map(entries)];
  return `{${space()}${unique
    .map(
      ([k, v]) => `${space()}${string(k)}${space()}:${space()}${v}${space()}`,
    )
    .join(",")}}`;
};

const tag = () => {
  if (r.chance(0.2)) return value();
  const items = [r.chance(0.5) ? string("-") : string(word())];
  if (r.chance(0.7)) {
    items.push(r.chance(0.8) ? string(tagValue()) : value());
    while (r.chance(0.2)) items.push(value());
  }
  return array(() => /** @type {string} */ (items.shift()), items.length);
};

const eventJson = () => {
  /** @type {Array<[string, string]>} */
  const entries = [];
  if (r.chance(0.9)) {
    entries.push(["tags", r.chance(0.9) ? array(tag) : value()]);
  }
  for (const key of ["id", "kind", "content", "x"]) {
    if (r.chance(0.5)) entries.push([key, value()]);
  }
  // キーの順序を入れ替える
  entries.sort(() => r.next() - 0.5);
  return object(entries);
};

/** 1〜3 か所を書き換えて、壊れた JSON を作る（サロゲートの対は割らない） */
const mutate = (/** @type {string} */ text) => {
  const out = [...text];
  for (let n = 1 + r.int(3); n > 0; n--) {
    const at = 1 + r.int(out.length);
    const insert = r.pick([..."{}[],:\"\\0123456789.eE+-utfn x'\n\u0001"]);
    out.splice(at, r.pick([0, 1]), ...r.pick([[insert], []]));
  }
  return out.join("");
};

/** @param {string} text */
const parse = (text) => {
  try {
    return { value: JSON.parse(text) };
  } catch {
    return null;
  }
};

test("スキャナの結果は JSON.parse と同じ（正しい JSON）", () => {
  let protectedCount = 0;
  for (let i = 0; i < 20000; i++) {
    const text = eventJson();
    const expected = hasProtectedTag(JSON.parse(text).tags);
    const scanned = scanEventJson(text);
    assert.ok(scanned !== null, text);
    assert.equal(scanned.protectedTag, expected, text);
    if (expected) protectedCount++;
  }
  assert.ok(
    protectedCount > 2000 && protectedCount < 18000,
    `${protectedCount}`,
  );
});

test("壊した JSON: JSON.parse が読めないものは null（例外は出さない）", () => {
  let invalid = 0;
  for (let i = 0; i < 40000; i++) {
    const text = mutate(eventJson());
    if (!text.startsWith("{")) continue;
    const parsed = parse(text);
    const scanned = scanEventJson(text);
    assert.equal(scanned !== null, parsed !== null, JSON.stringify(text));
    if (parsed === null) invalid++;
  }
  assert.ok(invalid > 10000, `${invalid}`);
});

test("ルートが kind 6 / 16 のときだけ content の文字列を返す", () => {
  for (const [text, reposted] of /** @type {Array<[string, string[]]>} */ ([
    ['{"kind":6,"content":"a"}', ["a"]],
    ['{"content":"a\\nb","kind":16}', ["a\nb"]],
    ['{"kind":1.6e1,"content":"a","content":"b"}', ["a", "b"]],
    // 重複は最初と最後の文字列だけ
    ['{"kind":6,"content":"a","content":"b","content":"c"}', ["a", "c"]],
    ['{"kind":6,"content":1,"content":"b","content":null}', ["b"]],
    ['{"kind":1,"content":"a"}', []],
    ['{"kind":"6","content":"a"}', []],
    ['{"x":{"kind":6},"content":"a"}', []],
    ['{"kind":6,"content":["a"],"x":{"content":"b"}}', []],
  ])) {
    assert.deepEqual(scanEventJson(text)?.reposted, reposted, text);
  }
});

test("入れ子のリポストは、どうエスケープしても 3 段まで見つける", () => {
  for (let i = 0; i < 3000; i++) {
    const name = string("-");
    let content = `{"tags":[[${name},${string("v")}]]}`;
    for (let n = r.int(3); n > 0; n--) {
      content = `{"kind":6,${string("content")}:${string(content)}}`;
    }
    if (content.length > 65536) continue;
    assert.equal(embedsProtectedEvent(content), true, content);
  }
});
