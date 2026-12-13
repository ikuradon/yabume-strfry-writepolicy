// lib/event-scan.mjs のスキャナを、JSON.parse と突き合わせる（乱数はシードから決定的に作る）。

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  includesDashTag,
  mayNameDash,
  scanEventJson,
} from "../lib/event-scan.mjs";
import { embedsProtectedEvent, hasProtectedTag } from "../lib/nip70.mjs";
import { createRandom } from "./support/cases.mjs";

const r = createRandom(20261213);

const space = () =>
  r.chance(0.8) ? "" : r.pick([" ", "\n", "\t", "\r", "  \n "]);

/**
 * 文字列を、ランダムにエスケープして JSON の文字列にする。対になっていないサロゲートは半分を \u で、
 * 半分を生のまま書く（リポストの content は JSON から読んだ文字列なので、生のまま入りうる）。
 */
const string = (
  /** @type {string} */ s,
  escapeRate = r.pick([0, 0, 0.3, 1]),
) => {
  let out = '"';
  for (const c of s) {
    const code = /** @type {number} */ (c.codePointAt(0));
    if (
      r.chance(escapeRate) ||
      (code >= 0xd800 && code <= 0xdfff && r.chance(0.5))
    ) {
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
    "\ude00",
    "x\ud83d",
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

/** JSON.parse を使う基準: content の文字列を解いた後のイベントが保護タグを持つか（入れ子は追わない） */
const expectedProtected = (/** @type {string} */ text) =>
  hasProtectedTag(JSON.parse(text).tags);

test("生のサロゲートと \\u で書いた片割れが隣り合う値は、JSON.parse と同じ長さで数える（255 バイトの前後）", () => {
  const HIGH = 0xd83d;
  const LOW = 0xde00;
  const hex = (/** @type {number} */ u) => `\\u${u.toString(16)}`;
  /** 生か \u かを選んで書いた片割れ */
  const halves = [
    [String.fromCharCode(HIGH), hex(HIGH)],
    [String.fromCharCode(LOW), hex(LOW)],
  ];
  let cases = 0;
  let protectedCount = 0;
  for (let k = 240; k <= 262; k++) {
    // 上位→下位（対になる）と下位→上位（対にならない）、それぞれ生・\u の 4 通り
    for (const [a, b] of [
      [0, 1],
      [1, 0],
    ]) {
      for (const rawA of [true, false]) {
        for (const rawB of [true, false]) {
          for (const padding of ["x", "é", "あ"]) {
            const pad = padding.repeat(
              Math.ceil(k / Buffer.byteLength(padding)),
            );
            const first = halves[a][rawA ? 0 : 1];
            const second = halves[b][rawB ? 0 : 1];
            for (const tagText of [
              `${pad}${first}${second}`,
              `${first}${second}${pad}`,
              `${pad.slice(0, pad.length >> 1)}${first}${second}${pad.slice(pad.length >> 1)}`,
            ]) {
              // ほかの位置に生の片割れがあるもの・無いもの（バッファの書き方が変わる）
              for (const extra of ["", `,"y":"${String.fromCharCode(LOW)}"`]) {
                const text = `{"tags":[["-","${tagText}"]]${extra}}`;
                const expected = expectedProtected(text);
                const scanned = scanEventJson(text);
                assert.equal(
                  scanned?.protectedTag,
                  expected,
                  JSON.stringify(text),
                );
                cases++;
                if (expected) protectedCount++;
              }
            }
          }
        }
      }
    }
  }
  assert.ok(
    protectedCount > 100 && protectedCount < cases - 100,
    `${protectedCount}/${cases}`,
  );
});

test("生のサロゲートを含むリポストの content は、元の文字列に解く", () => {
  const units = [
    "\ud83d",
    "\ude00",
    "\\ud83d",
    "\\ude00",
    "a",
    "\\\\",
    "\\n",
    "😀",
  ];
  for (let n = 0; n < 3000; n++) {
    let body = "";
    for (let m = r.int(6); m >= 0; m--) body += r.pick(units);
    const text = `{"kind":6,"content":"${body}"}`;
    const expected = JSON.parse(text).content;
    assert.deepEqual(
      scanEventJson(text)?.reposted,
      [expected],
      JSON.stringify(text),
    );
  }
  // 1 段目の content の中の生の上位サロゲートと、エスケープした下位サロゲートが、2 段目で対になる
  const pad = "x".repeat(251);
  const inner = `{\\"tags\\":[[\\"-\\",\\"${pad}\ud83d\\\\ude00\\"]]}`;
  const content = `{"kind":6,"content":"${inner}"}`;
  const reposted = JSON.parse(content).content;
  assert.equal(expectedProtected(reposted), true);
  assert.equal(embedsProtectedEvent(content), true);
});

test("kind の数値は Number と同じく 6 と 16 を見分ける", () => {
  const numbers = [
    "6",
    "16",
    "6.0",
    "60e-1",
    "0.6e1",
    "0.06E+2",
    "1.6e1",
    "160e-1",
    "16.000",
    "600000000000000e-14",
    "6.00000000000000000001",
    "5.99999999999999999999",
    "5.999999999999999",
    "6.000000000000001",
    "6e0",
    "6e-0",
    "6e00000000000000000",
    "6e1",
    "1e1",
    "0",
    "-6",
    "-0",
    "-16",
    "61",
    "106",
    "6e-400",
    "6e400",
    "0.000000000000000000006e21",
    "0.6e1",
    "0.0000016e7",
    "0e1",
    "0.0",
    "15.9999999999999999",
    "16.0000000000000001",
  ];
  // 6 と 16 に丸められる範囲の端（端を含む）と、そのすぐ外側。書き方（指数・先頭や末尾の 0）も変える
  for (const bound of [
    "5.999999999999999555910790149937383830547332763671875",
    "6.000000000000000444089209850062616169452667236328125",
    "15.99999999999999911182158029987476766109466552734375",
    "16.0000000000000017763568394002504646778106689453125",
  ]) {
    const last = Number(bound.at(-1));
    for (const decimal of [
      bound,
      `${bound}0000`,
      `${bound}0001`,
      `${bound.slice(0, -1)}${last - 1}9999`,
      `${bound.slice(0, -1)}${last - 1}`,
    ]) {
      const [int, frac] = decimal.split(".");
      numbers.push(decimal, `0.${int}${frac}e${int.length}`);
      numbers.push(
        `${int}${frac}e-${frac.length}`,
        `0.000${int}${frac}E+${int.length + 3}`,
      );
    }
  }
  for (let n = 0; n < 5000; n++) {
    let s = r.pick(["", "0", "1", "5", "6", "16", "1.6", "0.6", "60"]);
    s += r
      .pick(["", ".0", ".00", ".5", "000"])
      .replace(/^\./, s.includes(".") ? "" : ".");
    if (r.chance(0.5))
      s += `e${r.pick(["", "+", "-"])}${r.pick(["0", "1", "01", "2", "15", "16", "400"])}`;
    if (/^\d/.test(s) && !/^0\d/.test(s)) numbers.push(s);
  }
  let tested = 0;
  for (const literal of numbers) {
    const text = `{"kind":${literal},"content":"a"}`;
    const parsed = parse(text);
    if (parsed === null) continue;
    tested++;
    const kind = parsed.value.kind;
    assert.deepEqual(
      scanEventJson(text)?.reposted,
      kind === 6 || kind === 16 ? ["a"] : [],
      text,
    );
  }
  assert.ok(tested > 1000, `${tested}`);
});

test("文字列の検索は includes と同じ", () => {
  const pieces = [
    "[",
    '"',
    "-",
    "]",
    "\\",
    "u",
    "0",
    "x",
    "あ",
    '["-"]',
    '"-',
    "\\u00",
  ];
  // 長いもの（- や \ が 16 個を超える）は、組み込みの indexOf ではなく走査で調べる。その両方の結果を数える
  const scanned = { tag: [0, 0], name: [0, 0] };
  for (let n = 0; n < 50000; n++) {
    const set = pieces.filter(() => r.chance(0.5));
    if (set.length === 0) continue;
    let s = "";
    for (let m = r.int(r.pick([12, 300])); m > 0; m--) s += r.pick(set);
    const hasTag = s.includes('["-"]');
    const hasName = s.includes('"-') || s.includes("\\u00");
    assert.equal(includesDashTag(s), hasTag, s);
    assert.equal(mayNameDash(s), hasName, s);
    const many = (/** @type {string} */ c) => s.split(c).length > 17;
    if (many("-")) scanned.tag[Number(hasTag)]++;
    if (many("-") || many("\\")) scanned.name[Number(hasName)]++;
  }
  for (const counts of Object.values(scanned)) {
    assert.ok(Math.min(...counts) > 500, JSON.stringify(scanned));
  }
});

test("入れ子のリポストを走査する長さは、全段の合計で上限まで", () => {
  const inner = '{"tags":[["-","x"]]}';
  const wrap = (/** @type {string} */ content, padding = 0) =>
    JSON.stringify({ kind: 6, content, x: "-".repeat(padding) });
  // 合計が上限に収まれば 3 段目まで調べる
  assert.equal(embedsProtectedEvent(wrap(wrap(inner))), true);
  assert.equal(embedsProtectedEvent(wrap(inner, 30000)), true);
  // 1 段目と 2 段目の合計が上限を超えると、2 段目は strfry と同じ文字列検索だけ
  assert.equal(embedsProtectedEvent(wrap(wrap(inner, 33000))), false);
  const padded = (/** @type {string} */ tags) =>
    `{"tags":${tags},"x":"${"-".repeat(33000)}"}`;
  assert.equal(embedsProtectedEvent(wrap(padded('[["-","x"]]'))), false);
  assert.equal(embedsProtectedEvent(wrap(padded('[["-"]]'))), true);
  // 1 段目だけなら上限まで読む
  assert.equal(embedsProtectedEvent(padded('[["-","x"]]')), true);
});
