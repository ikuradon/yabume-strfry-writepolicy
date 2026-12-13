// リポストの content に埋め込まれたイベントを調べる JSON のスキャナ。依存なし。
//
// JSON.parse は使わずに 1 回の走査で調べる。JSON.parse は値をすべてオブジェクトにするので、深い入れ子や
// 大量のキーを持つ 64KB の content で数 ms かかる。ここでは文法を確かめながら読み、値は必要なもの
// （ルートの "tags"・"kind"・"content" と、タグの名前と値）だけを取り出す。再帰はしないので、深い入れ子でも
// スタックは溢れない。
//
// content は使い回すバッファに UTF-8 で 1 回書き出してから、バイト列を読む。文字列のまま charCodeAt で
// 読むと、内部表現（1 バイト・2 バイト・部分文字列など）の違う入力が混ざったときに数倍遅くなる。
// JSON の構造の文字は ASCII なので、バイト列で読んでも文法は変わらない（対になっていないサロゲートは
// U+FFFD になるが、保護タグの判定には影響しない）。
//
// 受け付ける文法は JSON.parse と同じ（test/event-scan.test.mjs で突き合わせている）。
//
// ルートのキーが重複するときに調べるもの:
//   - "tags": すべて（どれか 1 つに保護タグがあれば該当。値を解かずに調べられる）
//   - "content": 最初と最後の文字列だけ（先の値を読むパーサーと後の値を読むパーサーに対応する）。
//     ほかは文法を確かめるだけで解かない。すべて解くと、数千個の重複で呼ぶ側の走査がその数だけ起きる
//   - "kind": すべて（どれか 1 つが 6 か 16 ならリポスト）
//
// 時間は content の長さに比例する。呼ぶ側（lib/nip70.mjs）がリポストの content を追うのは 3 段まで、
// 1 段で追うのは 2 個までで、どれも親の content の中の重ならない部分なので、走査する量の合計は
// 段数 × content の長さを超えない。

/** strfry の src/constants.h の MAX_INDEXED_TAG_VAL_SIZE */
export const MAX_INDEXED_TAG_VAL_SIZE = 255;

/** 調べる JSON の長さの上限（UTF-16 の単位）。strfry の events.maxEventSize の既定値と同じ */
export const MAX_SCANNED_LENGTH = 65536;

const encoder = new TextEncoder();

/**
 * strfry が PackedEvent にタグの値として入れる長さか（UTF-8 で MAX_INDEXED_TAG_VAL_SIZE バイト以下）。
 * @param {string} val
 */
export const isIndexedTagValue = (val) => {
  // UTF-16 の長さ ≤ UTF-8 のバイト数 ≤ 3 × UTF-16 の長さ
  if (val.length * 3 <= MAX_INDEXED_TAG_VAL_SIZE) return true;
  if (val.length > MAX_INDEXED_TAG_VAL_SIZE) return false;
  return encoder.encode(val).length <= MAX_INDEXED_TAG_VAL_SIZE;
};

const SPACE = 0x20;
const QUOTE = 0x22;
const COMMA = 0x2c;
const COLON = 0x3a;
const BACKSLASH = 0x5c;
const OPEN_BRACKET = 0x5b;
const CLOSE_BRACKET = 0x5d;
const OPEN_BRACE = 0x7b;
const CLOSE_BRACE = 0x7d;

const OBJECT = 0;
const ARRAY = 1;
/** 開いている入れ子の種類。使い回す（走査の途中でほかの走査は始まらない） */
const stack = new Uint8Array(MAX_SCANNED_LENGTH);
/**
 * 走査する JSON のバイト列。使い回す。末尾の次に 0 を置く。0 はどの文法にも当たらないので、
 * 読む側は末尾を確かめなくてよい。
 */
const buf = Buffer.alloc(MAX_SCANNED_LENGTH * 3 + 1);

/** 直前に stringEnd が読んだ文字列がエスケープを含むか */
let escaped = false;

/** @param {number} c */
const isHex = (c) =>
  (c >= 0x30 && c <= 0x39) ||
  (c >= 0x41 && c <= 0x46) ||
  (c >= 0x61 && c <= 0x66);

/**
 * i の " で始まる文字列の、閉じる " の次の位置。不正なら -1。
 * @param {number} i
 */
const stringEnd = (i) => {
  escaped = false;
  let j = i + 1;
  for (;;) {
    const c = buf[j];
    if (c === QUOTE) return j + 1;
    if (c === BACKSLASH) {
      escaped = true;
      const e = buf[j + 1];
      // " \ / b f n r t
      if (
        e === QUOTE ||
        e === BACKSLASH ||
        e === 0x2f ||
        e === 0x62 ||
        e === 0x66 ||
        e === 0x6e ||
        e === 0x72 ||
        e === 0x74
      ) {
        j += 2;
      } else if (
        e === 0x75 &&
        isHex(buf[j + 2]) &&
        isHex(buf[j + 3]) &&
        isHex(buf[j + 4]) &&
        isHex(buf[j + 5])
      ) {
        j += 6;
      } else return -1;
    } else if (c < SPACE) {
      return -1; // 制御文字か、末尾
    } else j++;
  }
};

/**
 * i 以降の JSON の空白（空白・タブ・LF・CR）を飛ばした位置。空白が無いことが多いので、呼ぶ側は
 * 0x20 以下のバイトのときだけ呼ぶ（呼び出しを省くため）。
 * @param {number} i
 */
const skipSpace = (i) => {
  for (;;) {
    const c = buf[i];
    if (c !== 0x20 && c !== 0x0a && c !== 0x0d && c !== 0x09) return i;
    i++;
  }
};

/** @param {number} c */
const isDigit = (c) => c >= 0x30 && c <= 0x39;

/** @param {number} i */
const skipDigits = (i) => {
  while (isDigit(buf[i])) i++;
  return i;
};

/**
 * i で始まる数値の次の位置。不正なら -1。
 * @param {number} i
 */
const numberEnd = (i) => {
  if (buf[i] === 0x2d) i++; // -
  const first = buf[i];
  if (first === 0x30) i++;
  else if (isDigit(first)) i = skipDigits(i + 1);
  else return -1;
  if (buf[i] === 0x2e) {
    if (!isDigit(buf[++i])) return -1;
    i = skipDigits(i + 1);
  }
  const e = buf[i];
  if (e === 0x65 || e === 0x45) {
    let c = buf[++i];
    if (c === 0x2b || c === 0x2d) c = buf[++i];
    if (!isDigit(c)) return -1;
    i = skipDigits(i + 1);
  }
  return i;
};

/**
 * i から word（ASCII）のバイトが並んでいるか。
 * @param {number} i
 * @param {string} word
 */
const matches = (i, word) => {
  for (let n = 0; n < word.length; n++) {
    if (buf[i + n] !== word.charCodeAt(n)) return false;
  }
  return true;
};

/**
 * 位置 [i, end) の文字列トークン（検証済み）を解く。
 * @param {number} i
 * @param {number} end
 * @param {boolean} hasEscape
 * @returns {string}
 */
const decode = (i, end, hasEscape) =>
  hasEscape
    ? JSON.parse(buf.toString("utf8", i, end))
    : buf.toString("utf8", i + 1, end - 1);

/**
 * 位置 [i, end) の文字列トークンを解くと word（ASCII）になるか。
 * @param {number} i
 * @param {number} end
 * @param {boolean} hasEscape
 * @param {string} word
 */
const tokenIs = (i, end, hasEscape, word) => {
  const length = end - i - 2;
  if (!hasEscape) return length === word.length && matches(i + 1, word);
  // 1 文字はエスケープでも 6 バイトまで
  return length <= word.length * 6 && decode(i, end, true) === word;
};

const KEY_OTHER = 0;
const KEY_TAGS = 1;
const KEY_KIND = 2;
const KEY_CONTENT = 3;

/**
 * @typedef {object} ScannedEvent
 * @property {boolean} protectedTag ルートの "tags" のどれか（キーが重複していればすべて）に保護タグがある
 * @property {string[]} reposted ルートの "kind" のどれかが 6 か 16 のとき、ルートの "content" の文字列の
 *   最初と最後（1 つしか無ければ 1 つ）。そうでなければ空
 */

/**
 * "{" で始まる JSON を調べる。JSON として不正（または MAX_SCANNED_LENGTH より長い）なら null。
 * @param {string} text
 * @returns {ScannedEvent | null}
 */
export const scanEventJson = (text) => {
  if (text.length > MAX_SCANNED_LENGTH || text.charCodeAt(0) !== OPEN_BRACE) {
    return null;
  }
  const length = encoder.encodeInto(text, buf).written;
  buf[length] = 0;
  let i = 0;
  let depth = 0;
  /** 次に読む値の、ルートでのキー */
  let key = KEY_OTHER;
  let inTags = false; // ルートの "tags" の配列の中
  let inTag = false; // その要素の配列の中
  let index = 0; // タグの中で次に読む要素の番号
  let dash = false; // 読んでいるタグの名前が "-"
  let indexed = false; // その値（2 番目の要素）が PackedEvent に入る
  let protectedTag = false;
  let repost = false;
  // ルートの "content" の最初と最後の文字列トークン（開始・終了・エスケープの有無）。開始 0 は無し
  let firstStart = 0;
  let firstEnd = 0;
  let firstEscaped = false;
  let lastStart = 0;
  let lastEnd = 0;
  let lastEscaped = false;

  /** 値の前に、オブジェクトのキーと ":" を読む */
  let wantKey = false;

  for (;;) {
    // 値を 1 つ読む
    if (buf[i] <= SPACE) i = skipSpace(i);
    if (wantKey) {
      if (buf[i] !== QUOTE) return null;
      const end = stringEnd(i);
      if (end < 0) return null;
      if (depth === 1) {
        key = tokenIs(i, end, escaped, "tags")
          ? KEY_TAGS
          : tokenIs(i, end, escaped, "kind")
            ? KEY_KIND
            : tokenIs(i, end, escaped, "content")
              ? KEY_CONTENT
              : KEY_OTHER;
      }
      i = end;
      if (buf[i] <= SPACE) i = skipSpace(i);
      if (buf[i] !== COLON) return null;
      i++;
      if (buf[i] <= SPACE) i = skipSpace(i);
    }
    const c = buf[i];
    const element = inTag && depth === 3 ? index++ : -1;
    if (c === QUOTE) {
      const end = stringEnd(i);
      if (end < 0) return null;
      if (element === 0) {
        dash = tokenIs(i, end, escaped, "-");
      } else if (element === 1 && dash) {
        // エスケープが無ければバイト数がそのまま値の長さ。あっても 6 倍を超えれば 255 バイトに収まらない
        const size = end - i - 2;
        indexed = escaped
          ? size <= MAX_INDEXED_TAG_VAL_SIZE * 6 &&
            isIndexedTagValue(decode(i, end, true))
          : size <= MAX_INDEXED_TAG_VAL_SIZE;
      } else if (depth === 1 && key === KEY_CONTENT) {
        if (firstStart === 0) {
          firstStart = i;
          firstEnd = end;
          firstEscaped = escaped;
        }
        lastStart = i;
        lastEnd = end;
        lastEscaped = escaped;
      }
      i = end;
    } else if (c === OPEN_BRACE || c === OPEN_BRACKET) {
      const object = c === OPEN_BRACE;
      if (!object) {
        if (depth === 1 && key === KEY_TAGS) inTags = true;
        else if (depth === 2 && inTags) {
          inTag = true;
          index = 0;
          dash = false;
          indexed = false;
        }
      }
      stack[depth++] = object ? OBJECT : ARRAY;
      i++;
      if (buf[i] <= SPACE) i = skipSpace(i);
      if (buf[i] !== (object ? CLOSE_BRACE : CLOSE_BRACKET)) {
        wantKey = object;
        continue;
      }
      // 空のオブジェクト・配列は、下のループで閉じる
    } else if (c === 0x74 && matches(i, "true")) {
      i += 4;
    } else if (c === 0x66 && matches(i, "false")) {
      i += 5;
    } else if (c === 0x6e && matches(i, "null")) {
      i += 4;
    } else {
      const end = numberEnd(i);
      if (end < 0) return null;
      if (depth === 1 && key === KEY_KIND) {
        const kind = Number(buf.toString("latin1", i, end));
        if (kind === 6 || kind === 16) repost = true;
      }
      i = end;
    }

    // 値の後: 閉じ括弧を閉じられるだけ閉じて、"," があれば次の値へ
    for (;;) {
      if (depth === 0) {
        if (skipSpace(i) !== length) return null;
        /** @type {string[]} */
        const reposted = [];
        if (repost && firstStart !== 0) {
          reposted.push(decode(firstStart, firstEnd, firstEscaped));
          if (lastStart !== firstStart) {
            reposted.push(decode(lastStart, lastEnd, lastEscaped));
          }
        }
        return { protectedTag, reposted };
      }
      if (buf[i] <= SPACE) i = skipSpace(i);
      const next = buf[i++];
      const object = stack[depth - 1] === OBJECT;
      if (next === COMMA) {
        wantKey = object;
        break;
      }
      if (next !== (object ? CLOSE_BRACE : CLOSE_BRACKET)) return null;
      depth--;
      if (depth === 2 && inTag) {
        // ["-"]（値なし）か、["-", 255 バイト以下の文字列, ...]
        if (dash && (index === 1 || indexed)) protectedTag = true;
        inTag = false;
      } else if (depth === 1 && inTags) {
        inTags = false;
      }
    }
  }
};
