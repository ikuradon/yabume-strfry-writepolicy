// リポストの content に埋め込まれたイベントを調べる JSON のスキャナと、文字列の検索。依存なし。
//
// JSON.parse は使わずに 1 回の走査で調べる。JSON.parse は値をすべてオブジェクトにするので、深い入れ子や
// 大量のキーを持つ 64KB の content で数 ms かかる。ここでは文法を確かめながら読み、値は必要なもの
// （ルートの "tags"・"kind"・"content" と、タグの名前と値）だけを、なるべく文字列を作らずに調べる。
// 再帰はしないので、深い入れ子でもスタックは溢れない。
//
// content は使い回すバッファに UTF-16 のまま 1 回書き出してから、Uint16Array として読む。文字列のまま
// charCodeAt で読むと、内部表現（1 バイト・2 バイト・部分文字列など）の違う入力が混ざったときに数倍遅く
// なる。UTF-8 に書き出すと、対になっていないサロゲートが U+FFFD になって元に戻せない（JSON.parse は
// 生のサロゲートと \u で書いた片割れが隣り合うと 1 文字にするので、長さが変わる）。UTF-16 なら
// JSON.parse と同じ単位の列をそのまま読める。
//
// 受け付ける文法と値は JSON.parse と同じ（test/event-scan.test.mjs で突き合わせている）。
//
// ルートのキーが重複するときに調べるもの:
//   - "tags": すべて（どれか 1 つに保護タグがあれば該当。値を解かずに調べられる）
//   - "content": 最初と最後の文字列だけ（先の値を読むパーサーと後の値を読むパーサーに対応する）。
//     ほかは文法を確かめるだけで解かない。すべて解くと、数千個の重複で呼ぶ側の走査がその数だけ起きる
//   - "kind": すべて（どれか 1 つが 6 か 16 ならリポスト）
//
// 時間は content の長さに比例する。入れ子のリポストを追う量は、呼ぶ側（lib/nip70.mjs）が上限を決める。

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
const DASH = 0x2d;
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
 * 走査する文字列の UTF-16 の単位。使い回す。末尾の次に 0 を置く。0 はどの文法にも当たらないので、
 * 読む側は末尾を確かめなくてよい。bytes は同じ領域を UTF-16LE のバイト列として見たもの。
 */
const bytes = Buffer.from(new ArrayBuffer((MAX_SCANNED_LENGTH + 1) * 2));
const buf = new Uint16Array(
  bytes.buffer,
  bytes.byteOffset,
  MAX_SCANNED_LENGTH + 1,
);
/** Uint16Array がビッグエンディアンで読むか（UTF-16LE で書いたものを入れ替える） */
const BIG_ENDIAN = new Uint8Array(new Uint16Array([1]).buffer)[0] === 0;

/**
 * text（長さは MAX_SCANNED_LENGTH 以下）を buf に書き出す。
 * @param {string} text
 */
const write = (text) => {
  bytes.write(text, 0, "utf16le");
  if (BIG_ENDIAN) bytes.subarray(0, text.length * 2).swap16();
  buf[text.length] = 0;
};

/**
 * 文字列の検索で、組み込みの indexOf で 1 文字ずつ候補を探して確かめる回数の上限。普通の content は
 * 候補が少ないのでここで終わる。超えたら（候補の文字を並べた入力）、buf に書き出して 1 回で走査する。
 * 組み込みの includes で長い並びを探すと、先頭の文字が並ぶ入力（`[` が並ぶ深い配列など）で 1 文字ごとに
 * 照合をやり直し、64KB で約 0.3〜0.8ms かかるので使わない。
 */
const CANDIDATES = 16;

/**
 * s に strfry が探す文字列 `["-"]` があるか。
 * @param {string} s
 */
export const includesDashTag = (s) => {
  // - から探す（[ と " は JSON に多いが、- は少ない）
  let at = s.indexOf("-");
  for (let n = 0; at !== -1; n++) {
    if (n === CANDIDATES) return scanDashTag(s);
    if (
      s.charCodeAt(at - 1) === QUOTE &&
      s.charCodeAt(at + 1) === QUOTE &&
      s.charCodeAt(at + 2) === CLOSE_BRACKET &&
      s.charCodeAt(at - 2) === OPEN_BRACKET
    ) {
      return true;
    }
    at = s.indexOf("-", at + 1);
  }
  return false;
};

/**
 * includesDashTag の、候補が多いときの走査。窓の末尾の文字を見て、合わなければ窓を最大 5 文字ずらす
 * （Boyer-Moore-Horspool）。どんな入力でも 1 文字あたり 1 回を超えて見ない。
 * @param {string} s
 */
const scanDashTag = (s) => {
  if (s.length > MAX_SCANNED_LENGTH) return s.includes('["-"]');
  write(s);
  const last = s.length - 5;
  let i = 0;
  while (i <= last) {
    const c = buf[i + 4];
    if (c === CLOSE_BRACKET) {
      if (
        buf[i + 2] === DASH &&
        buf[i + 3] === QUOTE &&
        buf[i + 1] === QUOTE &&
        buf[i] === OPEN_BRACKET
      ) {
        return true;
      }
      i += 5;
    } else if (c === QUOTE) i += 1;
    else if (c === DASH) i += 2;
    else if (c === OPEN_BRACKET) i += 4;
    else i += 5;
  }
  return false;
};

/**
 * 保護タグの名前の "-" を書けるところがあるか（`"-` か `\u00` を含むか）。"-" は何段入れ子にしても、
 * 直前が " のままの - か、\u00 で始まるエスケープを使って書くしかない（- には短いエスケープが無く、
 * \u00 が無ければ " も解いた後に " のまま）。どちらも無ければ読むまでもない（大きなリポストの多くは、
 * ここで終わる）。長さは MAX_SCANNED_LENGTH 以下。
 * @param {string} s
 */
export const mayNameDash = (s) => {
  let at = s.indexOf("-");
  for (let n = 0; at !== -1; n++) {
    if (n === CANDIDATES) return scanNameDash(s);
    if (s.charCodeAt(at - 1) === QUOTE) return true;
    at = s.indexOf("-", at + 1);
  }
  at = s.indexOf("\\");
  for (let n = 0; at !== -1; n++) {
    if (n === CANDIDATES) return scanNameDash(s);
    if (
      s.charCodeAt(at + 1) === 0x75 &&
      s.charCodeAt(at + 2) === 0x30 &&
      s.charCodeAt(at + 3) === 0x30
    ) {
      return true;
    }
    at = s.indexOf("\\", at + 1);
  }
  return false;
};

/**
 * mayNameDash の、候補が多いときの走査。文字 c が `"`・`\`・`-`・`u` のどれでもなければ、c で始まる組も
 * c で終わる組も `"-` と `\u` にならないので、次の文字は見ずに飛ばす。
 * @param {string} s
 */
const scanNameDash = (s) => {
  write(s);
  const last = s.length - 1;
  let i = 1;
  while (i <= last) {
    const c = buf[i];
    if (c === DASH) {
      if (buf[i - 1] === QUOTE) return true;
      i += 2;
    } else if (c === 0x75) {
      // u: \u00（末尾の次は 0 なので、範囲を確かめなくてよい）
      if (
        buf[i - 1] === BACKSLASH &&
        buf[i + 1] === 0x30 &&
        buf[i + 2] === 0x30
      ) {
        return true;
      }
      i += 2;
    } else if (c === QUOTE || c === BACKSLASH) {
      i += 1; // 次の文字と組になりうる
    } else i += 2;
  }
  return false;
};

/** 直前に stringEnd が読んだ文字列がエスケープを含むか */
let escaped = false;

/** @param {number} c */
const isHex = (c) =>
  (c >= 0x30 && c <= 0x39) ||
  (c >= 0x41 && c <= 0x46) ||
  (c >= 0x61 && c <= 0x66);

/** @param {number} c 16 進の数字（検証済み） */
const hexValue = (c) => (c <= 0x39 ? c - 0x30 : (c | 0x20) - 0x57);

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

/** 直前に readUnit が読んだ文字の次の位置 */
let next = 0;

/**
 * 文字列トークン（検証済み）の中の位置 j の 1 文字を解いた UTF-16 の単位（エスケープは解く）。
 * @param {number} j
 */
const readUnit = (j) => {
  const c = buf[j];
  if (c !== BACKSLASH) {
    next = j + 1;
    return c;
  }
  const e = buf[j + 1];
  next = j + 2;
  if (e === 0x75) {
    next = j + 6;
    return (
      (hexValue(buf[j + 2]) << 12) |
      (hexValue(buf[j + 3]) << 8) |
      (hexValue(buf[j + 4]) << 4) |
      hexValue(buf[j + 5])
    );
  }
  if (e === 0x62) return 0x08;
  if (e === 0x66) return 0x0c;
  if (e === 0x6e) return 0x0a;
  if (e === 0x72) return 0x0d;
  if (e === 0x74) return 0x09;
  return e; // " \ /
};

/** @param {number} u */
const isHighSurrogate = (u) => u >= 0xd800 && u <= 0xdbff;

/** @param {number} u */
const isLowSurrogate = (u) => u >= 0xdc00 && u <= 0xdfff;

/**
 * 位置 [i, end) の文字列トークン（検証済み）を解いた文字列を TextEncoder で書いたときのバイト数
 * （isIndexedTagValue と同じ数え方。対のサロゲートは 4 バイト、対になっていないものは U+FFFD の
 * 3 バイト）。limit を超えたところで数えるのをやめる（返す値は limit より大きい）。文字列は作らない。
 * @param {number} i
 * @param {number} end
 * @param {number} limit
 */
const utf8Length = (i, end, limit) => {
  let n = 0;
  let high = false; // 直前の単位が上位サロゲート（3 バイトとして数えた）
  for (let j = i + 1; j < end - 1 && n <= limit; j = next) {
    const u = readUnit(j);
    if (high && isLowSurrogate(u)) {
      n += 1; // 対で 4 バイト
      high = false;
    } else {
      n += u < 0x80 ? 1 : u < 0x800 ? 2 : 3;
      high = isHighSurrogate(u);
    }
  }
  return n;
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
    ? JSON.parse(bytes.toString("utf16le", i * 2, end * 2))
    : bytes.toString("utf16le", (i + 1) * 2, (end - 1) * 2);

/**
 * 位置 [i, end) の文字列トークン（検証済み）を解くと word（ASCII）になるか。文字列は作らない。
 * @param {number} i
 * @param {number} end
 * @param {boolean} hasEscape
 * @param {string} word
 */
const tokenIs = (i, end, hasEscape, word) => {
  const length = end - i - 2;
  if (!hasEscape) return length === word.length && matches(i + 1, word);
  // 1 文字はエスケープでも 6 バイトまで
  if (length > word.length * 6) return false;
  let n = 0;
  for (let j = i + 1; j < end - 1; j = next) {
    if (n === word.length || readUnit(j) !== word.charCodeAt(n)) return false;
    n++;
  }
  return n === word.length;
};

// Number（JSON.parse も同じ）は 10 進数を最も近い double に丸める（同じ近さなら仮数が偶数の方）。
// 6 と 16 に丸められる範囲の両端（端を含む）を、小数点を除いた有効数字で書いたもの。
// 6: 6 ∓ 2^-51、16: 16 - 2^-50 と 16 + 2^-49（6 と 16 の上下の double との中点。6 と 16 は仮数が偶数）
const SIX_LOW = "5999999999999999555910790149937383830547332763671875";
const SIX_HIGH = "6000000000000000444089209850062616169452667236328125";
const SIXTEEN_LOW = "1599999999999999911182158029987476766109466552734375";
const SIXTEEN_HIGH = "160000000000000017763568394002504646778106689453125";

/**
 * 位置 [from, to) の仮数の数字（"." を除く。先頭は 0 でない）を、有効数字 digits（小数点の位置は
 * 同じとする）と比べる。足りない桁は 0 とみなす。
 * @param {number} from
 * @param {number} to
 * @param {string} digits
 * @returns {number} 負: 小さい、0: 等しい、正: 大きい
 */
const compareDigits = (from, to, digits) => {
  let n = 0;
  for (let j = from; j < to || n < digits.length; j++) {
    const c = j < to ? buf[j] : 0x30;
    if (c === 0x2e) continue;
    const d = n < digits.length ? digits.charCodeAt(n) : 0x30;
    if (c !== d) return c - d;
    n++;
  }
  return 0;
};

/**
 * 位置 [i, end) の数値（検証済み）が 6 か 16 か（Number で読んだ値と同じ判定）。文字列は作らない。
 * @param {number} i
 * @param {number} end
 */
const isRepostKind = (i, end) => {
  if (buf[i] === DASH) return false; // 負の数（-0 も）
  // 仮数の範囲と、最初の 0 でない数字の位置。値は 0.(有効数字) × 10^scale
  let mantissaEnd = i;
  let first = -1;
  let scale = 0; // 最初の 0 でない数字より前の、整数部の桁数 - 小数部の 0 の数
  let inFraction = false;
  for (; mantissaEnd < end; mantissaEnd++) {
    const c = buf[mantissaEnd];
    if (c === 0x2e) inFraction = true;
    else if (c === 0x65 || c === 0x45) break;
    else if (first === -1) {
      if (c !== 0x30) {
        first = mantissaEnd;
        if (!inFraction) scale++;
      } else if (inFraction) scale--;
    } else if (!inFraction) scale++;
  }
  if (first === -1) return false; // 0
  if (mantissaEnd < end) {
    let j = mantissaEnd + 1;
    const sign = buf[j] === DASH ? -1 : 1;
    if (buf[j] === 0x2b || buf[j] === DASH) j++;
    let exponent = 0;
    for (; j < end; j++) {
      // 大きな指数は打ち切る（どのみち 6・16 にはならない）
      exponent = Math.min(exponent * 10 + (buf[j] - 0x30), 1e9);
    }
    scale += sign * exponent;
  }
  if (scale === 1) {
    return (
      compareDigits(first, mantissaEnd, SIX_LOW) >= 0 &&
      compareDigits(first, mantissaEnd, SIX_HIGH) <= 0
    );
  }
  if (scale === 2) {
    return (
      compareDigits(first, mantissaEnd, SIXTEEN_LOW) >= 0 &&
      compareDigits(first, mantissaEnd, SIXTEEN_HIGH) <= 0
    );
  }
  return false;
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
  write(text);
  const length = text.length;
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
        // 解いた値の UTF-8 のバイト数は、トークンの単位の数の 3 倍以下（エスケープは縮む）。
        // エスケープが無ければ単位の数以上、あっても単位の数の 1/6 以上。どちらでも決まらないときだけ数える
        const size = end - i - 2;
        indexed =
          size * 3 <= MAX_INDEXED_TAG_VAL_SIZE ||
          (size <= MAX_INDEXED_TAG_VAL_SIZE * (escaped ? 6 : 1) &&
            utf8Length(i, end, MAX_INDEXED_TAG_VAL_SIZE) <=
              MAX_INDEXED_TAG_VAL_SIZE);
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
      if (depth === 1 && key === KEY_KIND && !repost) {
        repost = isRepostKind(i, end);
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
      const after = buf[i++];
      const object = stack[depth - 1] === OBJECT;
      if (after === COMMA) {
        wantKey = object;
        break;
      }
      if (after !== (object ? CLOSE_BRACE : CLOSE_BRACKET)) return null;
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
