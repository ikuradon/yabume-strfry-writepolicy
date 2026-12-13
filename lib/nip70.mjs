// NIP-70（保護イベント）の検査。依存なし。
//
// strfry の relay は WebSocket の入口（src/apps/relay/RelayIngester.cpp の ingesterProcessEvent）で
// 保護イベントを検査するが、strfry router には同じ検査が無い。router 経由（送信・受信）で保護イベントを
// 通さないため、ここで判定する。msg は strfry と同じ文言。
//
// 保護タグの判定は strfry と同じ（広げも狭めもしない）。リポストの判定は、意図して strfry より広い。
// NIP-70 は「保護イベントのリポストはイベントを埋め込んではならない。埋め込んでいたらリレーは拒否すべき」
// とするが、strfry の文字列検索は、空白・改行入りの JSON、値付きの ["-","x"]、"\u002d" のような
// エスケープを含む埋め込みを見逃す。そのため strfry の検索に掛からないものは content を JSON として読み、
// 埋め込まれたイベントに保護タグの判定をする。この検査は直接の書き込みにもかける（lib/policy.mjs）。
//
// strfry の判定:
//   1. kind が 6 か 16 で、content（JSON の文字列を解いたもの）に `["-"]` という文字列を含む
//      → "blocked: reposts can't embed protected events"
//      （ここではこれに加えて、content を JSON として読んだオブジェクトが次の 2 の保護タグを持つ場合も拒否）
//   2. PackedEvent のタグに名前 '-' のものがある → "blocked: event marked as protected"
//      PackedEvent に入るタグ（src/events.cpp の nostrJsonToPackedEvent）は、名前が 1 文字で、
//      値（2 番目の要素、無ければ ""）が UTF-8 で MAX_INDEXED_TAG_VAL_SIZE（255）バイト以下のものだけ。

export const MSG_PROTECTED = "blocked: event marked as protected";
export const MSG_REPOST_EMBEDS_PROTECTED =
  "blocked: reposts can't embed protected events";

/** strfry の src/constants.h の MAX_INDEXED_TAG_VAL_SIZE */
export const MAX_INDEXED_TAG_VAL_SIZE = 255;

/**
 * リポストの content を JSON として読む長さの上限（UTF-16 の単位）。strfry の relay.maxEventSize の
 * 既定値（65536 バイト）と同じ。content の UTF-8 のバイト数は UTF-16 の長さ以上なので、これより長い
 * content を持つイベントは既定の上限に収まらず、届かない。
 */
export const MAX_PARSED_REPOST_CONTENT_LENGTH = 65536;

const encoder = new TextEncoder();

/**
 * strfry が PackedEvent に '-' のタグとして入れるタグを持つか。
 * @param {unknown} tags
 * @returns {boolean}
 */
export const hasProtectedTag = (tags) => {
  if (!Array.isArray(tags)) return false;
  for (const tag of tags) {
    if (!Array.isArray(tag) || tag[0] !== "-") continue;
    if (tag.length < 2) return true;
    const val = tag[1];
    if (typeof val !== "string") continue; // strfry ではイベント自体が不正（タグとしては入らない）
    // UTF-16 の長さ ≤ UTF-8 のバイト数 ≤ 3 × UTF-16 の長さ
    if (val.length * 3 <= MAX_INDEXED_TAG_VAL_SIZE) return true;
    if (val.length > MAX_INDEXED_TAG_VAL_SIZE) continue;
    if (encoder.encode(val).length <= MAX_INDEXED_TAG_VAL_SIZE) return true;
  }
  return false;
};

/**
 * content が JSON のオブジェクトで、そのタグに保護タグがあるか。JSON として読めなければ false。
 * @param {string} content
 */
const embedsProtectedJson = (content) => {
  if (content.length > MAX_PARSED_REPOST_CONTENT_LENGTH) return false;
  const text = content.trimStart();
  if (!text.startsWith("{")) return false;
  // JSON で文字列 "-" を書けるのは "-" か \u002d（\u002D）だけ。どちらも無ければ読むまでもない
  // （大きなリポストの多くは、ここで終わる）
  if (!text.includes('"-"') && !text.includes("\\u002")) return false;
  try {
    // "{" で始まる JSON は、読めれば必ずオブジェクト
    return hasProtectedTag(JSON.parse(text).tags);
  } catch {
    return false;
  }
};

/**
 * リポスト（kind 6 / 16）の content に保護イベントが埋め込まれているか。strfry と同じ文字列検索を
 * 先にして、掛からないときだけ JSON として読む。
 * @param {unknown} content
 * @returns {boolean}
 */
export const embedsProtectedEvent = (content) =>
  typeof content === "string" &&
  (content.includes('["-"]') || embedsProtectedJson(content));

/**
 * 保護イベントを埋め込んだリポストなら拒否の msg を返す。該当しなければ null。
 * リポスト自体の保護タグは見ない。
 * @param {any} event
 * @returns {string | null}
 */
export const repostEmbedViolation = (event) => {
  if (event === null || typeof event !== "object") return null;
  if (event.kind !== 6 && event.kind !== 16) return null;
  return embedsProtectedEvent(event.content)
    ? MSG_REPOST_EMBEDS_PROTECTED
    : null;
};

/**
 * 保護イベント、または保護イベントを埋め込んだリポストなら拒否の msg を返す。該当しなければ null。
 * 判定の順序は strfry と同じ（リポストの検査が先）。
 * @param {any} event
 * @returns {string | null}
 */
export const nip70Violation = (event) => {
  if (event === null || typeof event !== "object") return null;
  const repost = repostEmbedViolation(event);
  if (repost !== null) return repost;
  if (hasProtectedTag(event.tags)) return MSG_PROTECTED;
  return null;
};
