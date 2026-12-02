// NIP-70（保護イベント）の検査。依存なし。
//
// strfry の relay は WebSocket の入口（src/apps/relay/RelayIngester.cpp の ingesterProcessEvent）で
// 保護イベントを検査するが、strfry router には同じ検査が無い。router 経由（送信・受信）で保護イベントを
// 通さないため、ここで strfry と同じ判定をする（広げも狭めもしない）。msg も strfry と同じ文言。
//
// strfry の判定:
//   1. kind が 6 か 16 で、content（JSON の文字列を解いたもの）に `["-"]` という文字列を含む
//      → "blocked: reposts can't embed protected events"
//   2. PackedEvent のタグに名前 '-' のものがある → "blocked: event marked as protected"
//      PackedEvent に入るタグ（src/events.cpp の nostrJsonToPackedEvent）は、名前が 1 文字で、
//      値（2 番目の要素、無ければ ""）が UTF-8 で MAX_INDEXED_TAG_VAL_SIZE（255）バイト以下のものだけ。

export const MSG_PROTECTED = "blocked: event marked as protected";
export const MSG_REPOST_EMBEDS_PROTECTED =
  "blocked: reposts can't embed protected events";

/** strfry の src/constants.h の MAX_INDEXED_TAG_VAL_SIZE */
export const MAX_INDEXED_TAG_VAL_SIZE = 255;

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
 * リポスト（kind 6 / 16）の content に保護イベントが埋め込まれているか（strfry と同じ文字列検索）。
 * @param {unknown} content
 * @returns {boolean}
 */
export const embedsProtectedEvent = (content) =>
  typeof content === "string" && content.includes('["-"]');

/**
 * 保護イベント、または保護イベントを埋め込んだリポストなら拒否の msg を返す。該当しなければ null。
 * 判定の順序は strfry と同じ（リポストの検査が先）。
 * @param {any} event
 * @returns {string | null}
 */
export const nip70Violation = (event) => {
  if (event === null || typeof event !== "object") return null;
  if (
    (event.kind === 6 || event.kind === 16) &&
    embedsProtectedEvent(event.content)
  ) {
    return MSG_REPOST_EMBEDS_PROTECTED;
  }
  if (hasProtectedTag(event.tags)) return MSG_PROTECTED;
  return null;
};
