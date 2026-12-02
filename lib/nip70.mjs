// NIP-70（保護イベント）の検査。依存なし。
//
// strfry の relay は WebSocket の入口（RelayIngester.cpp）で保護イベントを検査するが、
// strfry router には同じ検査が無い。router 経由（送信・受信）で保護イベントを通さないため、
// ここで同じ判定をする。msg は strfry と同じ文言。

export const MSG_PROTECTED = "blocked: event marked as protected";
export const MSG_REPOST_EMBEDS_PROTECTED =
  "blocked: reposts can't embed protected events";

const PROTECTED_TAG_JSON = '["-"]';

/**
 * `["-", ...]` タグ（NIP-70）を持つか。
 * @param {unknown} tags
 * @returns {boolean}
 */
export const hasProtectedTag = (tags) => {
  if (!Array.isArray(tags)) return false;
  for (const tag of tags) {
    if (Array.isArray(tag) && tag[0] === "-") return true;
  }
  return false;
};

/**
 * リポスト（kind 6 / 16）の content に保護イベントが埋め込まれているか。
 * strfry と同じく content に `["-"]` を含むかを見る。加えて、空白入りの JSON などで
 * その文字列を含まない場合も、content を JSON として読めて保護タグがあれば真にする。
 * @param {unknown} content
 * @returns {boolean}
 */
export const embedsProtectedEvent = (content) => {
  if (typeof content !== "string") return false;
  if (content.includes(PROTECTED_TAG_JSON)) return true;
  if (!content.includes('"-"')) return false;
  try {
    const embedded = JSON.parse(content);
    return (
      embedded !== null &&
      typeof embedded === "object" &&
      hasProtectedTag(embedded.tags)
    );
  } catch {
    return false;
  }
};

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
