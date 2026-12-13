// NIP-70（保護イベント）の検査。依存なし。
//
// strfry の relay は WebSocket の入口（src/apps/relay/RelayIngester.cpp の ingesterProcessEvent）で
// 保護イベントを検査するが、strfry router には同じ検査が無い。router 経由（送信・受信）で保護イベントを
// 通さないため、ここで判定する。msg は strfry と同じ文言。
//
// 保護タグの判定は strfry と同じ（広げも狭めもしない）。リポストの判定は、意図して strfry より広い。
// NIP-70 は「保護イベントのリポストはイベントを埋め込んではならない。埋め込んでいたらリレーは拒否すべき」
// とするが、strfry の文字列検索は、空白・改行入りの JSON、値付きの ["-","x"]、"\u002d" のような
// エスケープを含む埋め込みを見逃す。そのため strfry の検索に掛からないものは content を JSON として調べ
// （lib/event-scan.mjs）、埋め込まれたイベントに保護タグの判定をする。"tags" のキーが重複していればどれか
// 1 つでも該当すれば拒否し、"content" の重複は最初と最後だけを見る。リポストの入れ子は 3 段まで追うが、
// JSON として走査する長さは全段の合計で MAX_SCANNED_LENGTH まで（超えた分は strfry と同じ文字列検索だけ）。
// この検査は直接の書き込みにもかける（lib/policy.mjs）。
//
// strfry の判定:
//   1. kind が 6 か 16 で、content（JSON の文字列を解いたもの）に `["-"]` という文字列を含む
//      → "blocked: reposts can't embed protected events"
//      （ここではこれに加えて、content を JSON として読んだオブジェクトが次の 2 の保護タグを持つ場合も拒否）
//   2. PackedEvent のタグに名前 '-' のものがある → "blocked: event marked as protected"
//      PackedEvent に入るタグ（src/events.cpp の nostrJsonToPackedEvent）は、名前が 1 文字で、
//      値（2 番目の要素、無ければ ""）が UTF-8 で MAX_INDEXED_TAG_VAL_SIZE（255）バイト以下のものだけ。

import {
  MAX_INDEXED_TAG_VAL_SIZE,
  MAX_SCANNED_LENGTH,
  includesDashTag,
  isIndexedTagValue,
  mayNameDash,
  scanEventJson,
} from "./event-scan.mjs";

export const MSG_PROTECTED = "blocked: event marked as protected";
export const MSG_REPOST_EMBEDS_PROTECTED =
  "blocked: reposts can't embed protected events";

export { MAX_INDEXED_TAG_VAL_SIZE };

/**
 * リポストの content を JSON として調べる長さの上限（UTF-16 の単位）。strfry の events.maxEventSize の
 * 既定値（65536 バイト）と同じ。content の UTF-8 のバイト数は UTF-16 の長さ以上なので、これより長い
 * content を持つイベントは既定の上限に収まらず、届かない。
 */
export const MAX_PARSED_REPOST_CONTENT_LENGTH = MAX_SCANNED_LENGTH;

/** 埋め込みを調べる段数。1 はリポストの content のイベントだけ、2 はそれがリポストならその content も */
const MAX_REPOST_DEPTH = 3;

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
    if (isIndexedTagValue(val)) return true;
  }
  return false;
};

/**
 * 1 件のリポストで、JSON として走査してよい残りの長さ（UTF-16 の単位）。入れ子の全段で共有する。
 * 入れ子の content は親の content の中の重ならない部分だが、1 段で 2 個（最初と最後）追うので、
 * 段ごとに上限を置くと走査の量は段数倍になる。合計に上限を置き、1 件で 64KB を 1 回走査するのと
 * 同じ程度に抑える。
 */
let budget = 0;

/**
 * content（長さは上限以下）が保護イベントを埋め込んでいるか。depth は調べる残りの段数。
 * @param {string} content
 * @param {number} depth
 * @returns {boolean}
 */
const embedsAt = (content, depth) => {
  if (includesDashTag(content)) return true;
  const text = content.trim();
  if (text.charCodeAt(0) !== 0x7b) return false; // {
  if (!mayNameDash(text)) return false;
  // 予算を使い切ったら、strfry と同じ文字列検索（上）だけにする。普通のリポストは数 KB なので、
  // ここに来るのは 32KB を超える content を入れ子にしたものくらい
  if (text.length > budget) return false;
  budget -= text.length;
  const event = scanEventJson(text);
  if (event === null) return false;
  if (event.protectedTag) return true;
  return depth > 1 && event.reposted.some((c) => embedsAt(c, depth - 1));
};

/**
 * リポスト（kind 6 / 16）の content に保護イベントが埋め込まれているか。strfry と同じ文字列検索を
 * 先にして、掛からないときだけ JSON として調べる。埋め込まれたイベントがさらにリポストなら、その
 * content も調べる（MAX_REPOST_DEPTH 段まで、走査する長さは全段の合計で MAX_SCANNED_LENGTH まで）。
 * @param {unknown} content
 * @returns {boolean}
 */
export const embedsProtectedEvent = (content) => {
  if (typeof content !== "string") return false;
  if (content.length > MAX_PARSED_REPOST_CONTENT_LENGTH) {
    return includesDashTag(content);
  }
  budget = MAX_SCANNED_LENGTH;
  return embedsAt(content, MAX_REPOST_DEPTH);
};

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
