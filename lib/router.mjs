// strfry router で送らない・受け取らないイベントの検査（送信 pluginUp・受信 pluginDown の両方）。依存なし。
//
// router はリレーどうしでイベントを写すので、次のものは写さない:
//   1. NIP-70 の保護イベントと、それを埋め込んだリポスト（lib/nip70.mjs。msg は strfry の relay と同じ。
//      リポストの判定は strfry より広い）
//   2. 一時イベント（NIP-01: kind 20000〜29999）。リレーは保存せず、その時つながっている購読者に
//      配るだけのもの。strfry は一時イベントも一定時間（ephemeralEventsLifetimeSeconds）DB に置き、
//      router は DB に入った新しいイベントをすべて送るので、kind の絞り込みの無い stream では
//      一時イベントの洪水をそのまま別のリレーへ送り、受け取ってしまう。strfry の filter は
//      「この kind 以外」を書けないので、ここで落とす。NIP-42 の AUTH（kind 22242）、NIP-46 の
//      リモート署名（24133）、NIP-47 の Wallet Connect（23194〜23197）、NIP-43 の参加の要求・招待・
//      退出（28934〜28936）などもこれに含まれる
//   3. 送られたリレーの中だけで意味を持つイベント（relay-local）:
//      - NIP-29（リレーのグループ）: h タグの付いたイベント（グループの中の投稿・モデレーション
//        9000〜9020・参加 9021・退出 9022 など。グループはそれを持つリレーの中にしかない）と、
//        リレーが自分の鍵で署名するグループの情報（kind 39000〜39009。39000 メタデータ・39001 管理者・
//        39002 メンバー・39003 役割）
//      - NIP-43（リレーの参加者）: リレーが署名する参加者の一覧（kind 13534）、参加者の追加・
//        削除（8000・8001）、役割の定義（33534。addressable）。NIP-43 はこれらに NIP-70 の `-` タグを
//        求めるが、付いていなくても落とす。参加者が自分で署名する kind 10010 は写す
//   4. DM: NIP-04 の kind 4 と NIP-59 のギフトラップ kind 1059（NIP-17 の DM もこれに包まれる）。
//      読み出しを当事者に限っていない相手へ写すと、誰が誰にいつ送ったかが誰でも読めるようになる
//
// NIP-62 の消去の要求（kind 62）は写す（docs/router.md）。

import { nip70Violation } from "./nip70.mjs";

export const MSG_EPHEMERAL = "blocked: ephemeral events are not routed";
export const MSG_NIP29_GROUP = "blocked: NIP-29 group events are not routed";
export const MSG_NIP43_MEMBERSHIP =
  "blocked: NIP-43 relay membership events are not routed";
export const MSG_DIRECT_MESSAGE = "blocked: direct messages are not routed";

/** @param {any} kind */
export const isEphemeralKind = (kind) => 20000 <= kind && kind < 30000;

/** NIP-29 でリレーが署名するグループの情報（39000〜39009） @param {any} kind */
const isNip29RelayKind = (kind) => 39000 <= kind && kind <= 39009;

/**
 * NIP-43 でリレーが署名する参加者の一覧・追加・削除・役割の定義。
 * kind は `===` で比べる（文字列の kind は当たらない）。kind が整数でないイベントは、ここを通っても
 * strfry が不正なイベントとして書き込まない・送らないので、ほかの範囲の比較（文字列も数として比べる）との
 * 違いで結果は変わらない。
 * @param {any} kind
 */
const isNip43RelayKind = (kind) =>
  kind === 13534 || kind === 8000 || kind === 8001 || kind === 33534;

/**
 * DM（NIP-04 kind 4・NIP-59 のギフトラップ kind 1059）。`===` で比べる理由は isNip43RelayKind と同じ。
 * @param {any} kind
 */
const isDirectMessageKind = (kind) => kind === 4 || kind === 1059;

/**
 * NIP-29 の h タグ（名前が "h" のタグ）を持つか。
 * @param {unknown} tags
 */
const hasGroupTag = (tags) => {
  if (!Array.isArray(tags)) return false;
  for (const tag of tags) {
    if (Array.isArray(tag) && tag[0] === "h") return true;
  }
  return false;
};

/**
 * router で写さないイベントなら reject の msg を返す。写してよければ null。
 * NIP-70 の検査が先（今までと同じ msg を返す）。
 * @param {any} event
 * @returns {string | null}
 */
export const routerViolation = (event) => {
  const nip70 = nip70Violation(event);
  if (nip70 !== null) return nip70;
  if (event === null || typeof event !== "object") return null;
  const kind = event.kind;
  if (isEphemeralKind(kind)) return MSG_EPHEMERAL;
  if (isNip29RelayKind(kind) || hasGroupTag(event.tags)) return MSG_NIP29_GROUP;
  if (isNip43RelayKind(kind)) return MSG_NIP43_MEMBERSHIP;
  if (isDirectMessageKind(kind)) return MSG_DIRECT_MESSAGE;
  return null;
};
