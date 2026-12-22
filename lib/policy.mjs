// 書き込みの判断。外部（GeoIP・Redis・rate limit）は deps で受け取る（テストで差し替えるため）。
//
// 判断の結果（action と msg）は旧実装（d4183db の app.mjs）と同じ。違いは:
//   - sourceType=Stream（router 経由）の検査を足した（NIP-70・一時イベント・relay-local・DM。lib/router.mjs）
//   - 直接の書き込み（Stream 以外の new）で、保護イベントを埋め込んだリポストを reject する（lib/nip70.mjs
//     の repostEmbedViolation）。ローカル IP からも拒否する。content を走査するので rate limit の後で調べる
//     （rate limit はプロセス内のメモリで、制限中の pubkey には走査させない）。保護イベントそのもの
//     は、NIP-42 の AUTH で本人か確かめる strfry 本体に任せる（プラグインで落とすと本人の書き込みも落ちる）
//   - 想定外の type に、応答せずに終わる代わりに reject で応答する（plugin-io.mjs も参照）
//   - Redis（パスポート）の答えで結果が変わらないときは、Redis に問い合わせない（canAcceptWithoutPassport）
//   - 消去の要求（NIP-62）をした人の、要求の時刻までのイベントを reject する（lib/vanish.mjs。記録の
//     ファイルが無ければ何も変わらない）
//
// Redis に問い合わせるときの位置とその時刻を取る位置、GeoIP の失敗ログを出す位置と回数は旧実装のまま。

import {
  asnAllowList,
  asnDenyList,
  countryAllowList,
  kindAllowList,
  pubkeyAllowList,
  pubkeyDenyList,
} from "./config.mjs";
import { repostEmbedViolation } from "./nip70.mjs";
import { isEphemeralKind, routerViolation } from "./router.mjs";

/** @typedef {import("./plugin-io.mjs").Verdict} Verdict */
/** @typedef {import("./plugin-io.mjs").PluginRequest} PluginRequest */

/** @type {Verdict} */
const ACCEPT = Object.freeze({ action: "accept" });

/** @param {string} msg @returns {Verdict} */
const reject = (msg) => ({ action: "reject", msg });

/** @param {any} kind */
const isChatKind = (kind) => kind === 4 || (40 <= kind && kind <= 49);

/**
 * GeoIP の検索。見つからないときは undefined を返す（失敗のログは検索側で出す）。
 * @typedef {(ip: string) => any} GeoLookup
 */

/**
 * @typedef {object} PolicyDeps
 * @property {boolean} chatDeny CHAT=deny（DM・チャンネルの kind を拒否）
 * @property {(pubkey: string) => Promise<boolean>} isRateLimited
 * @property {(ip: string) => boolean} isLocalIp
 * @property {(pubkey: string) => Promise<boolean | undefined>} isPassportHolder
 * @property {GeoLookup} lookupAsn
 * @property {GeoLookup} lookupCountry
 * @property {GeoLookup} peekAsn lookupAsn と同じ結果だが、見つからなくても失敗のログを出さない
 * @property {GeoLookup} peekCountry lookupCountry と同じ結果だが、見つからなくても失敗のログを出さない
 * @property {import("./vanish.mjs").VanishCheck} [vanish] 消去の要求（NIP-62）の検査
 */

/**
 * @param {PolicyDeps} deps
 * @returns {(req: PluginRequest) => Promise<Verdict | null>}
 */
export const createWritePolicy = (deps) => {
  const {
    chatDeny,
    isRateLimited,
    isLocalIp,
    isPassportHolder,
    lookupAsn,
    lookupCountry,
    peekAsn,
    peekCountry,
    vanish,
  } = deps;

  /**
   * パスポートを持っていなくても、パスポートの後の段階（pubkey の許可リスト・ASN・kind・国）で
   * accept になるか。true なら旧実装の結果はパスポートの有無によらず accept なので、Redis を引かない。
   *
   * 旧実装でパスポートの後に失敗のログが出たり例外が出たりする場合（GeoIP で見つからない・IP として
   * 読めない）は、パスポートの有無でログや結果が変わるので false にして、旧実装と同じ順で判断する。
   * GeoIP の結果は IP ごとに覚えている（lib/geoip.mjs）ので、後で lookupAsn・lookupCountry を
   * 引き直しても検索はしない。
   * @param {any} event
   * @param {string} ip
   */
  const canAcceptWithoutPassport = (event, ip) => {
    if (pubkeyAllowList[event.pubkey]) return true;
    try {
      const asn = peekAsn(ip);
      if (asn === undefined) return false;
      const asnNumber = asn.autonomousSystemNumber;
      if (asnDenyList[asnNumber]) return false;
      if (kindAllowList[event.kind]) return true;
      if (isEphemeralKind(event.kind)) return true;
      if (asnAllowList[asnNumber]) return true;
      const country = peekCountry(ip);
      if (country === undefined) return false;
      return Boolean(countryAllowList[country.country?.isoCode]);
    } catch {
      return false;
    }
  };

  return async (req) => {
    const event = req.event;

    if (chatDeny && isChatKind(event.kind)) {
      return reject("blocked: Event not allowed");
    }

    if (req.type === "lookback") return null;

    // このリレーへの消去の要求を、書き込みを断っている人からも受け付ける設定のとき（rate limit はかける）
    const openRequest = vanish?.opensRequest(event) ?? false;

    if (!openRequest && pubkeyDenyList[event.pubkey]) {
      return reject(`blocked: pubkey ${event.pubkey} not allowed`);
    }

    // 消えた人のイベントは、どの経路からも受け取らない（rate limit や Redis より先に落とす）
    const vanished = vanish?.violation(event) ?? null;
    if (vanished !== null) return reject(vanished);

    // router 経由（相手のリレーから受け取ったイベント）。NIP-70 の保護イベント・一時イベント・
    // 送られたリレーの中だけで意味を持つイベント・DM は受け取らない（lib/router.mjs）
    if (req.sourceType === "Stream") {
      const violation = routerViolation(event);
      return violation === null ? ACCEPT : reject(violation);
    }

    if (req.type !== "new") {
      console.error("unexpected request type"); // will appear in strfry logs
      return reject("error: unexpected request type");
    }

    if (await isRateLimited(event.pubkey)) {
      return reject(
        `blocked: pubkey ${event.pubkey} is rate limited. Please slow down.`,
      );
    }

    if (openRequest) return ACCEPT;

    // 保護イベントを埋め込んだリポスト（NIP-70）。strfry 本体の文字列検索に掛からない埋め込みもある
    const repost = repostEmbedViolation(event);
    if (repost !== null) return reject(repost);

    if (isLocalIp(req.sourceInfo)) return ACCEPT;

    if (canAcceptWithoutPassport(event, req.sourceInfo)) return ACCEPT;

    // 結果がパスポートで変わるときだけ、旧実装と同じくここで Redis に問い合わせる（遅いときは応答も
    // 遅れ、strfry の期限切れで reject になる。時刻は問い合わせの前に取る）
    if (await isPassportHolder(event.pubkey)) return ACCEPT;

    if (pubkeyAllowList[event.pubkey]) return ACCEPT;

    const asnNumber = lookupAsn(req.sourceInfo)?.autonomousSystemNumber;
    if (asnDenyList[asnNumber]) {
      return reject(`blocked: ASN ${asnNumber} not allowed`);
    }
    if (kindAllowList[event.kind]) return ACCEPT;
    if (isEphemeralKind(event.kind)) return ACCEPT;
    if (asnAllowList[asnNumber]) return ACCEPT;

    const countryCode = lookupCountry(req.sourceInfo)?.country?.isoCode;
    if (!countryAllowList[countryCode]) {
      return reject(`blocked: Country ${countryCode ?? "unknown"} not allowed`);
    }
    return ACCEPT;
  };
};
