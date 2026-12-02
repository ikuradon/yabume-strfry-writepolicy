// 書き込みの判断。外部（GeoIP・Redis・rate limit）は deps で受け取る（テストで差し替えるため）。
//
// 判断の結果（action と msg）は旧実装（d4183db の app.mjs）と同じ。違いは:
//   - sourceType=Stream（router 経由）の NIP-70 の検査を足した
//   - Redis（パスポート）の問い合わせを、結果が変わりうるとき（拒否になるとき、
//     または GeoIP の失敗ログを出すかどうかが決まるとき）だけにした

import {
  asnAllowList,
  asnDenyList,
  countryAllowList,
  kindAllowList,
  pubkeyAllowList,
  pubkeyDenyList,
} from "./config.mjs";
import { nip70Violation } from "./nip70.mjs";

/** @typedef {import("./plugin-io.mjs").Verdict} Verdict */
/** @typedef {import("./plugin-io.mjs").PluginRequest} PluginRequest */

/** @type {Verdict} */
const ACCEPT = Object.freeze({ action: "accept" });

/** @param {string} msg @returns {Verdict} */
const reject = (msg) => ({ action: "reject", msg });

/** @param {any} kind */
const isChatKind = (kind) => kind === 4 || (40 <= kind && kind <= 49);

/** @param {any} kind */
const isEphemeralKind = (kind) => 20000 <= kind && kind < 30000;

/**
 * GeoIP の検索。見つからないときは undefined を返す。検索失敗のログは直接出さず
 * deferred に積む（出すかどうかはパスポートの確認のあとで決まるため）。
 * @typedef {(ip: string, deferred: Array<() => void>) => any} GeoLookup
 */

/**
 * @typedef {object} PolicyDeps
 * @property {boolean} chatDeny CHAT=deny（DM・チャンネルの kind を拒否）
 * @property {(pubkey: string) => Promise<boolean>} isRateLimited
 * @property {(ip: string) => boolean} isLocalIp
 * @property {(pubkey: string) => Promise<boolean | undefined>} isPassportHolder
 * @property {GeoLookup} lookupAsn
 * @property {GeoLookup} lookupCountry
 */

/**
 * ASN・kind・国による判断（パスポートを持たない場合の結果）。
 * GeoIP の検索が投げた例外は呼び出し側に返す（パスポートを持つなら旧実装では検索自体をしないため）。
 * @param {PluginRequest} req
 * @param {PolicyDeps} deps
 * @param {Array<() => void>} deferred
 * @returns {Verdict}
 */
const geoVerdict = (req, { lookupAsn, lookupCountry }, deferred) => {
  const asnNumber = lookupAsn(req.sourceInfo, deferred)?.autonomousSystemNumber;
  if (asnDenyList[asnNumber]) {
    return reject(`blocked: ASN ${asnNumber} not allowed`);
  }
  if (kindAllowList[req.event.kind]) return ACCEPT;
  if (isEphemeralKind(req.event.kind)) return ACCEPT;
  if (asnAllowList[asnNumber]) return ACCEPT;

  const countryCode = lookupCountry(req.sourceInfo, deferred)?.country?.isoCode;
  if (!countryAllowList[countryCode]) {
    return reject(`blocked: Country ${countryCode ?? "unknown"} not allowed`);
  }
  return ACCEPT;
};

/**
 * @param {PolicyDeps} deps
 * @returns {(req: PluginRequest) => Promise<Verdict | null>}
 */
export const createWritePolicy = (deps) => {
  const { chatDeny, isRateLimited, isLocalIp, isPassportHolder } = deps;

  return async (req) => {
    const event = req.event;

    if (chatDeny && isChatKind(event.kind)) {
      return reject("blocked: Event not allowed");
    }

    if (req.type === "lookback") return null;

    if (pubkeyDenyList[event.pubkey]) {
      return reject(`blocked: pubkey ${event.pubkey} not allowed`);
    }

    // router 経由（相手のリレーから受け取ったイベント）
    if (req.sourceType === "Stream") {
      const violation = nip70Violation(event);
      return violation === null ? ACCEPT : reject(violation);
    }

    if (req.type !== "new") {
      console.error("unexpected request type"); // will appear in strfry logs
      return null;
    }

    if (await isRateLimited(event.pubkey)) {
      return reject(
        `blocked: pubkey ${event.pubkey} is rate limited. Please slow down.`,
      );
    }

    if (isLocalIp(req.sourceInfo)) return ACCEPT;

    // 旧実装ではパスポートの確認がこの前にあるが、どちらも accept なので順序は結果に影響しない
    if (pubkeyAllowList[event.pubkey]) return ACCEPT;

    /** @type {Array<() => void>} */
    const deferred = [];
    /** @type {Verdict | undefined} */
    let verdict;
    let failure;
    let failed = false;
    try {
      verdict = geoVerdict(req, deps, deferred);
    } catch (error) {
      failed = true;
      failure = error;
    }

    // パスポートを持つなら accept。結果が accept で、出すべきログも無いなら確認は要らない
    if (!failed && verdict === ACCEPT && deferred.length === 0) return ACCEPT;
    if (await isPassportHolder(event.pubkey)) return ACCEPT;

    for (const log of deferred) log();
    if (failed) throw failure;
    return /** @type {Verdict} */ (verdict);
  };
};
