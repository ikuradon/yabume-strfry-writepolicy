// 比較の基準: 高速経路（Redis を引く前の判断）を入れる前の lib/policy.mjs（7be18fe）をそのまま写したもの。
// test/policy-equivalence.test.mjs で、新しい lib/policy.mjs と判断（action と msg）・GeoIP の失敗ログ・
// Redis の問い合わせの要否が食い違わないことを確かめるために使う。あとから足した判断の
// 「直接の書き込みの、保護イベントを埋め込んだリポストの reject」のほかは手を入れない。

// 書き込みの判断。外部（GeoIP・Redis・rate limit）は deps で受け取る（テストで差し替えるため）。
//
// 判断の結果（action と msg）は旧実装（d4183db の app.mjs）と同じ。各段階の順序（Redis への問い合わせの
// 位置と、その時刻を取る位置を含む）も旧実装のまま。違いは:
//   - sourceType=Stream（router 経由）の NIP-70 の検査を足した
//   - 想定外の type に、応答せずに終わる代わりに reject で応答する（plugin-io.mjs も参照）

import {
  asnAllowList,
  asnDenyList,
  countryAllowList,
  kindAllowList,
  pubkeyAllowList,
  pubkeyDenyList,
} from "../../lib/config.mjs";
import { nip70Violation, repostEmbedViolation } from "../../lib/nip70.mjs";

/** @typedef {import("../../lib/plugin-io.mjs").Verdict} Verdict */
/** @typedef {import("../../lib/plugin-io.mjs").PluginRequest} PluginRequest */

/** @type {Verdict} */
const ACCEPT = Object.freeze({ action: "accept" });

/** @param {string} msg @returns {Verdict} */
const reject = (msg) => ({ action: "reject", msg });

/** @param {any} kind */
const isChatKind = (kind) => kind === 4 || (40 <= kind && kind <= 49);

/** @param {any} kind */
const isEphemeralKind = (kind) => 20000 <= kind && kind < 30000;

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
 */

/**
 * @param {PolicyDeps} deps
 * @returns {(req: PluginRequest) => Promise<Verdict | null>}
 */
export const createReferencePolicy = (deps) => {
  const {
    chatDeny,
    isRateLimited,
    isLocalIp,
    isPassportHolder,
    lookupAsn,
    lookupCountry,
  } = deps;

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
      return reject("error: unexpected request type");
    }

    if (await isRateLimited(event.pubkey)) {
      return reject(
        `blocked: pubkey ${event.pubkey} is rate limited. Please slow down.`,
      );
    }

    const repost = repostEmbedViolation(event);
    if (repost !== null) return reject(repost);

    if (isLocalIp(req.sourceInfo)) return ACCEPT;

    // 旧実装と同じく、ここで必ず Redis に問い合わせる（遅いときは応答も遅れ、strfry の期限切れで
    // reject になる。時刻は問い合わせの前に取る）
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
