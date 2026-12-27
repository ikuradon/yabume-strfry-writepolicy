// 消去の要求（kind 62）を、要求を持つほかのリレーから集め続ける。入口は requests.mjs。
//
// router は、つながっている間に来たものしか受け取らない。その間に漏れたものを、起動したときと 1 日 1 回、
// strfry sync（NIP-77）で補う。署名は strfry が確かめ、relay の write policy も通る。同じものは増えない。
// 応答の無い相手でも sync は終わらないので、期限で止める（lib/strfry-cli.mjs）。
//
// ログは件数だけ（公開鍵・id を出さない）。

import { VANISH_KIND } from "./vanish.mjs";

const MINUTES_OK = 24 * 60;
const MINUTES_ERROR = 10;
const FILTER = { kinds: [VANISH_KIND] };

/**
 * 1 回分。前と後の件数を数える（added には、その間に router から入ったものも含む）。
 * @param {import("./strfry-cli.mjs").Strfry} strfry
 * @param {string} url
 */
export const syncRequests = async (strfry, url) => {
  const count = async () => {
    let n = 0;
    await strfry.scan(FILTER, () => {
      n++;
    });
    return n;
  };
  const before = await count();
  await strfry.syncDown(url, FILTER);
  const stored = await count();
  return { requests: "synced", stored, added: stored - before };
};

/**
 * 版が切り替わるまで繰り返す。
 * @param {object} deps
 * @param {import("./strfry-cli.mjs").Strfry} deps.strfry
 * @param {string} deps.url
 * @param {(line: object) => void} deps.log
 * @param {() => Promise<unknown>} deps.minute 1 分待つ
 * @param {() => boolean} deps.isReplaced
 */
export const runRequests = async ({ strfry, url, log, minute, isReplaced }) => {
  for (;;) {
    let minutes = MINUTES_OK;
    try {
      log(await syncRequests(strfry, url));
    } catch (error) {
      minutes = MINUTES_ERROR;
      log({ requests: "error", error: /** @type {Error} */ (error).message });
    }
    for (; minutes > 0; minutes--) {
      await minute();
      if (isReplaced()) return log({ requests: "new_release" });
    }
  }
};
