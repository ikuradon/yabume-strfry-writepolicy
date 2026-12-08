// ioredis のスタブ。passport-<pubkey> の問い合わせに、キーと要求の通し番号（requests.mjs）から決定的に
// 期限内・期限切れ・ちょうど今（境界）・1ms 前・無し・エラー・遅延（実時間で少し待つ）・応答なし
// （strfry の期限切れになる）を返す。問い合わせのたびに偽の時計を 1ms 進める。
// 新実装は結果がパスポートによらないときは問い合わせないので、問い合わせの通し番号ではなく要求の番号で
// 答えを決める（同じ要求には新旧で同じ答え）。問い合わせる位置や時刻を取る位置が違えば、期限の境界の
// 答えで結果が変わるので比較で見つかる。

import { advance, now } from "./clock.mjs";
import { hash } from "./hash.mjs";
import { requestIndex } from "./requests.mjs";

const SLOW_MS = Number(process.env.STUB_REDIS_SLOW_MS ?? 5);

/** @param {number} ms */
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export class Redis {
  /** @param {string} key */
  async get(key) {
    const n = requestIndex();
    const t = now();
    advance(1);
    const bucket = hash(`${key}:${n}`) % 100;
    if (bucket < 15) return String(t + 86400000); // 期限内
    if (bucket < 25) return String(t - 86400000); // 期限切れ
    if (bucket < 35) return String(t); // ちょうど今（旧版は問い合わせの前の時刻と比べるので期限内）
    if (bucket < 40) return String(t - 1); // 1ms 前（期限切れ）
    if (bucket < 45) throw new Error(`stub: redis error for ${key}`);
    if (bucket < 48) {
      await sleep(SLOW_MS);
      return String(t + 86400000);
    }
    if (bucket < 49) return new Promise(() => {}); // 応答なし
    return null;
  }
}
