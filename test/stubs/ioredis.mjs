// ioredis のスタブ。passport-<pubkey> の値を pubkey から決定的に返す（期限内・期限切れ・無し・エラー）。

import { hash } from "./hash.mjs";

export class Redis {
  /** @param {string} key */
  async get(key) {
    const h = hash(key) % 5;
    if (h === 0) return String(Date.now() + 86400000);
    if (h === 1) return String(Date.now() - 86400000);
    if (h === 2) throw new Error(`stub: redis error for ${key}`);
    return null;
  }
}
