// pubkey ごとの書き込みの rate limit（プロセス内のメモリ）。

import { RateLimiterMemory } from "rate-limiter-flexible";

/**
 * @param {{ points: number, duration: number }} opts
 * @returns {(pubkey: string) => Promise<boolean>}
 */
export const createRateLimit = (opts) => {
  const rateLimiter = new RateLimiterMemory(opts);
  return (pubkey) =>
    rateLimiter.consume(pubkey, 1).then(
      () => false,
      () => true,
    );
};
