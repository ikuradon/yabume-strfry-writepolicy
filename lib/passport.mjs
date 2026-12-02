// パスポート（Redis の passport-<pubkey> に有効期限が入っている pubkey は無条件に受け付ける）。

/**
 * @param {{ get: (key: string) => Promise<string | null> }} redis
 * @returns {(pubkey: string) => Promise<boolean | undefined>}
 */
export const createPassportChecker = (redis) => async (pubkey) => {
  const key = `passport-${pubkey}`;
  const current = new Date();
  /** @type {any} */
  let value;
  try {
    value = await redis.get(key);
  } catch (err) {
    console.error(err);
    return false;
  }
  // 比較は旧実装のまま（文字列と Date を数値として比べる）
  if (value >= current) return true;
};
