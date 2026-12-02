// 接続元がローカル（ipAllowList の CIDR）か。
//
// 判定は旧実装と同じく ip-cidr の contains に任せる（ip-cidr / ip-address には、IPv4 の CIDR と
// IPv6 のアドレス（またはその逆）を同じアドレス空間として比べる既知の問題があるが、判断を
// 変えないためそのままにしている。docs/deploy.md の「既知の問題」を参照）。
// 旧実装は 1 件ごとに CIDR を作り直していたので、作るのは起動時の 1 回にし、結果を IP ごとに覚える。

import IPCIDR from "ip-cidr";

/**
 * @param {readonly string[]} cidrs
 * @param {{ cacheSize?: number }} [options]
 * @returns {(ip: string) => boolean}
 */
export const createLocalIpMatcher = (cidrs, { cacheSize = 10000 } = {}) => {
  const ranges = cidrs
    .filter((value) => IPCIDR.isValidCIDR(value))
    .map((value) => new IPCIDR(value));
  /** @type {Map<string, boolean>} */
  const cache = new Map();

  return (ip) => {
    const cached = cache.get(ip);
    if (cached !== undefined) return cached;
    const result = ranges.some((cidr) => cidr.contains(ip));
    if (cache.size >= cacheSize) cache.clear();
    cache.set(ip, result);
    return result;
  };
};
