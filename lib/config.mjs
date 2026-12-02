// 判断に使う設定とリスト。
//
// 注意: リストはプレーンなオブジェクトのまま `list[key]` で引く（Set や Map にしない）。
// 旧実装と判断を完全に一致させるため（キーの文字列化や、プロトタイプのプロパティ名
// "constructor" などが真になる挙動も含めて同じにしている）。

/** @typedef {Readonly<Record<string, true>>} Lookup */

export const rateLimitOpts = Object.freeze({
  points: 100,
  duration: 1 * 60,
});

/** 国・ASN を問わず受け付ける kind。 @type {Lookup} */
export const kindAllowList = {
  0: true,
  2: true,
  3: true,
  5: true,
  // 6: true,
  7: true,
  8: true,
  1984: true,
  9735: true,
  10000: true,
  10001: true,
  10002: true,
  30000: true,
  30001: true,
  30008: true,
  30009: true,
};

/** 無条件に受け付ける接続元（CIDR）。 */
export const ipAllowList = Object.freeze([
  "127.0.0.0/8",
  "192.168.0.0/16",
  "172.16.0.0/12",
  "10.0.0.0/8",
  "fd00::/8",
]);

/** @type {Lookup} */
export const pubkeyAllowList = {
  b707d6be7fd9cc9e1aee83e81c3994156cfcf74ded5b09111930fdeeeb5a0c20: true, // It's me!
  "5e60b446e11a140b177522531f9ef2af6d0aa165a1a34e9727fc89b7df9c17e5": true, // test
};

/** @type {Lookup} */
export const pubkeyDenyList = {
  f1ea91eeab7988ed00e3253d5d50c66837433995348d7d97f968a0ceb81e0929: true,
  "3899d9c7ff699f188b2f831b4fd6045745ba772e69d3ee38b04befd9f01ef857": true,
};

/** @type {Lookup} */
export const asnAllowList = {
  // 14618: true, // AWS
};

/** @type {Lookup} */
export const asnDenyList = {
  16509: true, // Hosting AWS https://ipinfo.io/AS16509
  132825: true, // VPN MYTEK TRADING PTY LTD https://ipinfo.io/132825
  212238: true, // Hosting Datacamp Limited https://ipinfo.io/AS212238
  45102: true, // Alibaba (US) Technology Co., Ltd. https://ipinfo.io/AS45102
  10010: true, // TOKAI Communications Corporation https://ipinfo.io/AS10010
  61112: true, // AkileCloud Network https://ipinfo.io/AS61112
};

/** @type {Lookup} */
export const countryAllowList = {
  JP: true, // JP only relay
};
