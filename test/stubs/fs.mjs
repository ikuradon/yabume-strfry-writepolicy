// node:fs の代わり。GeoLite2 の .mmdb の読み込みだけ空のバッファを返す（GeoIP はスタブなので中身は使わない）。
import fs from "node:fs";

export * from "node:fs";
export default fs;

/** @type {typeof fs.readFileSync} */
export const readFileSync = /** @type {any} */ (
  (/** @type {any} */ path, /** @type {any} */ ...rest) =>
    String(path).endsWith(".mmdb")
      ? Buffer.alloc(0)
      : fs.readFileSync(path, ...rest)
);
