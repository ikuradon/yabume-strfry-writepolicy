// GeoLite2 から、海外（JP 以外）で拒否リストに無い ASN の IP を n 個探し、カンマ区切りで出す（合成の接続元）。
//   node harness/ips.mjs <maxmind のディレクトリ> [n]
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Reader } from "@maxmind/geoip2-node";
import { asnDenyList } from "../lib/config.mjs";

const dir = process.argv[2];
const n = Number(process.argv[3] ?? 64);
const country = Reader.openBuffer(
  readFileSync(join(dir, "GeoLite2-Country.mmdb")),
);
const asn = Reader.openBuffer(readFileSync(join(dir, "GeoLite2-ASN.mmdb")));
const found = [];
let x = 20261209;
while (found.length < n) {
  x = (Math.imul(x, 1103515245) + 12345) >>> 0;
  const ip = `${1 + (x % 223)}.${(x >>> 8) & 255}.${(x >>> 16) & 255}.${(x >>> 3) & 255}`;
  try {
    if (country.country(ip).country?.isoCode === "JP") continue;
    if (asnDenyList[asn.asn(ip).autonomousSystemNumber]) continue;
    found.push(ip);
  } catch {
    // 見つからない
  }
}
console.log(found.join(","));
