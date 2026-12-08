// GeoLite2（ASN・国）の検索。

import { readFileSync } from "node:fs";
import { AddressNotFoundError, Reader } from "@maxmind/geoip2-node";

/** @typedef {import("./policy.mjs").GeoLookup} GeoLookup */
/** @typedef {{ report: (method: string, ipAddress: string, message: string) => void }} GeoIpFailureLogger */

/**
 * lookup は、見つからない（AddressNotFoundError）ときは失敗のログを出して undefined を返す。
 * ほかの例外（IP として読めないなど）はそのまま投げる。
 * peek は lookup と同じ結果を返すが、見つからなくてもログを出さない（lib/policy.mjs が、結果がログの
 * 有無に関わらないかを先に確かめるために使う）。
 * 結果は IP ごとに覚え、lookup と peek で共有する（GeoLite2 の検索は 1 件 15〜60µs かかり、同じ IP からの
 * 書き込みが多いため）。見つからなかった IP も覚えるが、ログは旧実装と同じく lookup のたびに
 * failureLogger に渡す（抑制は failureLogger の役目）。
 * @param {any} reader
 * @param {"asn" | "country"} method
 * @param {GeoIpFailureLogger} failureLogger
 * @param {{ cacheSize?: number }} [options]
 * @returns {{ lookup: GeoLookup, peek: GeoLookup }}
 */
export const createGeoLookup = (
  reader,
  method,
  failureLogger,
  { cacheSize = 10000 } = {},
) => {
  const search = reader[method].bind(reader);
  /** @type {Map<string, { record: any } | { notFound: string }>} */
  const cache = new Map();

  /** @param {string} ipAddress */
  const entryOf = (ipAddress) => {
    let entry = cache.get(ipAddress);
    if (entry === undefined) {
      try {
        entry = { record: search(ipAddress) };
      } catch (error) {
        if (!(error instanceof AddressNotFoundError)) throw error;
        entry = { notFound: error.message };
      }
      if (cache.size >= cacheSize) cache.clear();
      cache.set(ipAddress, entry);
    }
    return entry;
  };

  return {
    lookup: (ipAddress) => {
      const entry = entryOf(ipAddress);
      if ("record" in entry) return entry.record;
      failureLogger.report(method, ipAddress, entry.notFound);
      return undefined;
    },
    peek: (ipAddress) => {
      const entry = entryOf(ipAddress);
      return "record" in entry ? entry.record : undefined;
    },
  };
};

/**
 * @param {string} dir GeoLite2-ASN.mmdb と GeoLite2-Country.mmdb のあるディレクトリ
 * @param {GeoIpFailureLogger} failureLogger
 */
export const openGeoIp = (dir, failureLogger) => {
  const asnReader = Reader.openBuffer(readFileSync(`${dir}/GeoLite2-ASN.mmdb`));
  const countryReader = Reader.openBuffer(
    readFileSync(`${dir}/GeoLite2-Country.mmdb`),
  );
  const asn = createGeoLookup(asnReader, "asn", failureLogger);
  const country = createGeoLookup(countryReader, "country", failureLogger);
  return {
    lookupAsn: asn.lookup,
    peekAsn: asn.peek,
    lookupCountry: country.lookup,
    peekCountry: country.peek,
  };
};
