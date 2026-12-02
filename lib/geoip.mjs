// GeoLite2（ASN・国）の検索。

import { readFileSync } from "node:fs";
import { AddressNotFoundError, Reader } from "@maxmind/geoip2-node";

/** @typedef {import("./policy.mjs").GeoLookup} GeoLookup */
/** @typedef {{ report: (method: string, ipAddress: string, message: string) => void }} GeoIpFailureLogger */

/**
 * 見つからない（AddressNotFoundError）ときは undefined を返し、失敗のログを deferred に積む。
 * ほかの例外（IP として読めないなど）はそのまま投げる。
 * 結果は IP ごとに覚える（GeoLite2 の検索は 1 件 15〜60µs かかり、同じ IP からの書き込みが多いため）。
 * 見つからなかった IP も覚えるが、ログは毎回積む（抑制は failureLogger の役目）。
 * @param {any} reader
 * @param {"asn" | "country"} method
 * @param {GeoIpFailureLogger} failureLogger
 * @param {{ cacheSize?: number }} [options]
 * @returns {GeoLookup}
 */
export const createGeoLookup = (
  reader,
  method,
  failureLogger,
  { cacheSize = 10000 } = {},
) => {
  const lookup = reader[method].bind(reader);
  /** @type {Map<string, { record: any } | { notFound: string }>} */
  const cache = new Map();

  return (ipAddress, deferred) => {
    let entry = cache.get(ipAddress);
    if (entry === undefined) {
      try {
        entry = { record: lookup(ipAddress) };
      } catch (error) {
        if (!(error instanceof AddressNotFoundError)) throw error;
        entry = { notFound: error.message };
      }
      if (cache.size >= cacheSize) cache.clear();
      cache.set(ipAddress, entry);
    }
    if ("record" in entry) return entry.record;
    const message = entry.notFound;
    deferred.push(() => failureLogger.report(method, ipAddress, message));
    return undefined;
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
  return {
    lookupAsn: createGeoLookup(asnReader, "asn", failureLogger),
    lookupCountry: createGeoLookup(countryReader, "country", failureLogger),
  };
};
