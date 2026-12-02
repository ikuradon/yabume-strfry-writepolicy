// @maxmind/geoip2-node のスタブ。IP から決定的に ASN・国を返す。
// 実物と同じく、見つからなければ AddressNotFoundError、IP として読めなければ別の例外を投げる。

import { isIP } from "node:net";
import { hash } from "./hash.mjs";

export class AddressNotFoundError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = "AddressNotFoundError";
  }
}

export const ASNS = [2516, 4713, 17676, 16509, 132825, 45102, 14618, 15169];
const COUNTRIES = ["JP", "JP", "JP", "US", "DE", null];

/** @param {string} ip @param {string} salt */
const check = (ip, salt) => {
  if (typeof ip !== "string" || isIP(ip) === 0) {
    throw new Error(`stub: ${String(ip)} is not a valid IP address`);
  }
  const h = hash(salt + ip);
  if (h % 9 === 0) {
    throw new AddressNotFoundError(`The address ${ip} is not in the database.`);
  }
  return h;
};

const reader = {
  /** @param {string} ip */
  asn(ip) {
    const h = check(ip, "asn:");
    return {
      autonomousSystemNumber: ASNS[(h >>> 4) % ASNS.length],
      ipAddress: ip,
    };
  },
  /** @param {string} ip */
  country(ip) {
    const h = check(ip, "country:");
    const isoCode = COUNTRIES[(h >>> 4) % COUNTRIES.length];
    return isoCode === null ? {} : { country: { isoCode } };
  },
};

export const Reader = {
  openBuffer: () => reader,
};
