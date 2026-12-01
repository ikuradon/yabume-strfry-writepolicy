#!/usr/local/bin/node

import { AddressNotFoundError, Reader } from "@maxmind/geoip2-node";
import * as fs from "fs";
import path from "path";
import * as readline from "readline";
import { fileURLToPath } from "url";
import * as dotenv from "dotenv";
import { Redis } from "ioredis";
import { RateLimiterMemory } from "rate-limiter-flexible";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ENV_PATH = path.join(__dirname, ".env");
dotenv.config({ path: ENV_PATH });

const IPCIDR = (await import("ip-cidr")).default;

const AsnDbBuffer = fs.readFileSync(__dirname + "/maxmind/GeoLite2-ASN.mmdb");
const AsnReader = Reader.openBuffer(AsnDbBuffer);

const CountryDbBuffer = fs.readFileSync(
  __dirname + "/maxmind/GeoLite2-Country.mmdb"
);
const CountryReader = Reader.openBuffer(CountryDbBuffer);

const lookupGeoIp = (reader, method, ipAddress) => {
  try {
    return reader[method](ipAddress);
  } catch (error) {
    if (error instanceof AddressNotFoundError) {
      console.error(`GeoIP ${method} lookup failed: ${error.message}`);
      return undefined;
    }
    throw error;
  }
};

const redis = new Redis(process.env.REDIS_URL);

const rateLimitOpts = {
  points: 100,
  duration: 1 * 60,
};

const rateLimiter = new RateLimiterMemory(rateLimitOpts);

const kindAllowList = {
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

const ipAllowList = [
  "127.0.0.0/8",
  "192.168.0.0/16",
  "172.16.0.0/12",
  "10.0.0.0/8",
  "fd00::/8",
];

const pubkeyAllowList = {
  b707d6be7fd9cc9e1aee83e81c3994156cfcf74ded5b09111930fdeeeb5a0c20: true, // It's me!
  "5e60b446e11a140b177522531f9ef2af6d0aa165a1a34e9727fc89b7df9c17e5": true, // test
};

const pubkeyDenyList = {
  "f1ea91eeab7988ed00e3253d5d50c66837433995348d7d97f968a0ceb81e0929": true,
  "3899d9c7ff699f188b2f831b4fd6045745ba772e69d3ee38b04befd9f01ef857": true,
};

const AsnAllowList = {
  // 14618: true, // AWS
};

const AsnDenyList = {
  16509: true, // Hosting AWS https://ipinfo.io/AS16509
  132825: true, // VPN MYTEK TRADING PTY LTD https://ipinfo.io/132825
  212238: true, // Hosting Datacamp Limited https://ipinfo.io/AS212238
  45102: true, // Alibaba (US) Technology Co., Ltd. https://ipinfo.io/AS45102
  10010: true, // TOKAI Communications Corporation https://ipinfo.io/AS10010
  61112: true, // AkileCloud Network https://ipinfo.io/AS61112
};

const CountryAllowList = {
  JP: true, // JP only relay
};

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
  terminal: false,
});

const isPassportHolder = async (pubkey) => {
  const key = `passport-${pubkey}`;
  const current = new Date();
  let value = 0;
  try {
    value = await redis.get(key);
  } catch (err) {
    console.error(err);
    return false;
  }
  if (value >= current) return true;
};

const isRateLimited = async (pubkey) => {
  return await rateLimiter
    .consume(pubkey, 1)
    .then(() => false)
    .catch(() => true);
};

rl.on("line", async (line) => {
  console.error(line);
  let req = JSON.parse(line);
  let res = {};
  try {
    res = { id: req.event.id }; // must echo the event"s id
  } catch (error) {
    console.error(error);
    return;
  }

  if (
    process.env.CHAT === "deny" &&
    (req.event.kind === 4 || (40 <= req.event.kind && req.event.kind <= 49))
  ) {
    res.action = "reject";
    res.msg = "blocked: Event not allowed";
    console.log(JSON.stringify(res));
    return;
  }

  if (req.type === "lookback") {
    return;
  }

  if (pubkeyDenyList[req.event.pubkey]) {
    res.action = "reject";
    res.msg = `blocked: pubkey ${req.event.pubkey} not allowed`;
    console.log(JSON.stringify(res));
    return;
  }

  if (req.sourceType === "Stream") {
    res.action = "accept";
    console.log(JSON.stringify(res));
    return;
  }

  if (req.type !== "new") {
    console.error("unexpected request type"); // will appear in strfry logs
    return;
  }

  if (await isRateLimited(req.event.pubkey)) {
    res.action = "reject";
    res.msg = `blocked: pubkey ${req.event.pubkey} is rate limited. Please slow down.`;
    console.log(JSON.stringify(res));
    return;
  }

  let isLocalIp = false;
  ipAllowList.some((value) => {
    if (!IPCIDR.isValidCIDR(value)) {
      return;
    }
    let cidr = new IPCIDR(value);
    if (cidr.contains(req.sourceInfo)) {
      isLocalIp = true;
      return true;
    } else {
      return false;
    }
  });
  if (isLocalIp) {
    console.error("Allow: Local IP");
    res.action = "accept";
    console.log(JSON.stringify(res));
    return;
  }

  if (await isPassportHolder(req.event.pubkey)) {
    console.error("Allow: Passport user");
    res.action = "accept";
    console.log(JSON.stringify(res));
    return;
  }

  if (pubkeyAllowList[req.event.pubkey]) {
    console.error("Allow: user");
    res.action = "accept";
    console.log(JSON.stringify(res));
    return;
  }

  const asnNumber = lookupGeoIp(
    AsnReader,
    "asn",
    req.sourceInfo
  )?.autonomousSystemNumber;

  if (AsnDenyList[asnNumber]) {
    res.action = "reject";
    res.msg = `blocked: ASN ${asnNumber} not allowed`;
    console.log(JSON.stringify(res));
    return;
  }

  if (kindAllowList[req.event.kind]) {
    console.error("Allow: kind");
    res.action = "accept";
    console.log(JSON.stringify(res));
    return;
  }

  if (20000 <= req.event.kind && req.event.kind < 30000) {
    console.error("Allow: ephemeral event");
    res.action = "accept";
    console.log(JSON.stringify(res));
    return;
  }

  if (AsnAllowList[asnNumber]) {
    console.error("Allow: Allowed ASN");
    res.action = "accept";
    console.log(JSON.stringify(res));
    return;
  }

  const countryCode = lookupGeoIp(
    CountryReader,
    "country",
    req.sourceInfo
  )?.country?.isoCode;

  if (!CountryAllowList[countryCode]) {
    res.action = "reject";
    res.msg = `blocked: Country ${countryCode ?? "unknown"} not allowed`;
    console.log(JSON.stringify(res));
    return;
  }

  console.error("Allow: No rule");
  res.action = "accept";
  console.log(JSON.stringify(res));
  return;
});
