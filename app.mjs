#!/usr/local/bin/node
// strfry の write policy プラグイン（relay の writePolicy と、router の受信 pluginDown）。
// 判断は lib/policy.mjs。router の送信（pluginUp）や、GeoIP・Redis を使わない受信には nip70.mjs を使う。

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as dotenv from "dotenv";
import { Redis } from "ioredis";
import { ipAllowList, rateLimitOpts } from "./lib/config.mjs";
import { openGeoIp } from "./lib/geoip.mjs";
import { createLocalIpMatcher } from "./lib/local-ip.mjs";
import { createPassportChecker } from "./lib/passport.mjs";
import { runPlugin } from "./lib/plugin-io.mjs";
import { startupLine } from "./lib/revision.mjs";
import { createWritePolicy } from "./lib/policy.mjs";
import { createRateLimit } from "./lib/rate-limit.mjs";
import { createVanishCheck } from "./lib/vanish.mjs";
import { createGeoIpFailureLogger } from "./log.mjs";

const appDir = dirname(fileURLToPath(import.meta.url));

dotenv.config({ path: join(appDir, ".env") }); // 既にある環境変数は上書きしない

const { lookupAsn, lookupCountry, peekAsn, peekCountry } = openGeoIp(
  join(appDir, "maxmind"),
  createGeoIpFailureLogger(),
);

// family は旧版の ioredis（5.3.2）の既定と同じ 4（IPv4）に固定する（新しい ioredis では既定が 0）
const redis = new Redis(/** @type {string} */ (process.env.REDIS_URL), {
  family: 4,
});

const decide = createWritePolicy({
  chatDeny: process.env.CHAT === "deny",
  isRateLimited: createRateLimit(rateLimitOpts),
  isLocalIp: createLocalIpMatcher(ipAllowList),
  isPassportHolder: createPassportChecker(redis),
  lookupAsn,
  lookupCountry,
  peekAsn,
  peekCountry,
  vanish: createVanishCheck({ path: join(appDir, "vanish", "record.json") }),
});

console.error(startupLine(import.meta.url));
runPlugin(decide, { audit: true });
