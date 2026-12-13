import assert from "node:assert/strict";
import { test } from "node:test";
import { AddressNotFoundError } from "@maxmind/geoip2-node";
import { createGeoLookup } from "../lib/geoip.mjs";
import { createLocalIpMatcher } from "../lib/local-ip.mjs";
import { ipAllowList } from "../lib/config.mjs";

test("GeoIP の結果は IP ごとに覚えるが、見つからない IP のログは lookup のたびに出す（peek は出さない）", () => {
  let calls = 0;
  const reader = {
    /** @param {string} ip */
    asn(ip) {
      calls++;
      if (ip === "bad") throw new TypeError("invalid");
      if (ip === "192.0.2.1") throw new AddressNotFoundError("not found");
      return { autonomousSystemNumber: 2516 };
    },
  };
  /** @type {string[]} */
  const reported = [];
  const { lookup, peek } = createGeoLookup(reader, "asn", {
    report: (method, ip, message) =>
      reported.push(`${method} ${ip} ${message}`),
  });
  assert.equal(lookup("203.0.113.1").autonomousSystemNumber, 2516);
  assert.equal(lookup("203.0.113.1").autonomousSystemNumber, 2516);
  assert.equal(lookup("192.0.2.1"), undefined);
  assert.equal(lookup("192.0.2.1"), undefined);
  assert.equal(calls, 2);
  assert.deepEqual(reported, [
    "asn 192.0.2.1 not found",
    "asn 192.0.2.1 not found",
  ]);
  assert.throws(() => lookup("bad"), TypeError);
  assert.throws(() => lookup("bad"), TypeError); // 例外は覚えない
  assert.equal(calls, 4);

  // peek は同じ結果を返すが、見つからなくてもログを出さない。覚えた結果は lookup と共有する
  assert.equal(peek("203.0.113.1").autonomousSystemNumber, 2516);
  assert.equal(peek("192.0.2.1"), undefined);
  assert.equal(peek("192.0.2.2").autonomousSystemNumber, 2516);
  assert.equal(lookup("192.0.2.2").autonomousSystemNumber, 2516);
  assert.throws(() => peek("bad"), TypeError);
  assert.equal(calls, 6);
  assert.equal(reported.length, 2);
});

test("ローカル IP の判定は旧実装（ip-cidr を毎回作る）と同じ", async () => {
  const IPCIDR = (await import("ip-cidr")).default;
  /** @param {string} ip */
  const legacy = (ip) =>
    ipAllowList.some(
      (v) => IPCIDR.isValidCIDR(v) && new IPCIDR(v).contains(ip),
    );
  const matcher = createLocalIpMatcher(ipAllowList, { cacheSize: 50 });
  const ips = [
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "172.32.0.1",
    "192.168.0.1",
    "8.8.8.8",
    "253.0.0.1",
    "fd00::1",
    "fe80::1",
    "7f00::1",
    "::ffff:127.0.0.1",
    "",
    "x",
  ];
  for (let i = 0; i < 2000; i++)
    ips.push(`${(i * 37) % 256}.${(i * 11) % 256}.${i % 256}.${(i * 3) % 256}`);
  for (const ip of [...ips, ...ips]) assert.equal(matcher(ip), legacy(ip), ip);
});
