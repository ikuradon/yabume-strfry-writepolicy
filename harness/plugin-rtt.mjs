// プラグイン単体の往復時間（node 側の費用）を測る。strfry と同じく 1 件ずつ書き、応答を待ってから次を送る。
//
//   node harness/plugin-rtt.mjs <入口のディレクトリ>... （各ディレクトリの app.mjs を動かす）
//
// 環境変数: RTT_EVENTS（既定 20000）、RTT_REDIS_URL（既定 redis://127.0.0.1:16399）、
// RTT_MAXMIND_DIR（既定 <リポジトリ>/maxmind。GeoLite2-ASN.mmdb と GeoLite2-Country.mmdb）
//
// 入力（どれも署名なしの合成イベント。プラグインは署名を見ない）:
//   ephemeral-accept  海外（拒否されない ASN）からの一時イベント。pubkey は毎回違う（rate limit にかからない）
//   ratelimit-reject  同じ 10 個の pubkey からの一時イベント（最初の 1000 件のあとはすべて rate limit で reject）
//   country-reject    海外からの kind 1（パスポートを引いて、国で reject）
//   jp-accept         国内からの kind 1
//
// 基準として、行を読んで id だけを取り出し reject を返すだけのプラグイン（null）も測る。
// 結果は µs/件（中央値・p99）と件/秒。

import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { Reader } from "@maxmind/geoip2-node";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const EVENTS = Number(process.env.RTT_EVENTS ?? 20000);
const REDIS_URL = process.env.RTT_REDIS_URL ?? "redis://127.0.0.1:16399";
const MAXMIND = process.env.RTT_MAXMIND_DIR ?? join(ROOT, "maxmind");

/** 行の id だけを取り出して reject を返すプラグイン（パイプと node の下限） */
const NULL_PLUGIN = `
import { createInterface } from "node:readline";
const rl = createInterface({ input: process.stdin, terminal: false });
rl.on("line", (line) => {
  const i = line.indexOf('"id":"') + 6;
  process.stdout.write('{"id":"' + line.slice(i, i + 64) + '","action":"reject","msg":"x"}\\n');
});
`;

let seq = 0;
const hex = (/** @type {number} */ n) => {
  seq++;
  return (seq.toString(16).padStart(16, "0") + "0".repeat(64)).slice(0, n);
};

/** GeoLite2 から、国内と海外（拒否されない ASN）の IP を探す */
const findIps = () => {
  const country = Reader.openBuffer(
    readFileSync(join(MAXMIND, "GeoLite2-Country.mmdb")),
  );
  const asn = Reader.openBuffer(
    readFileSync(join(MAXMIND, "GeoLite2-ASN.mmdb")),
  );
  /** @type {{ jp: string[], other: string[] }} */
  const found = { jp: [], other: [] };
  let x = 12345;
  while (found.jp.length < 50 || found.other.length < 50) {
    x = (Math.imul(x, 1103515245) + 12345) >>> 0;
    const ip = `${1 + (x % 223)}.${(x >>> 8) & 255}.${(x >>> 16) & 255}.${(x >>> 3) & 255}`;
    try {
      const code = country.country(ip).country?.isoCode;
      const n = asn.asn(ip).autonomousSystemNumber;
      if (n === 16509 || n === 132825 || n === 45102) continue;
      const list = code === "JP" ? found.jp : found.other;
      if (list.length < 50) list.push(ip);
    } catch {
      // 見つからない
    }
  }
  return found;
};

/**
 * @param {string} name
 * @param {{ jp: string[], other: string[] }} ips
 */
const workload = (name, ips) => {
  const lines = [];
  const hot = Array.from({ length: 10 }, () => hex(64));
  for (let i = 0; i < EVENTS; i++) {
    let pubkey = hex(64);
    let kind = 20001;
    let ip = ips.other[i % ips.other.length];
    if (name === "ratelimit-reject") pubkey = hot[i % hot.length];
    if (name === "country-reject") kind = 1;
    if (name === "jp-accept") {
      kind = 1;
      ip = ips.jp[i % ips.jp.length];
    }
    const event = {
      id: hex(64),
      pubkey,
      created_at: 1700000000 + i,
      kind,
      tags: [["g", "xn76u"]],
      content: "hello from a synthetic flood",
      sig: hex(64) + hex(64),
    };
    lines.push(
      JSON.stringify({
        type: "new",
        event,
        receivedAt: 1700000000 + i,
        sourceType: "IP4",
        sourceInfo: ip,
      }),
    );
  }
  return lines;
};

/**
 * @param {string} cwd
 * @param {string} entry
 * @param {string[]} lines
 */
const run = async (cwd, entry, lines) => {
  const child = spawn(process.execPath, [entry], {
    cwd,
    env: { ...process.env, REDIS_URL },
    stdio: ["pipe", "pipe", "ignore"],
  });
  const it = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  /** @type {number[]} */
  const us = [];
  let rejects = 0;
  const start = performance.now();
  for (const line of lines) {
    const s = performance.now();
    child.stdin.write(line + "\n");
    const { value, done } = await it.next();
    if (done) throw new Error("plugin exited");
    if (value.includes('"reject"')) rejects++;
    us.push((performance.now() - s) * 1000);
  }
  const total = performance.now() - start;
  const closed = new Promise((r) => child.once("close", r));
  child.kill();
  await closed;
  // 起動直後（JIT・Redis の接続）を除くため、前半は捨てる
  const tail = us.slice(Math.floor(us.length / 2)).sort((a, b) => a - b);
  return {
    perSec: Math.round(lines.length / (total / 1000)),
    p50us: Math.round(tail[Math.floor(tail.length * 0.5)]),
    p99us: Math.round(tail[Math.floor(tail.length * 0.99)]),
    rejects,
  };
};

const main = async () => {
  const dirs = process.argv.slice(2).map((d) => resolve(d));
  const tmp = join(ROOT, "harness/.work/rtt");
  mkdirSync(tmp, { recursive: true });
  writeFileSync(join(tmp, "null.mjs"), NULL_PLUGIN);
  const ips = findIps();
  for (const name of [
    "ephemeral-accept",
    "ratelimit-reject",
    "country-reject",
    "jp-accept",
  ]) {
    const lines = workload(name, ips);
    console.log(
      `${name.padEnd(17)} null`.padEnd(40),
      JSON.stringify(await run(tmp, "null.mjs", lines)),
    );
    for (const dir of dirs) {
      console.log(
        `${name.padEnd(17)} ${dir}`.padEnd(40),
        JSON.stringify(await run(dir, "app.mjs", lines)),
      );
    }
  }
};

await main();
