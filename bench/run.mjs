// 旧実装（test/legacy）と新実装の処理速度を比べる。
//
// strfry と同じく 1 件ずつ要求し、応答を待ってから次を送る。GeoIP は本物の GeoLite2、
// Redis は本物（ローカルに立てたもの）を使う。
//
//   docker run -d --rm --name wp-bench-redis -p 127.0.0.1:16379:6379 redis:alpine
//   BENCH_MAXMIND_DIR=/path/to/maxmind BENCH_REDIS_URL=redis://127.0.0.1:16379 npm run bench
//
// 環境変数: BENCH_EVENTS（既定 20000）、BENCH_ROUNDS（既定 3）

import { spawn } from "node:child_process";
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { Reader } from "@maxmind/geoip2-node";
import { Redis } from "ioredis";
import { createRandom } from "../test/support/cases.mjs";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const MAXMIND = process.env.BENCH_MAXMIND_DIR ?? join(ROOT, "maxmind");
const REDIS_URL = process.env.BENCH_REDIS_URL ?? "redis://127.0.0.1:16379";
const EVENTS = Number(process.env.BENCH_EVENTS ?? 20000);
const ROUNDS = Number(process.env.BENCH_ROUNDS ?? 3);

/** 旧実装と新実装を、それぞれ一時ディレクトリに置く（maxmind と node_modules はリンク） */
const prepare = () => {
  const base = mkdtempSync(join(tmpdir(), "writepolicy-bench-"));
  const legacy = join(base, "legacy");
  const current = join(base, "current");
  cpSync(join(ROOT, "test/legacy"), legacy, { recursive: true });
  for (const f of ["app.mjs", "nip70.mjs", "log.mjs", "lib"]) {
    cpSync(join(ROOT, f), join(current, f), { recursive: true });
  }
  for (const dir of [legacy, current]) {
    symlinkSync(MAXMIND, join(dir, "maxmind"));
    symlinkSync(join(ROOT, "node_modules"), join(dir, "node_modules"));
  }
  return { base, legacy, current };
};

/** 現実に近い入力: 7 割は日本の IP からの書き込み、2 割は router 経由、残りは海外 */
const workload = () => {
  const r = createRandom(42);
  const country = Reader.openBuffer(
    readFileSync(join(MAXMIND, "GeoLite2-Country.mmdb")),
  );
  /** @param {string} want */
  const ips = (want) => {
    const found = [];
    while (found.length < 300) {
      const ip = `${1 + r.int(223)}.${r.int(256)}.${r.int(256)}.${r.int(256)}`;
      let code;
      try {
        code = country.country(ip).country?.isoCode;
      } catch {
        continue;
      }
      if ((want === "JP") === (code === "JP")) found.push(ip);
    }
    return found;
  };
  const jp = ips("JP");
  const other = ips("other");
  const pubkeys = Array.from({ length: 500 }, () => r.hex(64));
  const kinds = [1, 1, 1, 1, 7, 7, 6, 0, 3, 5, 10002, 30023, 22242, 1111];
  const lines = [];
  for (let i = 0; i < EVENTS; i++) {
    const p = r.next();
    const sourceType = p < 0.2 ? "Stream" : "IP4";
    const sourceInfo =
      p < 0.2 ? "wss://relay.example" : p < 0.9 ? r.pick(jp) : r.pick(other);
    const event = {
      id: r.hex(64),
      pubkey: r.pick(pubkeys),
      created_at: 1700000000 + i,
      kind: r.pick(kinds),
      tags: r.chance(0.01) ? [["-"]] : [["p", r.hex(64)]],
      content: "hello",
      sig: r.hex(128),
    };
    lines.push(
      JSON.stringify({
        type: "new",
        event,
        receivedAt: 1700000000 + i,
        sourceType,
        sourceInfo,
      }),
    );
  }
  return lines;
};

/**
 * @param {string} dir
 * @param {string} entry
 * @param {string[]} lines
 */
const run = async (dir, entry, lines) => {
  const t0 = performance.now();
  const legacyHooks = join(ROOT, "bench/legacy-register.mjs");
  const child = spawn(
    process.execPath,
    entry === "legacy" ? ["--import", legacyHooks, "app.mjs"] : [entry],
    {
      cwd: dir,
      env: { ...process.env, REDIS_URL },
      stdio: ["pipe", "pipe", "ignore"],
    },
  );
  const rl = createInterface({ input: child.stdout });
  const it = rl[Symbol.asyncIterator]();
  /** @type {number[]} */
  const latencies = [];
  let first = 0;
  const start = performance.now();
  for (const line of lines) {
    const s = performance.now();
    child.stdin.write(line + "\n");
    const { done } = await it.next();
    if (done) throw new Error("plugin exited");
    latencies.push(performance.now() - s);
    if (first === 0) first = performance.now() - t0;
  }
  const total = performance.now() - start;
  // Redis の接続があると stdin を閉じても終わらないので止める
  const closed = new Promise((resolve) => child.once("close", resolve));
  child.kill();
  await closed;
  latencies.sort((a, b) => a - b);
  /** @param {number} q */
  const pct = (q) => latencies[Math.floor(latencies.length * q)];
  return {
    eventsPerSec: Math.round(lines.length / (total / 1000)),
    p50us: Math.round(pct(0.5) * 1000),
    p99us: Math.round(pct(0.99) * 1000),
    firstResponseMs: Math.round(first),
  };
};

const main = async () => {
  const redis = new Redis(REDIS_URL);
  await redis.ping();
  redis.disconnect();
  const { base, legacy, current } = prepare();
  const lines = workload();
  /** @type {Record<string, any[]>} */
  const results = { legacy: [], current: [], nip70: [] };
  try {
    for (let i = 0; i < ROUNDS; i++) {
      results.legacy.push(await run(legacy, "legacy", lines));
      results.current.push(await run(current, "app.mjs", lines));
      results.nip70.push(await run(current, "nip70.mjs", lines));
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
  /** @param {any[]} rs */
  const median = (rs) => {
    /** @type {Record<string, number>} */
    const out = {};
    for (const key of Object.keys(rs[0])) {
      const vs = rs.map((x) => x[key]).sort((a, b) => a - b);
      out[key] = vs[Math.floor(vs.length / 2)];
    }
    return out;
  };
  console.log(`events=${EVENTS} rounds=${ROUNDS} (median)`);
  for (const [name, rs] of Object.entries(results)) {
    console.log(name.padEnd(8), JSON.stringify(median(rs)));
  }
};

await main();
