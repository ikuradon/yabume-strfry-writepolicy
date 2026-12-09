// 合成の一時イベントの洪水を strfry に流し、Writer の処理量と WebSocket の止まりを測る。
//
//   node harness/flood.mjs --url ws://127.0.0.1:17777 --out <結果の JSON>
//
// 役割（worker_threads）:
//   publisher   x-real-ip に海外（拒否されない ASN）の IP を付けた接続から、決まった速さで EVENT を送り、
//               OK を数える（accept・rate limit での reject・その他）
//   subscriber  permessage-deflate の接続で一時イベントの kind を購読し、受け取った件数と間隔を数える
// 署名は洪水の前にすべて作っておく（harness/signer.c を docker で動かす。純 JS の署名は遅すぎるため）。
// main は probe: 200ms ごとに、何も当たらない REQ を送り EOSE までの時間を測る。
// WebSocket のスレッドが止まると probe の応答が遅れる（3 秒以上を「止まり」とする）。
//
// 鍵はすべてその場で作る合成のもの。pubkey は normal（10,000 個。1 分あたり 100 件の rate limit に
// かからない速さ）と hot（100 個。すぐ rate limit にかかる）に分ける。

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import {
  Worker,
  isMainThread,
  parentPort,
  workerData,
} from "node:worker_threads";
import WebSocket from "ws";

const KIND = 20001;
const SIGNER_IMAGE = process.env.HARNESS_SIGNER_IMAGE ?? "wp-harness-signer";

/** @param {number} ms */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * 署名器（harness/signer.c）のコンテナに行を流し、応答の行を返す。
 * @param {string[]} lines
 * @returns {Promise<string[]>}
 */
const runSigner = (lines) =>
  new Promise((resolve, reject) => {
    const child = spawn("docker", ["run", "--rm", "-i", SIGNER_IMAGE], {
      stdio: ["pipe", "pipe", "inherit"],
    });
    /** @type {Buffer[]} */
    const out = [];
    child.stdout.on("data", (b) => out.push(b));
    child.on("error", reject);
    child.on("close", (code) => {
      const res = Buffer.concat(out).toString().split("\n");
      res.pop();
      if (code !== 0 || res.length !== lines.length || res.includes("error")) {
        reject(new Error(`signer failed (code ${code})`));
      } else resolve(res);
    });
    child.stdin.end(lines.join("\n") + "\n");
  });

/**
 * @param {{ n: number, hot: boolean, key: number, createdAt: number }[]} jobs
 * @param {string[]} normalKeys
 * @param {string[]} hotKeys
 * @param {number} procs
 */
const signAll = async (jobs, normalKeys, hotKeys, procs) => {
  const all = [...normalKeys, ...hotKeys];
  const pubs = await runSigner(all.map((k) => `K ${k}`));
  const tags = [["g", "xn76u"]];
  const events = jobs.map((j) => {
    const idx = j.hot ? normalKeys.length + j.key : j.key;
    const content = `synthetic flood ${j.n}`;
    const pubkey = pubs[idx];
    const id = createHash("sha256")
      .update(JSON.stringify([0, pubkey, j.createdAt, KIND, tags, content]))
      .digest("hex");
    return {
      sk: all[idx],
      event: { id, pubkey, created_at: j.createdAt, kind: KIND, tags, content },
    };
  });
  const per = Math.ceil(events.length / procs);
  const parts = await Promise.all(
    Array.from({ length: procs }, (_, p) =>
      runSigner(
        events
          .slice(p * per, (p + 1) * per)
          .map((e) => `S ${e.sk} ${e.event.id}`),
      ),
    ),
  );
  const sigs = parts.flat();
  return events.map((e, k) =>
    JSON.stringify(["EVENT", { ...e.event, sig: sigs[k] }]),
  );
};

// ---- worker: publisher ----
const runPublisher = async () => {
  const { url, ips, schedule, startAt, durationMs, drainMs } = workerData;
  /** @type {{ at: number, msg: string, id: string }[]} */
  const items = schedule;
  const sentAt = new Map();
  const stats = {
    sent: 0,
    accepted: 0,
    rateLimited: 0,
    otherRejects: 0,
    otherMsgs: /** @type {Record<string, number>} */ ({}),
    /** 秒ごと（startAt からの秒） */
    acceptsBySec: /** @type {number[]} */ ([]),
    rejectsBySec: /** @type {number[]} */ ([]),
    okLatencyMs: /** @type {number[]} */ ([]),
    lastOkAt: 0,
    /** 最後に送った時刻（ws の送信の列に入れた時刻。予定どおり送れたかの確認） */
    lastSendAt: 0,
    /** 待ち切った時点で OK の届いていない件数 */
    pendingAtEnd: 0,
  };
  const sockets = await Promise.all(
    ips.map(
      (/** @type {string} */ ip) =>
        new Promise((resolve, reject) => {
          const ws = new WebSocket(url, {
            headers: { "x-real-ip": ip },
            perMessageDeflate: false,
          });
          ws.on("open", () => resolve(ws));
          ws.on("error", reject);
          ws.on("message", (data) => {
            const m = JSON.parse(String(data));
            if (m[0] !== "OK") return;
            const now = Date.now();
            const sec = Math.floor((now - startAt) / 1000);
            stats.lastOkAt = now;
            const t = sentAt.get(m[1]);
            sentAt.delete(m[1]);
            if (m[2]) {
              stats.accepted++;
              stats.acceptsBySec[sec] = (stats.acceptsBySec[sec] ?? 0) + 1;
              if (t !== undefined && stats.okLatencyMs.length < 200000) {
                stats.okLatencyMs.push(now - t);
              }
            } else {
              stats.rejectsBySec[sec] = (stats.rejectsBySec[sec] ?? 0) + 1;
              if (String(m[3]).includes("rate limited")) stats.rateLimited++;
              else {
                stats.otherRejects++;
                const k = String(m[3]).replace(/[0-9a-f]{64}/g, "<hex>");
                stats.otherMsgs[k] = (stats.otherMsgs[k] ?? 0) + 1;
              }
            }
          });
        }),
    ),
  );
  while (Date.now() < startAt) await sleep(1);
  let i = 0;
  while (i < items.length) {
    const now = Date.now();
    while (i < items.length && startAt + items[i].at <= now) {
      const ws = sockets[i % sockets.length];
      sentAt.set(items[i].id, Date.now());
      ws.send(items[i].msg);
      stats.sent++;
      i++;
    }
    await sleep(5);
  }
  // 送信の列が空になった時刻を、実際に送り終えた時刻とする
  const sendDeadline = startAt + durationMs + drainMs;
  while (
    sockets.some((ws) => ws.bufferedAmount > 0) &&
    Date.now() < sendDeadline
  ) {
    await sleep(5);
  }
  stats.lastSendAt = Date.now();
  // 送り終えたあと、OK が届き終わる（または待ち切る）まで待つ
  const deadline = startAt + durationMs + drainMs;
  while (Date.now() < deadline) {
    const pending =
      stats.sent - stats.accepted - stats.rateLimited - stats.otherRejects;
    if (pending === 0) break;
    await sleep(200);
  }
  stats.pendingAtEnd = sentAt.size;
  stats.okLatencyMs.sort((a, b) => a - b);
  for (const ws of sockets) ws.close();
  parentPort?.postMessage(stats);
};

// ---- worker: subscriber ----
const runSubscriber = async () => {
  const { url, count, startAt, stopAt } = workerData;
  const stats = {
    received: 0,
    maxGapMs: 0,
    /** 3 秒以上届かなかった区間（送信中のみ） */
    gaps3s: /** @type {{ from: number, ms: number }[]} */ ([]),
  };
  const sockets = [];
  for (let s = 0; s < count; s++) {
    const ws = new WebSocket(url, { perMessageDeflate: true });
    await new Promise((resolve, reject) => {
      ws.on("open", resolve);
      ws.on("error", reject);
    });
    let last = 0;
    ws.on("message", (data) => {
      const now = Date.now();
      const s0 = String(data);
      if (!s0.startsWith('["EVENT"')) return;
      stats.received++;
      if (last !== 0 && now <= stopAt) {
        const gap = now - last;
        if (gap > stats.maxGapMs) stats.maxGapMs = gap;
        if (gap >= 3000) stats.gaps3s.push({ from: last - startAt, ms: gap });
      }
      last = now;
    });
    ws.send(JSON.stringify(["REQ", "flood", { kinds: [KIND], limit: 0 }]));
    sockets.push(ws);
  }
  parentPort?.postMessage({ ready: true });
  await new Promise((resolve) => parentPort?.once("message", resolve));
  for (const ws of sockets) ws.close();
  parentPort?.postMessage(stats);
};

// ---- main ----
const main = async () => {
  const { values } = parseArgs({
    options: {
      url: { type: "string", default: "ws://127.0.0.1:17777" },
      out: { type: "string", default: "flood-result.json" },
      seconds: { type: "string", default: "60" },
      normalRate: { type: "string", default: "4500" },
      hotRate: { type: "string", default: "5500" },
      publishers: { type: "string", default: "8" },
      connsPerPublisher: { type: "string", default: "8" },
      subscribers: { type: "string", default: "40" },
      subscriberWorkers: { type: "string", default: "8" },
      signers: { type: "string", default: "16" },
      ips: { type: "string", default: "" },
      /** 送り終えてから OK を待つ最長の秒数 */
      drainSeconds: { type: "string", default: "240" },
    },
  });
  const seconds = Number(values.seconds);
  const normalRate = Number(values.normalRate);
  const hotRate = Number(values.hotRate);
  const ips = String(values.ips).split(",").filter(Boolean);
  if (ips.length === 0) throw new Error("--ips is required");
  const normalKeys = Array.from({ length: 10000 }, () =>
    randomBytes(32).toString("hex"),
  );
  const hotKeys = Array.from({ length: 100 }, () =>
    randomBytes(32).toString("hex"),
  );

  // 送る予定: 各秒に normalRate 件と hotRate 件を均等に混ぜる。署名の前に送り始めの時刻は決められない
  // ので、created_at は少し先（CREATED_LEAD_MS 後から）にしておく（strfry は 900 秒先までは受け付ける。
  // 一時イベントは 60 秒より古いと捨てられるので、過去にはしない）
  const CREATED_LEAD_MS = 180000;
  const createdBase = Date.now() + CREATED_LEAD_MS;
  const total = Math.round((normalRate + hotRate) * seconds);
  const jobs = [];
  let normalCursor = 0;
  for (let n = 0; n < total; n++) {
    const at = Math.floor((n / total) * seconds * 1000);
    const hot = n % (normalRate + hotRate) < hotRate;
    const key = hot ? n % hotKeys.length : normalCursor++ % normalKeys.length;
    jobs.push({
      n,
      at,
      hot,
      key,
      createdAt: Math.floor((createdBase + at) / 1000),
    });
  }
  const t0 = Date.now();
  const msgs = await signAll(jobs, normalKeys, hotKeys, Number(values.signers));
  console.error(`signed ${total} events in ${Date.now() - t0}ms`);
  const startAt = Date.now() + 5000; // 購読と送信の接続を張る時間
  if (startAt > createdBase) throw new Error("signing took too long");

  // 購読
  const subWorkers = Number(values.subscriberWorkers);
  const perSub = Math.ceil(Number(values.subscribers) / subWorkers);
  const stopAt = startAt + seconds * 1000;
  const subs = [];
  for (let w = 0; w < subWorkers; w++) {
    const worker = new Worker(new URL(import.meta.url), {
      workerData: {
        role: "subscriber",
        url: values.url,
        count: perSub,
        startAt,
        stopAt,
      },
    });
    await new Promise((resolve) => worker.once("message", resolve));
    subs.push(worker);
  }

  // 送信
  const nPub = Number(values.publishers);
  const perConn = Number(values.connsPerPublisher);
  const pubs = Array.from({ length: nPub }, (_, p) => {
    const schedule = [];
    for (let n = p; n < total; n += nPub) {
      const m = msgs[n];
      schedule.push({ at: jobs[n].at, msg: m, id: m.slice(16, 80) });
    }
    const myIps = Array.from(
      { length: perConn },
      (_unused, c) => ips[(p * perConn + c) % ips.length],
    );
    return new Promise((resolve, reject) => {
      const worker = new Worker(new URL(import.meta.url), {
        workerData: {
          role: "publisher",
          url: values.url,
          ips: myIps,
          schedule,
          startAt,
          durationMs: seconds * 1000,
          drainMs: Number(values.drainSeconds) * 1000,
        },
      });
      worker.once("message", resolve);
      worker.once("error", reject);
    });
  });

  // probe（main スレッド）
  const probe = new WebSocket(String(values.url), { perMessageDeflate: true });
  await new Promise((r) => probe.on("open", r));
  /** @type {Map<string, number>} */
  const probeSent = new Map();
  /** @type {{ at: number, ms: number }[]} */
  const probeRtts = [];
  probe.on("message", (data) => {
    const m = JSON.parse(String(data));
    if (m[0] !== "EOSE") return;
    const t = probeSent.get(m[1]);
    if (t === undefined) return;
    probeSent.delete(m[1]);
    probe.send(JSON.stringify(["CLOSE", m[1]]));
    probeRtts.push({ at: t - startAt, ms: Date.now() - t });
  });
  let probeN = 0;
  const probeTimer = setInterval(() => {
    const id = `p${probeN++}`;
    probeSent.set(id, Date.now());
    probe.send(JSON.stringify(["REQ", id, { ids: ["0".repeat(64)] }]));
  }, 200);

  const pubStats = /** @type {any[]} */ (await Promise.all(pubs));
  const doneAt = Date.now();
  await sleep(1000);
  clearInterval(probeTimer);
  await sleep(500);
  // 応答の来なかった probe も、送ってから今までの時間として数える
  for (const [, t] of probeSent) {
    probeRtts.push({ at: t - startAt, ms: Date.now() - t });
  }
  probe.close();
  const subStats = await Promise.all(
    subs.map(
      (w) =>
        new Promise((resolve) => {
          w.once("message", resolve);
          w.postMessage("stop");
        }),
    ),
  );

  /** @param {(s: any) => number} f */
  const sum = (f) => pubStats.reduce((a, s) => a + f(s), 0);
  const lat = pubStats.flatMap((s) => s.okLatencyMs).sort((a, b) => a - b);
  /** @param {number} q */
  const pct = (q) => lat[Math.floor((lat.length - 1) * q)] ?? null;
  const lastOk = Math.max(...pubStats.map((s) => s.lastOkAt));
  const secs = Math.ceil((lastOk - startAt) / 1000);
  const acceptsBySec = [];
  const rejectsBySec = [];
  for (let s = 0; s < secs; s++) {
    acceptsBySec.push(sum((p) => p.acceptsBySec[s] ?? 0));
    rejectsBySec.push(sum((p) => p.rejectsBySec[s] ?? 0));
  }
  const stalls = probeRtts.filter((r) => r.ms >= 3000);
  const otherMsgs = {};
  for (const s of pubStats) {
    for (const [k, v] of Object.entries(s.otherMsgs)) {
      // @ts-ignore
      otherMsgs[k] = (otherMsgs[k] ?? 0) + v;
    }
  }
  const result = {
    offered: { seconds, normalRate, hotRate, total },
    sent: sum((s) => s.sent),
    /** 予定の秒数に対して、実際に送り終えるまでにかかった秒数（負荷側が追いつけたかの確認） */
    actualSendSeconds:
      Math.round(
        (Math.max(...pubStats.map((s) => s.lastSendAt)) - startAt) / 100,
      ) / 10,
    pendingAtEnd: sum((s) => s.pendingAtEnd),
    accepted: sum((s) => s.accepted),
    rateLimited: sum((s) => s.rateLimited),
    otherRejects: sum((s) => s.otherRejects),
    otherMsgs,
    /** 最後の OK が届くまでの秒数（送信は seconds 秒） */
    drainSeconds: Math.round((lastOk - startAt) / 100) / 10,
    acceptsPerSec: Math.round(
      sum((s) => s.accepted) / ((lastOk - startAt) / 1000),
    ),
    rejectsPerSec: Math.round(
      sum((s) => s.rateLimited + s.otherRejects) / ((lastOk - startAt) / 1000),
    ),
    peakAcceptsPerSec: Math.max(...acceptsBySec),
    acceptOkLatencyMs: { p50: pct(0.5), p99: pct(0.99), max: pct(1) },
    probe: {
      count: probeRtts.length,
      p50ms: probeRtts.map((r) => r.ms).sort((a, b) => a - b)[
        Math.floor(probeRtts.length / 2)
      ],
      maxMs: Math.max(...probeRtts.map((r) => r.ms)),
      over3s: stalls.length,
      /** 3 秒以上かかった probe の連なり（止まりの回数の目安） */
      stallEpisodes: stalls.filter(
        (r, k) => k === 0 || r.at - stalls[k - 1].at > 1000,
      ).length,
    },
    subscribers: {
      received: subStats.reduce(
        (a, s) => a + /** @type {any} */ (s).received,
        0,
      ),
      maxGapMs: Math.max(
        ...subStats.map((s) => /** @type {any} */ (s).maxGapMs),
      ),
      gaps3s: subStats.reduce(
        (a, s) => a + /** @type {any} */ (s).gaps3s.length,
        0,
      ),
    },
    acceptsBySec,
    rejectsBySec,
    finishedAfterSendMs: doneAt - stopAt,
  };
  writeFileSync(String(values.out), JSON.stringify(result, null, 2) + "\n");
  console.log(
    JSON.stringify({
      ...result,
      acceptsBySec: undefined,
      rejectsBySec: undefined,
    }),
  );
  process.exit(0);
};

if (isMainThread) await main();
else if (workerData.role === "publisher") await runPublisher();
else if (workerData.role === "subscriber") await runSubscriber();
