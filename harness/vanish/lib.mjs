// 通し試験と計測の道具: 合成のイベントを作って署名する、strfry に WebSocket でつなぐ。

import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";

const SIGNER = process.env.HARNESS_SIGNER_IMAGE ?? "wp-harness-signer";

/** @param {string} label 秘密鍵を決める文字列（合成のもの） */
export const secret = (label) =>
  createHash("sha256").update(`vanish-harness:${label}`).digest("hex");

/** 署名器（harness/signer.c）に行を流す @param {string[]} lines */
const signer = (lines) => {
  const res = spawnSync("docker", ["run", "--rm", "-i", SIGNER], {
    input: lines.join("\n") + "\n",
    encoding: "utf8",
    maxBuffer: 1 << 28,
  });
  const out = res.stdout.trim().split("\n");
  if (res.status !== 0 || out.length !== lines.length) {
    throw new Error(`signer failed: ${res.stderr}`);
  }
  return out;
};

/** @param {string[]} labels @returns {Record<string, string>} 公開鍵 */
export const publicKeys = (labels) => {
  const out = signer(labels.map((label) => `K ${secret(label)}`));
  return Object.fromEntries(labels.map((label, i) => [label, out[i]]));
};

/**
 * @typedef {{ id: string, pubkey: string, created_at: number, kind: number, tags: string[][], content: string, sig: string }} Event
 */

/**
 * @param {{ by: string, pubkey: string, created_at: number, kind?: number, tags?: string[][], content?: string }[]} drafts
 * @returns {Event[]}
 */
export const signAll = (drafts) => {
  const events = drafts.map((d, i) => {
    const kind = d.kind ?? 1;
    const tags = d.tags ?? [];
    const content = d.content ?? `synthetic ${i}`;
    const { pubkey, created_at } = d;
    const id = createHash("sha256")
      .update(JSON.stringify([0, pubkey, created_at, kind, tags, content]))
      .digest("hex");
    return { id, pubkey, created_at, kind, tags, content, sig: "" };
  });
  const sigs = signer(
    events.map((e, i) => `S ${secret(drafts[i].by)} ${e.id}`),
  );
  events.forEach((e, i) => (e.sig = sigs[i]));
  return events;
};

/** @param {number} ms */
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** @param {string} what @param {() => any} check @param {number} [ms] */
export const until = async (what, check, ms = 12_000) => {
  const deadline = Date.now() + ms;
  for (;;) {
    let value;
    try {
      value = await check();
    } catch {
      value = false;
    }
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`timeout: ${what}`);
    await sleep(100);
  }
};

export class Client {
  /** @param {string | (() => string)} url 関数なら、つながるまで毎回聞き直す */
  static async connect(url) {
    const c = new Client();
    c.ws = await until("connect", async () => {
      const ws = new WebSocket(typeof url === "string" ? url : url());
      await new Promise((resolve, reject) => {
        ws.onopen = resolve;
        ws.onerror = reject;
      });
      return ws;
    });
    c.ws.onmessage = (/** @type {any} */ m) => c.receive(JSON.parse(m.data));
    return c;
  }

  constructor() {
    /** @type {any} */
    this.ws = undefined;
    /** @type {Map<string, (ok: { ok: boolean, msg: string }) => void>} */
    this.oks = new Map();
    /** @type {Map<string, { events: Event[], done: (events: Event[]) => void }>} */
    this.subs = new Map();
    this.serial = 0;
  }

  /** @param {any[]} m */
  receive(m) {
    if (m[0] === "OK") this.oks.get(m[1])?.({ ok: m[2], msg: m[3] });
    else if (m[0] === "EVENT") this.subs.get(m[1])?.events.push(m[2]);
    else if (m[0] === "EOSE") {
      const sub = this.subs.get(m[1]);
      sub?.done(sub.events);
    }
  }

  /** @param {Event} event @returns {Promise<{ ok: boolean, msg: string }>} */
  publish(event) {
    return new Promise((resolve) => {
      this.oks.set(event.id, resolve);
      this.ws.send(JSON.stringify(["EVENT", event]));
    });
  }

  /** @param {Event[]} events */
  publishAll(events) {
    return Promise.all(events.map((e) => this.publish(e)));
  }

  /** 保存済みを読む @param {object} filter @returns {Promise<Event[]>} */
  async query(filter) {
    const name = `q${++this.serial}`;
    const events = await new Promise((resolve) => {
      this.subs.set(name, { events: [], done: resolve });
      this.ws.send(JSON.stringify(["REQ", name, filter]));
    });
    this.subs.delete(name);
    this.ws.send(JSON.stringify(["CLOSE", name]));
    return events;
  }

  /** 新しいものを受け取り続ける @param {object} filter */
  live(filter) {
    const name = `live${++this.serial}`;
    /** @type {Event[]} */
    const events = [];
    this.subs.set(name, { events, done: () => {} });
    this.ws.send(JSON.stringify(["REQ", name, { ...filter, limit: 0 }]));
    return events;
  }

  close() {
    this.ws.close();
  }
}

/** @param {string} cmd @param {string[]} args @param {{ input?: string, env?: NodeJS.ProcessEnv }} [options] */
export const sh = (cmd, args, options = {}) =>
  execFileSync(cmd, args, {
    encoding: "utf8",
    maxBuffer: 1 << 28,
    stdio: ["pipe", "pipe", "pipe"],
    ...options,
  });
