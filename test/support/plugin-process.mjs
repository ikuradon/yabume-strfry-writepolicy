// プラグインを子プロセスで動かし、strfry と同じく 1 件ずつ要求して応答を受け取る。

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { probeLine } from "./cases.mjs";

export const ROOT = fileURLToPath(new URL("../../", import.meta.url));
export const STUBS = fileURLToPath(
  new URL("../stubs/register.mjs", import.meta.url),
);

/** probe の応答のあと、要求の応答が無いときに、遅れた応答やプロセスの終了を待つ時間（ms） */
const SETTLE_MS = 250;

/** @param {string} s */
const parseJson = (s) => {
  try {
    const v = JSON.parse(s);
    return v !== null && typeof v === "object" ? v : undefined;
  } catch {
    return undefined;
  }
};

/** @param {string} line */
const eventIdOf = (line) => {
  const req = parseJson(line);
  const event = req?.event;
  return event !== null && typeof event === "object" ? event.id : undefined;
};
const TIMEOUT_MS = 5000;

/**
 * @typedef {object} Exchange
 * @property {string[]} stdout probe 以外の応答の行
 * @property {boolean} exited 要求でプロセスが終了したか
 */

export class PluginProcess {
  /**
   * @param {string} entry ROOT からのパス
   * @param {{ env?: Record<string, string>, stubs?: boolean }} [options]
   */
  constructor(entry, { env = {}, stubs = true } = {}) {
    this.entry = entry;
    this.env = env;
    this.stubs = stubs;
    /** @type {string[]} */
    this.stderr = [];
    /** @type {string[]} 前の要求の遅れた応答（あってはならない） */
    this.late = [];
    this.probeCount = 0;
    /** @type {import("node:child_process").ChildProcessWithoutNullStreams | undefined} */
    this.child = undefined;
    /** @type {string[]} */
    this.lines = [];
    this.exited = false;
    /** @type {(() => void) | null} */
    this.wake = null;
    this.start();
  }

  start() {
    const args = this.stubs ? ["--import", STUBS, this.entry] : [this.entry];
    const env = { ...process.env, ...this.env };
    delete env.REDIS_URL;
    delete env.NODE_OPTIONS;
    delete env.NODE_TEST_CONTEXT;
    this.child = spawn(process.execPath, args, {
      cwd: ROOT,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    /** @type {string[]} */
    this.lines = [];
    this.exited = false;
    /** @type {(() => void) | null} */
    this.wake = null;
    const notify = () => {
      const wake = this.wake;
      this.wake = null;
      wake?.();
    };
    const child = this.child;
    createInterface({ input: /** @type {any} */ (child.stdout) }).on(
      "line",
      (line) => {
        this.lines.push(line);
        notify();
      },
    );
    createInterface({ input: /** @type {any} */ (child.stderr) }).on(
      "line",
      (line) => this.stderr.push(line),
    );
    child.stdin?.on("error", () => {}); // 落ちたプロセスへの書き込み
    child.on("close", () => {
      if (child !== this.child) return;
      this.exited = true;
      notify();
    });
  }

  /** @param {number} ms */
  waitLine(ms) {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.wake = null;
        resolve(undefined);
      }, ms);
      this.wake = () => {
        clearTimeout(timer);
        resolve(undefined);
      };
    });
  }

  /**
   * 1 件の要求を送り、その応答（無いこともある）を返す。
   * 要求のあとに必ず同期で reject になる probe を送り、probe の応答をもって区切りとする。
   * @param {string} line
   * @returns {Promise<Exchange>}
   */
  async request(line) {
    const probeId = `probe-${this.probeCount}`;
    const probe = probeLine(this.probeCount++);
    this.child?.stdin?.write(`${line}\n${probe}\n`);
    const deadline = Date.now() + TIMEOUT_MS;
    let probed;
    for (;;) {
      probed = this.lines.some((l) => l.includes(`"${probeId}"`));
      if (probed || this.exited) break;
      if (Date.now() > deadline) throw new Error(`timeout: ${line}`);
      await this.waitLine(TIMEOUT_MS);
    }
    // この要求の応答: id がこの要求のイベントの id か、id の無い行（エラー行）。
    // ほかの id の行は前の要求の遅れた応答なので late に分ける（比較の側で空であることを確かめる）
    const id = eventIdOf(line);
    /** @param {string} l */
    const mine = (l) => {
      const res = parseJson(l);
      if (res === undefined || !("id" in res)) return true;
      return id !== undefined && res.id === id;
    };
    const others = () =>
      this.lines.filter((l) => !l.includes(`"probe-`) && mine(l));
    // 応答が無いときは、遅れた応答か、例外でプロセスが落ちるのを少し待つ
    const settle = Date.now() + SETTLE_MS;
    while (probed && !this.exited && others().length === 0) {
      const left = settle - Date.now();
      if (left <= 0) break;
      await this.waitLine(left);
    }
    // このプロセスが止まっていた場合、タイマーが届いている出力より先に動くことがあるので、
    // I/O を一巡させてから判断する
    for (let i = 0; i < 3 && probed && others().length === 0; i++) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    this.late.push(
      ...this.lines.filter((l) => !l.includes(`"probe-`) && !mine(l)),
    );
    const result = { stdout: others(), exited: this.exited };
    this.lines = [];
    return result;
  }

  async restart() {
    await this.stop();
    this.start();
  }

  async stop() {
    const child = this.child;
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    await new Promise((resolve) => {
      child.once("close", resolve);
      child.stdin?.end();
    });
  }
}
