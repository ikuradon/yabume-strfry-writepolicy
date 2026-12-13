// プラグインの 1 件ごとの時間を、node 側と strfry 側に分けて測る（node --import で読み込む。本番では使わない）。
//
// strfry の Writer は 1 件書いて応答を待つので、プラグインから見ると
//   node 側   = stdin に要求が届いてから stdout に応答を書き終えるまで
//   strfry 側 = 応答を書き終えてから次の要求が届くまで（strfry の処理・ログ・パイプの往復）
// が交互に来る。Writer が詰まっている（次の要求がすでに待っている）間だけを数えるため、strfry 側が
// IDLE_US を超えた区間（受信の待ち）は捨てる。
// 1 秒ごとに TIMING_OUT（既定 /harness-out/timing.jsonl）へ 1 行追記する。

import { appendFileSync } from "node:fs";

const OUT = process.env.TIMING_OUT ?? "/harness-out/timing.jsonl";
const IDLE_US = Number(process.env.TIMING_IDLE_US ?? 2000);

let arrived = 0n;
let written = 0n;
let pending = false;
const acc = { n: 0, nodeUs: 0, gaps: 0, strfryUs: 0, idle: 0 };

const stdin = process.stdin;
const emit = stdin.emit.bind(stdin);
/** @type {(event: string | symbol, ...args: any[]) => boolean} */
const onEmit = (event, ...args) => {
  if (event === "data") {
    const now = process.hrtime.bigint();
    if (written !== 0n && !pending) {
      const gap = Number(now - written) / 1000;
      if (gap <= IDLE_US) {
        acc.strfryUs += gap;
        acc.gaps++;
      } else acc.idle++;
    }
    arrived = now;
    pending = true;
  }
  return emit(event, ...args);
};
stdin.emit = /** @type {typeof stdin.emit} */ (onEmit);

const stdout = process.stdout;
const write = stdout.write.bind(stdout);
/** @type {(...args: any[]) => boolean} */
const onWrite = (...args) => {
  const r = write(.../** @type {[any]} */ (args));
  const now = process.hrtime.bigint();
  if (pending) {
    acc.nodeUs += Number(now - arrived) / 1000;
    acc.n++;
    pending = false;
  }
  written = now;
  return r;
};
stdout.write = /** @type {typeof stdout.write} */ (onWrite);

setInterval(() => {
  if (acc.n === 0) return;
  appendFileSync(
    OUT,
    JSON.stringify({
      t: Date.now(),
      pid: process.pid,
      n: acc.n,
      nodeUs: Math.round(acc.nodeUs),
      gaps: acc.gaps,
      strfryUs: Math.round(acc.strfryUs),
      idle: acc.idle,
    }) + "\n",
  );
  acc.n = 0;
  acc.nodeUs = 0;
  acc.gaps = 0;
  acc.strfryUs = 0;
  acc.idle = 0;
}, 1000).unref();
