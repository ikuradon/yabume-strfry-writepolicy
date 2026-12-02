#!/usr/bin/env node
// 入口を strfry と同じ起動のしかた（/bin/sh -c <コマンド>。shebang と実行権限が要る）で動かし、
// 1 件ずつ要求して応答を照合する。1 件でも違えば（または期限内に応答が無ければ）そこで止めて 1 で終わる。
// node_modules に依存しない（本番のイメージの node でそのまま動く）。
//
//   node scripts/smoke.mjs --app <app.mjs のコマンド> --nip70 <nip70.mjs のコマンド> [--redis]
//
// --redis を付けると、Redis に問い合わせる経路（国内・海外の IP からの書き込み）も確かめる
// （Redis に届くネットワークで動かすこと）。

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    app: { type: "string" },
    nip70: { type: "string" },
    redis: { type: "boolean", default: false },
    timeout: { type: "string", default: "5000" },
  },
});
const TIMEOUT_MS = Number(values.timeout);

const P = "f".repeat(63) + "0"; // パスポートも許可リストも持たない pubkey
const DENIED =
  "f1ea91eeab7988ed00e3253d5d50c66837433995348d7d97f968a0ceb81e0929";

/**
 * @param {string} id
 * @param {object} event
 * @param {string} sourceType
 * @param {string} sourceInfo
 */
const req = (id, event, sourceType, sourceInfo) =>
  JSON.stringify({
    type: "new",
    event: {
      id,
      pubkey: P,
      created_at: 1700000000,
      kind: 1,
      tags: [],
      content: "",
      ...event,
    },
    receivedAt: 1700000000,
    sourceType,
    sourceInfo,
  });

const PROTECTED = "blocked: event marked as protected";
const REPOST = "blocked: reposts can't embed protected events";
const INVALID = '{"action":"reject","msg":"error: invalid request"}';
/** @param {string} id @param {string} [msg] */
const res = (id, msg) =>
  JSON.stringify(
    msg === undefined
      ? { id, action: "accept" }
      : { id, action: "reject", msg },
  );

const EMBED = JSON.stringify({ id: "e", kind: 1, tags: [["-"]], content: "" });

/** @type {Array<[string, string]>} 要求と、期待する応答 */
const nip70Cases = [
  [req("n1", {}, "Stored", ""), res("n1")],
  [req("n2", { tags: [["-"]] }, "Stored", ""), res("n2", PROTECTED)],
  [
    req("n3", { kind: 6, content: EMBED }, "Stream", "wss://x"),
    res("n3", REPOST),
  ],
  [req("n4", { tags: [["-", "x".repeat(256)]] }, "Stored", ""), res("n4")],
  ['{"type":"new","event":null}', INVALID],
];

/** @type {Array<[string, string]>} */
const appCases = [
  [req("a1", { tags: [["-"]] }, "Stream", "wss://x"), res("a1", PROTECTED)],
  [
    req("a2", { kind: 16, content: EMBED }, "Stream", "wss://x"),
    res("a2", REPOST),
  ],
  [req("a3", {}, "Stream", "wss://x"), res("a3")],
  [
    req("a4", { pubkey: DENIED }, "IP4", "127.0.0.1"),
    res("a4", `blocked: pubkey ${DENIED} not allowed`),
  ],
  [req("a5", {}, "IP4", "127.0.0.1"), res("a5")],
  ['{"type":"new","event":null}', INVALID],
];
/** @type {Array<[string, string]>} */
const redisCases = [
  [req("r1", {}, "IP4", "126.0.0.1"), res("r1")], // 国内（SoftBank）
  [
    req("r2", {}, "IP4", "8.8.8.8"),
    res("r2", "blocked: Country US not allowed"),
  ],
  [req("r3", { kind: 7 }, "IP4", "8.8.8.8"), res("r3")], // kind の許可リスト
];

/**
 * @param {string} command
 * @param {Array<[string, string]>} cases
 */
const check = async (command, cases) => {
  console.log(`== ${command}`);
  const child = spawn("/bin/sh", ["-c", command], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  const lines = createInterface({ input: child.stdout })[
    Symbol.asyncIterator
  ]();
  let failed = false;
  try {
    for (const [request, expected] of cases) {
      child.stdin.write(request + "\n");
      /** @type {ReturnType<typeof setTimeout> | undefined} */
      let timer;
      const timeout = new Promise((resolve) => {
        timer = setTimeout(() => resolve({ timeout: true }), TIMEOUT_MS);
      });
      const got = /** @type {any} */ (
        await Promise.race([lines.next(), timeout])
      );
      clearTimeout(timer);
      const actual = got.timeout
        ? "(no response)"
        : got.done
          ? "(exited)"
          : got.value;
      if (actual !== expected) {
        console.log(
          `NG ${request}\n   expected ${expected}\n   actual   ${actual}`,
        );
        failed = true;
        break;
      }
      console.log(`ok ${actual}`);
    }
  } finally {
    child.kill();
  }
  return !failed;
};

let ok = true;
if (values.nip70) ok = (await check(values.nip70, nip70Cases)) && ok;
if (ok && values.app) {
  ok =
    (await check(
      values.app,
      values.redis ? [...appCases, ...redisCases] : appCases,
    )) && ok;
}
console.log(ok ? "SMOKE OK" : "SMOKE FAILED");
process.exit(ok ? 0 : 1);
