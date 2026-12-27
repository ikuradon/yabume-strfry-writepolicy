#!/usr/bin/env node
// 入口を strfry と同じ起動のしかた（/bin/sh -c <コマンド>。shebang と実行権限が要る）で動かし、
// 1 件ずつ要求して応答を照合する。1 件でも違えば（または期限内に応答が無ければ）そこで止めて 1 で終わる。
// 本番のイメージの node でそのまま動く（--redis のときだけ、入口の版の node_modules の dotenv を使う）。
//
//   node scripts/smoke.mjs --app <app.mjs のコマンド> --nip70 <nip70.mjs のコマンド> \
//     --directory <directory.mjs のコマンド> [--redis]
//
// --redis を付けると、Redis に問い合わせる経路（国内・海外の IP からの書き込み）も確かめる
// （Redis に届くネットワークで動かすこと）。その前に、app.mjs と同じ .env（dotenv で読む）の
// REDIS_URL に PING して疎通を確かめ、照合の間に app.mjs が Redis のエラーを出したら失敗にする
// （Redis が落ちていても、パスポートを持たない pubkey の判断は同じになるため）。
// 入口のディレクトリに REVISION があれば、起動時の 1 行（lib/revision.mjs）の版と一致するかも確かめる。

import { spawn } from "node:child_process";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { connect } from "node:net";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    app: { type: "string" },
    nip70: { type: "string" },
    directory: { type: "string" },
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
const EPHEMERAL = "blocked: ephemeral events are not routed";
const NIP29 = "blocked: NIP-29 group events are not routed";
const DM = "blocked: direct messages are not routed";
const INVALID = '{"action":"reject","msg":"error: invalid request"}';
/** @param {string} id @param {string} [msg] */
const res = (id, msg) =>
  JSON.stringify(
    msg === undefined
      ? { id, action: "accept" }
      : { id, action: "reject", msg },
  );

const EMBED = JSON.stringify({ id: "e", kind: 1, tags: [["-"]], content: "" });

/** strfry の文字列検索に掛からない、整形した埋め込み */
const PRETTY_EMBED = JSON.stringify(JSON.parse(EMBED), null, 2);

/** strfry がエスケープせずに渡す、行の区切りとみなされうる文字 */
const SEPARATORS = { content: "a\u2028b\u2029c", tags: [["t", "\u2028"]] };

/** @type {Array<[string, string]>} 要求と、期待する応答 */
const nip70Cases = [
  [req("n1", {}, "Stored", ""), res("n1")],
  [req("n2", { tags: [["-"]] }, "Stored", ""), res("n2", PROTECTED)],
  [
    req("n3", { kind: 6, content: EMBED }, "Stream", "wss://x"),
    res("n3", REPOST),
  ],
  [req("n4", { tags: [["-", "x".repeat(256)]] }, "Stored", ""), res("n4")],
  [req("n5", { kind: 20001 }, "Stored", ""), res("n5", EPHEMERAL)],
  [req("n6", { kind: 9, tags: [["h", "g"]] }, "Stored", ""), res("n6", NIP29)],
  [req("n7", { kind: 1059 }, "Stored", ""), res("n7", DM)],
  [
    req("n8", { kind: 6, content: PRETTY_EMBED }, "Stored", ""),
    res("n8", REPOST),
  ],
  [req("n9", SEPARATORS, "Stored", ""), res("n9")],
  ['{"type":"new","event":null}', INVALID],
];

const KIND = "blocked: the kind of the event is not in the whitelist";
/** @type {Array<[string, string]>} */
const directoryCases = [
  [req("d1", { ...SEPARATORS, kind: 0 }, "Stream", "wss://x"), res("d1")],
  [req("d2", { kind: 3 }, "IP4", "192.0.2.1"), res("d2")],
  [req("d3", { kind: 10002 }, "IP4", "192.0.2.1"), res("d3")],
  [req("d4", { kind: 62 }, "Stream", "wss://x"), res("d4")],
  [req("d5", {}, "IP4", "192.0.2.1"), res("d5", KIND)],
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
  [req("a7", { kind: 20001 }, "Stream", "wss://x"), res("a7", EPHEMERAL)],
  [
    req("a4", { pubkey: DENIED }, "IP4", "127.0.0.1"),
    res("a4", `blocked: pubkey ${DENIED} not allowed`),
  ],
  [req("a5", {}, "IP4", "127.0.0.1"), res("a5")],
  [
    req("a6", { kind: 6, content: PRETTY_EMBED }, "IP4", "127.0.0.1"),
    res("a6", REPOST),
  ],
  [req("a8", SEPARATORS, "IP4", "127.0.0.1"), res("a8")],
  ['{"type":"new","event":null}', INVALID],
];
/**
 * Redis に問い合わせる経路。r1・r3 は結果がパスポートによらないので Redis を引かない（lib/policy.mjs）。
 * Redis のエラーを見つけられるのは、国で reject になる r2 だけ。
 * @type {Array<[string, string]>}
 */
const redisCases = [
  [req("r1", {}, "IP4", "126.0.0.1"), res("r1")], // 国内（SoftBank）
  [
    req("r2", {}, "IP4", "8.8.8.8"),
    res("r2", "blocked: Country US not allowed"),
  ],
  [req("r3", { kind: 7 }, "IP4", "8.8.8.8"), res("r3")], // kind の許可リスト
];

/** app.mjs が Redis につながらない・エラーを受けたときに stderr に出すもの */
const REDIS_ERROR =
  /\[ioredis\]|ReplyError|MaxRetriesPerRequestError|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|EHOSTUNREACH|NOAUTH|WRONGPASS/;

/** @param {string[]} args RESP の配列として送るコマンド */
const resp = (args) =>
  `*${args.length}\r\n` +
  args.map((a) => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join("");

/**
 * app.mjs と同じやり方（入口のディレクトリの .env を dotenv で読み、既にある環境変数を優先）で
 * REDIS_URL を決め、PING して +PONG が返るか確かめる。
 * @param {string} appCommand
 * @returns {Promise<boolean>}
 */
const pingRedis = async (appCommand) => {
  const dir = dirname(realpathSync(appCommand));
  const dotenv = createRequire(join(dir, "package.json"))("dotenv");
  /** @type {Record<string, string>} */
  let fileEnv = {};
  if (existsSync(join(dir, ".env"))) {
    fileEnv = dotenv.parse(readFileSync(join(dir, ".env")));
  }
  const raw = process.env.REDIS_URL ?? fileEnv.REDIS_URL;
  if (raw === undefined) {
    console.log("NG redis: REDIS_URL is not set");
    return false;
  }
  const url = new URL(raw);
  if (url.protocol !== "redis:") {
    console.log(`NG redis: unsupported scheme ${url.protocol}`);
    return false;
  }
  const host = url.hostname;
  const port = Number(url.port || 6379);
  /** @type {string[]} */
  const commands = [];
  if (url.password) {
    const password = decodeURIComponent(url.password);
    commands.push(
      url.username
        ? resp(["AUTH", decodeURIComponent(url.username), password])
        : resp(["AUTH", password]),
    );
  }
  commands.push(resp(["PING"]));
  return new Promise((resolve) => {
    let buf = "";
    /** @param {boolean} ok @param {string} message */
    const done = (ok, message) => {
      clearTimeout(timer);
      socket.destroy();
      console.log(`${ok ? "ok" : "NG"} redis ${host}:${port}: ${message}`);
      resolve(ok);
    };
    const socket = connect({ host, port, family: 4 }, () => {
      socket.write(commands.join(""));
    });
    const timer = setTimeout(() => done(false, "timeout"), TIMEOUT_MS);
    socket.on("data", (d) => {
      buf += d.toString("utf8");
      if (/^-/m.test(buf))
        done(false, "error reply"); // 中身（認証の情報を含みうる）は出さない
      else if (buf.includes("+PONG\r\n")) done(true, "PONG");
    });
    socket.on("error", (e) =>
      done(false, /** @type {NodeJS.ErrnoException} */ (e).code ?? "error"),
    );
  });
};

/** @param {string} command */
const expectedRevision = (command) => {
  try {
    return readFileSync(
      join(dirname(realpathSync(command)), "REVISION"),
      "utf8",
    ).trim();
  } catch {
    return undefined;
  }
};

/**
 * @param {string} command
 * @param {Array<[string, string]>} cases
 * @param {{ redis?: boolean }} [options]
 */
const check = async (command, cases, { redis = false } = {}) => {
  console.log(`== ${command}`);
  const child = spawn("/bin/sh", ["-c", command], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  /** @type {string[]} */
  const stderr = [];
  createInterface({ input: child.stderr }).on("line", (line) => {
    stderr.push(line);
    console.log(`   (stderr) ${line}`);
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
    await new Promise((resolve) => setTimeout(resolve, 300)); // stderr を読み切る
  } finally {
    child.kill();
  }
  if (failed) return false;

  const rev = expectedRevision(command);
  const started = stderr.find((l) => l.startsWith("writepolicy started: "));
  if (rev !== undefined && !started?.includes(` rev=${rev} `)) {
    console.log(`NG revision: expected rev=${rev}, got ${started ?? "(none)"}`);
    return false;
  }
  if (started) console.log(`ok ${started}`);
  if (redis) {
    const errors = stderr.filter((l) => REDIS_ERROR.test(l));
    if (errors.length > 0) {
      console.log(`NG redis errors in plugin stderr: ${errors.length} lines`);
      return false;
    }
  }
  return true;
};

let ok = true;
if (values.nip70) ok = (await check(values.nip70, nip70Cases)) && ok;
if (ok && values.directory) ok = await check(values.directory, directoryCases);
if (ok && values.app && values.redis) ok = await pingRedis(values.app);
if (ok && values.app) {
  ok = await check(
    values.app,
    values.redis ? [...appCases, ...redisCases] : appCases,
    { redis: values.redis },
  );
}
console.log(ok ? "SMOKE OK" : "SMOKE FAILED");
process.exit(ok ? 0 : 1);
