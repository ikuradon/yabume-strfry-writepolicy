// 消去が動いているリレーに与える影響を測る。合成の大きな DB（署名は偽、import --no-verify）を作り、
// 書き込みの OK までの時間を、消していないとき・ジョブの小分け・strfry delete 1 回で比べる。
//
//   HARNESS_IMAGE=... node harness/vanish/load.mjs build <件数>   DB を作る（.work/vanish-load。使い回す）
//   node harness/vanish/load.mjs prepare                          測るための写しを作る（run の前に毎回）
//   HARNESS_IMAGE=... node harness/vanish/load.mjs run            1 分ほどで測り、表を JSON で出す
//
// COLD=1 なら、消す前に DB のファイルをページキャッシュから落とす。

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createStrfry } from "../../lib/strfry-cli.mjs";
import { deleteInBatches } from "../../lib/vanish-job.mjs";
import { Client, publicKeys, sh, signAll, sleep } from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const work = join(here, "../.work/vanish-load");
const image = process.env.HARNESS_IMAGE ?? "";
const [mode, size] = process.argv.slice(2);
const NAME = "wp-vanish-load";
const VICTIMS = 6;
const PER_VICTIM = 5000;
const now = Math.floor(Date.now() / 1000);

const conf = `db = "/db/"
dbParams { mapsize = 107374182400 }
relay { bind = "0.0.0.0"
 port = 7777
 nofiles = 0 }
`;
const mounts = [
  "-v",
  `${work}/db:/db`,
  "-v",
  `${work}/conf:/etc/strfry.conf:ro`,
];
const hash = (/** @type {string} */ s) =>
  createHash("sha256").update(s).digest("hex");
const victim = (/** @type {number} */ i) => hash(`victim ${i}`);

if (mode === "build") {
  const total = Number(size);
  rmSync(work, { recursive: true, force: true });
  mkdirSync(join(work, "db"), { recursive: true });
  writeFileSync(join(work, "conf"), conf);
  const child = spawn(
    "docker",
    ["run", "--rm", "-i", ...mounts, image].concat([
      "import",
      "--no-verify",
      "--debounce-millis=0",
      "--write-batch=20000",
    ]),
    { stdio: ["pipe", "ignore", "ignore"] },
  );
  const every = Math.floor(total / (VICTIMS * PER_VICTIM));
  let lines = [];
  for (let i = 0; i < total; i++) {
    // 消す人のイベントは全体に散らばる（本番と同じく、時刻と id の順でばらばらのページにある）
    const mine = i % every === 0 ? Math.floor(i / every) : -1;
    const pubkey = mine >= 0 ? victim(mine % VICTIMS) : hash(`p${i % 50000}`);
    const id = hash(`e${i}`);
    lines.push(
      JSON.stringify({
        id,
        pubkey,
        created_at: 1_600_000_000 + i * 10,
        kind: i % 3 === 0 ? 7 : 1,
        tags: [
          ["e", hash(`e${Math.max(0, i - (i % 997))}`)],
          ["p", hash(`p${(i * 7) % 50000}`)],
        ],
        content: id.repeat(3),
        sig: id + id,
      }),
    );
    if (lines.length === 2000 || i === total - 1) {
      if (!child.stdin.write(lines.join("\n") + "\n")) {
        await new Promise((resolve) => child.stdin.once("drain", resolve));
      }
      lines = [];
    }
  }
  child.stdin.end();
  await new Promise((resolve) => child.on("close", resolve));
  console.log(sh("du", ["-sh", join(work, "db")]).trim());
  process.exit(0);
}

// 測るときは毎回同じ DB の写しから始める。写しは prepare で作り、ディスクに書き終えておく
// （書き戻しが計測に混ざらないように）
const run = join(work, "run");
if (mode === "prepare") {
  rmSync(run, { recursive: true, force: true });
  cpSync(join(work, "db"), run, { recursive: true });
  sh("sync", ["-f", join(run, "data.mdb")]);
  process.exit(0);
}
mounts[1] = `${run}:/db`;
const dropCache = () => {
  if (process.env.COLD !== "1") return;
  sh("dd", [
    `of=${run}/data.mdb`,
    "oflag=nocache",
    "conv=notrunc,fdatasync",
    "count=0",
  ]);
};
sh(
  "docker",
  ["run", "-d", "--rm", "--name", NAME, "-p", "127.0.0.1::7777"].concat(
    mounts,
    image,
  ),
);
/** @type {Record<string, any>[]} */
const rows = [];
try {
  const port = sh("docker", ["port", NAME, "7777"]).trim().split("\n")[0];
  const relay = await Client.connect(`ws://${port}`);
  const { writer } = publicKeys(["writer"]);
  const events = signAll(
    Array.from({ length: 4000 }, (_, i) => ({
      by: "writer",
      pubkey: writer,
      created_at: now - i,
      content: `load ${i}`,
    })),
  );
  let next = 0;
  /** その間ずっと 20ms ごとに書き込み、OK までの時間を測る @param {() => Promise<any>} work_ */
  const during = async (/** @type {string} */ name, work_) => {
    /** @type {number[]} */
    const ms = [];
    /** @type {Promise<void>[]} */
    const pending = [];
    let on = true;
    const writing = (async () => {
      while (on) {
        const start = performance.now();
        pending.push(
          relay.publish(events[next++]).then(() => {
            ms.push(performance.now() - start);
          }),
        );
        await sleep(20);
      }
    })();
    const start = performance.now();
    const extra = await work_();
    const seconds = (performance.now() - start) / 1000;
    on = false;
    await writing;
    await Promise.all(pending);
    ms.sort((a, b) => a - b);
    const at = (/** @type {number} */ q) =>
      Math.round(ms[Math.min(ms.length - 1, Math.floor(ms.length * q))] * 10) /
      10;
    rows.push({
      name,
      seconds: Math.round(seconds * 10) / 10,
      writes: ms.length,
      p50_ms: at(0.5),
      p99_ms: at(0.99),
      max_ms: at(1),
      ...extra,
    });
    console.error(JSON.stringify(rows.at(-1)));
  };
  const strfry = createStrfry({
    bin: "docker",
    args: ["exec", NAME, "/app/strfry"],
  });
  const idsOf = async (/** @type {number} */ i) => {
    /** @type {string[]} */
    const ids = [];
    await strfry.scan({ authors: [victim(i)] }, (e) => ids.push(e.id));
    return ids;
  };
  /** ジョブと同じ小分け @param {string[]} ids */
  const asJob = async (ids) => {
    /** @type {Record<string, any>} */
    const report = {};
    await deleteInBatches(
      ids,
      { batch_events: 100, max_batch_ms: 500, pause_ms: 200 },
      { strfry, sleep },
      report,
    );
    return report;
  };
  /** 小分けにしない @param {string[]} ids */
  const atOnce = async (ids) => {
    await strfry.deleteIds(ids);
    return { deleted: ids.length };
  };

  /** 手で消すときのように、公開鍵で（これだけの id は 1 つの引数に入らない） */
  const byAuthor = async () => {
    const filter = `--filter=${JSON.stringify({ authors: [victim(3)] })}`;
    const child = spawn("docker", [
      ...["exec", NAME, "/app/strfry", "delete", filter],
    ]);
    child.stderr.resume();
    await new Promise((resolve) => child.on("close", resolve));
    return { deleted: PER_VICTIM };
  };

  await during("baseline", () => sleep(4000));
  await during(
    "start a strfry command (scan --count of nothing) x10",
    async () => {
      for (let i = 0; i < 10; i++)
        await strfry.scan({ ids: ["00".repeat(32)] }, () => {});
    },
  );
  for (const { name, by, n, how } of [
    { name: "job, first deletion", by: 0, n: 100, how: asJob },
    { name: "job, second person", by: 1, n: 500, how: asJob },
    { name: "one strfry delete", by: 2, n: 100, how: atOnce },
    { name: "one strfry delete", by: 4, n: 1000, how: atOnce },
    { name: "one strfry delete", by: 3, n: PER_VICTIM, how: byAuthor },
  ]) {
    const ids = (await idsOf(by)).slice(0, n);
    // 2 人目は、前の削除で木や索引の上の方のページが温まった状態から（続けて消すときの速さ）
    if (by !== 1) dropCache();
    await during(`${name} (${n} events)`, () => how(ids));
  }
  relay.close();
} finally {
  sh("docker", ["rm", "-f", NAME]);
}
console.log(JSON.stringify(rows, null, 1));
