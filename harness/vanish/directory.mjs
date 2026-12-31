// ディレクトリの消去の要求（NIP-62）の通し試験。node を足した strfry（relay・router・ジョブ）と、要求を持つ
// 元のリレーを compose で動かし、合成のイベントだけで確かめる。約 1 分。
//
//   DIRECTORY_IMAGE=<scripts/add-node.Dockerfile で作ったもの> HARNESS_IMAGE=<元のリレーの strfry> \
//     node harness/vanish/directory.mjs
//
// 署名器のイメージ（wp-harness-signer）が要る。コンテナと DB は終わるときに消す（KEEP=1 なら残す）。

import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { hasPluginError } from "../../lib/strfry-cli.mjs";
import { renderRecord } from "../../lib/vanish.mjs";
import { Client, publicKeys, sh, signAll, sleep, until } from "./lib.mjs";

const here = import.meta.dirname;
const root = join(here, "../..");
const work = join(here, "../.work/directory-e2e");
const rootless = sh("docker", ["info", "-f", "{{.SecurityOptions}}"]).includes(
  "rootless",
);
const env = {
  ...process.env,
  WORK: work,
  HARNESS_USER: rootless
    ? "0:0"
    : `${process.getuid?.()}:${process.getgid?.()}`,
};
/** @param {string[]} args */
const compose = (...args) =>
  sh(
    "docker",
    ["compose", "-f", join(here, "directory.compose.yaml"), ...args],
    { env },
  );
/** @param {string} service */
const idOf = (service) => compose("ps", "-aq", service).trim();
/** @param {string} service @param {string[]} args */
const strfry = (service, ...args) =>
  sh("docker", ["exec", idOf(service), "/app/strfry", ...args]);
/** @param {string} service */
const logs = (service) => compose("logs", "--no-log-prefix", service);

let failed = 0;
/** @param {string} what @param {unknown} ok @param {unknown} [detail] */
const check = (what, ok, detail) => {
  if (!ok) failed++;
  const at = (performance.now() / 1000).toFixed(0).padStart(3);
  console.log(
    `${ok ? "ok  " : "NG  "} ${at}s ${what}${!ok && detail !== undefined ? ` ${JSON.stringify(detail)}` : ""}`,
  );
};

// --- 準備 ---
rmSync(work, { recursive: true, force: true });
for (const d of ["db", "source-db", "vanish", "live/vanish", "live/releases"]) {
  mkdirSync(join(work, d), { recursive: true });
}
const live = join(work, "live");
for (const rev of ["r1", "r2"]) {
  const to = join(live, "releases", rev);
  mkdirSync(to);
  // node_modules なしで動くこと
  for (const f of [
    "directory.mjs",
    "vanish.mjs",
    "requests.mjs",
    "log.mjs",
    "lib",
  ]) {
    cpSync(join(root, f), join(to, f), { recursive: true });
  }
  writeFileSync(join(to, "REVISION"), `${rev}\n`);
  symlinkSync("../../vanish", join(to, "vanish"));
}
/** @param {string} rev */
const switchTo = (rev) => {
  symlinkSync(`releases/${rev}`, join(live, "next"));
  renameSync(join(live, "next"), join(live, "current"));
};
switchTo("r1");
writeFileSync(join(live, ".env"), "SECRET=1\n");

const conf = (/** @type {string} */ plugin) => `db = "/db/"
dbParams { mapsize = 1073741824 }
relay {
  bind = "0.0.0.0"
  port = 7777
  nofiles = 0
  writePolicy { plugin = "${plugin}" }
}
`;
const PLUGIN = "/writepolicy/current/directory.mjs";
writeFileSync(join(work, "relay.conf"), conf(PLUGIN));
writeFileSync(join(work, "source.conf"), conf(""));
writeFileSync(
  join(work, "router.conf"),
  `connectionTimeout = 2
streams {
  down { dir = "down", urls = ["ws://source:7777"], filter = { "kinds" = [0, 3, 10002, 62] }, pluginDown = "${PLUGIN}" }
}
`,
);
const configPath = join(work, "vanish/config.json");
/** @param {object} config */
const configure = (config) => {
  writeFileSync(
    `${configPath}.new`,
    JSON.stringify({
      relay_urls: ["wss://directory.example.com"],
      interval_seconds: 1,
      settle_seconds: 4,
      ...config,
    }),
  );
  renameSync(`${configPath}.new`, configPath);
};

// --- 合成のイベント。置き換え可能な kind なので、1 人 3 件まで。人を多くする ---
const crowd = Array.from({ length: 60 }, (_, i) => `c${i}`);
const pk = publicKeys([
  ...["named", "source", "other", "late", "bystander"],
  ...crowd,
  ...["fresh0", "fresh1", "fresh2"],
]);
const now = Math.floor(Date.now() / 1000);
const T = now - 600;
/** @param {string} by @param {number} created_at @param {object} [rest] */
const draft = (by, created_at, rest = {}) => ({
  by,
  pubkey: pk[by],
  created_at,
  ...rest,
});
/** @param {string} by @param {number} at */
const lists = (by, at) =>
  [0, 3, 10002].map((kind) =>
    draft(by, at, { kind, content: `${kind} ${at}` }),
  );
/** @param {string} by @param {string} relay */
const request = (by, relay) =>
  draft(by, T, { kind: 62, tags: [["relay", relay]] });
const SOURCE = "wss://relay.example.com";
const honoured = ["named", ...crowd];
const gone = signAll(honoured.flatMap((by) => lists(by, T - 100)));
const kept = signAll(
  ["source", "other", "bystander"].flatMap((by) => lists(by, T - 100)),
);
const requests = signAll([
  request("named", "wss://Directory.example.com:443/"),
  request("source", SOURCE),
  request("other", "wss://relay.example.org"),
  ...crowd.map((by) => request(by, "ALL_RELAYS")),
]);
const notRequests = signAll([
  draft("bystander", T - 90, { kind: 0, content: "not a request" }),
  draft("bystander", T - 90),
]);
const forged = {
  ...signAll([request("bystander", "ALL_RELAYS")])[0],
  sig: requests[0].sig,
};
const lateLists = signAll(lists("late", T - 100));
const [lateRequest] = signAll([request("late", "ALL_RELAYS")]);
// 消した後に、ほかのリレーと本人から来る、要求より前（1 件目は別の版）と後のもの
const [oldByRouter, oldByClient, oldAtT, newByRouter, newByClient] = signAll([
  draft("c0", T - 50, { kind: 0, content: "old by the router" }),
  draft("c1", T - 50, { kind: 0, content: "old by a client" }),
  draft("c1", T, { kind: 3, content: "at the time of the request" }),
  draft("c2", T + 1, { kind: 0, content: "came back by the router" }),
  draft("c3", T + 1, { kind: 0, content: "came back by a client" }),
]);
const rejected = signAll(
  [1, 5, 6, 7, 1059, 20001, 30023].map((kind) =>
    draft("bystander", now - 5, { kind }),
  ),
);
// 消している間に入り続ける、ほかの人の新しいイベント（ジョブは、今の日付のものが入るのを待って消し始める）
const trickle = signAll(
  Array.from({ length: 200 }, (_, i) =>
    draft(`fresh${i % 3}`, now + Math.floor(i / 4), {
      kind: 0,
      content: `${i}`,
    }),
  ),
);

/** @param {string} service */
const connect = (service) =>
  Client.connect(() => `ws://${compose("port", service, "7777").trim()}`);
/** @param {string} service @param {object} filter */
const count = (service, filter) =>
  Number(strfry(service, "scan", "--count", JSON.stringify(filter)));
/** @param {{ id: string }[]} events */
const stored = (events) => count("relay", { ids: events.map((e) => e.id) });
const importTo = (
  /** @type {string} */ service,
  /** @type {string} */ input,
  /** @type {string[]} */ ...args
) =>
  sh(
    "docker",
    ["exec", "-i", idOf(service), "/app/strfry", "import", ...args],
    {
      input,
    },
  );
/** @param {object[]} events */
const jsonl = (events) =>
  events.map((e) => JSON.stringify(e)).join("\n") + "\n";
/** @param {string} service @returns {any[]} */
const linesOf = (service) =>
  logs(service)
    .split("\n")
    .filter((l) => l.startsWith("{"))
    .map((l) => JSON.parse(l));
const vanishLines = () => linesOf("vanish");
const synced = () => linesOf("requests").filter((l) => l.requests === "synced");
const recorded = () => {
  const path = join(work, "vanish/record.json");
  return existsSync(path)
    ? Object.keys(JSON.parse(readFileSync(path, "utf8")).authors).length
    : 0;
};

/** @type {Client[]} */
const clients = [];
try {
  configure({ mode: "off" });
  // 元のリレーの記録（別の人）。ディレクトリはこれを見てはいけない
  writeFileSync(
    join(live, "vanish/record.json"),
    renderRecord({
      authors: new Map([
        [pk.bystander, { until: now, request: "a".repeat(64), relay: "x" }],
      ]),
      giftWraps: false,
      openRequests: null,
    }),
  );
  compose("up", "-d", "--wait");
  let relay = await connect("relay");
  const source = await connect("source");
  clients.push(relay, source);
  await until("router", () => logs("router").includes("Connected to"));

  // --- 今まで通りの受け取り ---
  const oks = await relay.publishAll([...gone, ...kept, ...lateLists]);
  check(
    "kind 0・3・10002 は受け付ける（元のリレーの記録は効かない）",
    oks.every((r) => r.ok),
    oks.find((r) => !r.ok),
  );
  const nos = await relay.publishAll(rejected);
  check(
    "ほかの kind は、前のプラグインと同じ文で断る",
    nos.every((r) => !r.ok && r.msg.endsWith("is not in the whitelist")),
    nos,
  );

  // --- 要求を集める: 溜まっている分・router が止まっていた間の分はサービスが、その後は router が ---
  await until("first sync", () => synced().length === 1);
  compose("stop", "router");
  importTo("source", jsonl([...requests, ...notRequests]));
  // 署名の合わない要求（元のリレーが検証せずに入れたもの）
  importTo("source", jsonl([forged]), "--no-verify");
  compose("restart", "requests");
  await until("sync", () => synced().length === 2);
  check(
    "requests が、元のリレーの要求だけを、署名を確かめて集める",
    stored(requests) === requests.length &&
      stored([...notRequests, forged]) === 0 &&
      synced().at(-1).stored === requests.length &&
      synced().at(-1).added === requests.length,
    synced(),
  );
  compose("restart", "requests");
  await until("again", () => synced().length === 3);
  check("もう一度動かしても増えない", synced().at(-1).added === 0, synced());
  compose("start", "router");
  await until(
    "router",
    () => logs("router").match(/Connected to/g)?.length === 2,
  );
  await source.publish(lateRequest);
  await until("late request", () => stored([lateRequest]) === 1);
  check("新しい要求は router で届く", true);

  // --- dry run・refuse ---
  configure({ mode: "refuse" });
  await until("record", () => recorded() === honoured.length + 1);
  const refuse = await until("pass", () =>
    vanishLines().findLast((l) => l.mode === "refuse"),
  );
  check(
    "refuse の件数が合う（元のリレーだけを名指しした人は数えない）",
    refuse.requests_all_relays === crowd.length + 1 &&
      refuse.requests_relay === 1 &&
      refuse.requests_other === 2 &&
      refuse.events === gone.length + 3 &&
      refuse.deleted === 0,
    refuse,
  );
  await sleep(1100);
  const no = await relay.publish(oldByClient);
  check("relay が拒否する", !no.ok && no.msg.includes("NIP-62"), no);
  await source.publish(oldByRouter);
  await until("router", () =>
    /pluginDown blocked event .*NIP-62/.test(logs("router")),
  );
  check("router が拒否する", stored([oldByRouter]) === 0);
  check("何も消えない", stored(gone) === gone.length);

  // --- apply。消している途中でジョブを、続けて relay を強制終了する ---
  let trickling = true;
  let sent = 0;
  const trickles = (async () => {
    for (const e of trickle) {
      if (!trickling) break;
      await source.publish(e); // router から入る。ほかの人の新しいイベント
      sent++;
      await sleep(250);
    }
  })();
  configure({ mode: "apply", batch_events: 5, pause_ms: 300 });
  await until("first batch", () => stored(gone) < gone.length, 30_000);
  compose("kill", "vanish");
  const left = stored(gone);
  check(`途中でジョブを強制終了しても relay は動く（残り ${left}）`, left > 0);
  const pid = sh("docker", ["inspect", "-f", "{{.State.Pid}}", idOf("relay")]);
  process.kill(Number(pid), "SIGKILL");
  await sleep(1500);
  relay = await connect("relay");
  clients.push(relay);
  check(
    "relay が落ちた直後も拒否が効く",
    !(await relay.publish(oldByClient)).ok,
  );
  compose("up", "-d");
  await until("rest", () => stored([...gone, ...lateLists]) === 0, 40_000);
  check("起動し直すと残りも消える", true);
  check(
    "ほかの人のもの・要求は残る",
    stored(kept) === kept.length &&
      stored([...requests, lateRequest]) === requests.length + 1,
  );
  await until("router again", async () => {
    await source.publish(newByRouter);
    return stored([newByRouter]) === 1;
  });
  check(
    "要求より後のものは、router からも本人からも受け付ける",
    (await relay.publish(newByClient)).ok,
  );
  check(
    "要求と同じ時刻のものは受け付けない",
    !(await relay.publish(oldAtT)).ok,
  );

  // --- 版の切り替え ---
  switchTo("r2");
  await until(
    "new release",
    () => /vanish\.mjs rev=r2/.test(logs("vanish")),
    20_000,
  );
  check("版を切り替えると、ジョブが新しい版で起動し直す", true);
  await relay.publish(oldByClient);
  await until("plugins", () =>
    ["relay", "router"].every((s) => logs(s).includes("directory.mjs rev=r2")),
  );
  check(
    "relay と router のプラグインも、拒否も新しい版で続く",
    !(await relay.publish(oldByClient)).ok,
  );
  trickling = false;
  await trickles;
  check("router の受け取りが続いている", sent > 0 && stored(trickle) === 3);

  // --- DB の復元の後 ---
  compose("stop", "vanish", "router");
  importTo("relay", jsonl(gone));
  // 要求の後に新しい kind 0 を出した 2 人の古い kind 0 は、入らない
  const offline = compose(
    ...["run", "--rm", "--no-deps", "-T", "vanish", "--once", "--offline"],
  );
  check(
    "--once --offline で消し終える",
    JSON.parse(offline.trim().split("\n").at(-1) ?? "").deleted ===
      gone.length - 2 && stored(gone) === 0,
    offline,
  );

  // --- requests: 版の切り替え（1 分に 1 回見る）と、相手がいないとき ---
  await until(
    "requests on r2",
    () => /requests\.mjs rev=r2/.test(logs("requests")),
    65_000,
  );
  check("requests も新しい版で起動し直す", true);
  // 署名の合わない要求は毎回届くので、プラグインが呼ばれる
  const broken = sh("docker", [
    "exec",
    idOf("requests"),
    "sh",
    "-c",
    "sed 's/directory.mjs/missing.mjs/' /etc/strfry.conf > /tmp/broken.conf;" +
      " STRFRY_CONFIG=/tmp/broken.conf timeout 5 node /writepolicy/current/requests.mjs || true",
  ]);
  check(
    "プラグインが起動できなければ synced と言わない",
    broken.includes("write policy failed") && !broken.includes("synced"),
    broken,
  );
  compose("stop", "source");
  compose("restart", "requests");
  const down = await until("error", () =>
    linesOf("requests").findLast((l) => l.requests === "error"),
  );
  check(
    "相手がいなければ error を出す",
    /connection error/.test(down.error),
    down,
  );

  // --- ログと木 ---
  const vanishLog = logs("vanish") + logs("requests");
  check(
    "ジョブのログに公開鍵・id もエラーも無い",
    !/[0-9a-f]{32}/.test(vanishLog) &&
      !vanishLines().some((l) => l.vanish === "error"),
    vanishLines().filter((l) => l.vanish === "error"),
  );
  check(
    "strfry の設定のエラー・プラグインの異常が無い",
    !["relay", "router"].some((s) => hasPluginError(logs(s))),
  );
  check(
    "relay のコンテナから .env が見えない",
    sh("docker", ["exec", idOf("relay"), "cat", "/writepolicy/.env"]) === "",
  );
  const tree = strfry("relay", "negentropy", "list");
  check(
    "negentropy の木の数が DB の件数と合う",
    Number(/size: (\d+)/.exec(tree)?.[1]) === count("relay", {}),
    [tree, count("relay", {})],
  );
} catch (error) {
  failed++;
  console.log(`NG   ${/** @type {Error} */ (error).stack}`);
} finally {
  for (const c of clients) c.close();
  for (const s of ["relay", "router", "vanish", "requests"]) {
    try {
      writeFileSync(join(work, `${s}.log`), logs(s));
    } catch {
      // 上がっていない
    }
  }
  if (process.env.KEEP !== "1") {
    compose("down", "-v", "-t", "1");
    for (const d of ["db", "source-db", "live", "vanish"]) {
      rmSync(join(work, d), { recursive: true, force: true });
    }
  }
}
console.log(failed === 0 ? "PASS" : `FAILED: ${failed}`);
process.exit(failed === 0 ? 0 : 1);
