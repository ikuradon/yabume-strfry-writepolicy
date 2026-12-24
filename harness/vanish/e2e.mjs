// 消去の要求（NIP-62）の通し試験。使い捨ての strfry（relay・router・相手のリレー）とジョブを compose で
// 動かし、合成のイベントだけで確かめる。
//
//   HARNESS_IMAGE=<strfry と node 24 の入ったイメージ> node harness/vanish/e2e.mjs
//
// 署名器のイメージ（wp-harness-signer。harness/signer.Dockerfile）が要る。先に npm ci しておく。
// コンテナと DB は終わるときに消す（KEEP=1 なら残す）。

import {
  cpSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client, publicKeys, sh, signAll, sleep, until } from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../..");
const work = join(here, "../.work/vanish-e2e");
// rootless の Docker では、コンテナの root がこのユーザーになる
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
  sh("docker", ["compose", "-f", join(here, "compose.yaml"), ...args], { env });
/** @type {Map<string, string>} */
const ids = new Map();
/** compose exec より速い @param {string} service */
const idOf = (service) => {
  const id = ids.get(service) ?? compose("ps", "-aq", service).trim();
  ids.set(service, id);
  return id;
};
/** relay のコンテナ（ジョブと同じ PID 名前空間）で strfry のコマンドを動かす @param {string[]} args */
const strfry = (...args) =>
  sh("docker", ["exec", idOf("relay"), "/app/strfry", ...args]);
/** @param {string} service */
const logs = (service) => compose("logs", "--no-log-prefix", service);

let failed = 0;
/** @param {string} what @param {unknown} ok @param {unknown} [detail] */
const check = (what, ok, detail) => {
  if (!ok) failed++;
  console.log(
    `${ok ? "ok  " : "NG  "} ${(performance.now() / 1000).toFixed(0).padStart(3)}s ${what}${!ok && detail !== undefined ? ` ${JSON.stringify(detail)}` : ""}`,
  );
};

// --- 準備 ---
rmSync(work, { recursive: true, force: true });
for (const d of ["db", "peer-db", "live/vanish", "live/test"]) {
  mkdirSync(join(work, d), { recursive: true });
}
const live = join(work, "live");
for (const f of [
  "app.mjs",
  "nip70.mjs",
  "vanish.mjs",
  "log.mjs",
  "lib",
  "node_modules",
  "test/stubs",
  "package.json",
]) {
  cpSync(join(root, f), join(live, f), { recursive: true });
}
mkdirSync(join(live, "harness/vanish"), { recursive: true });
cpSync(join(here, "register.mjs"), join(live, "harness/vanish/register.mjs"));
writeFileSync(
  join(live, "app.sh"),
  "#!/bin/sh\nexec node --import /writepolicy/harness/vanish/register.mjs /writepolicy/app.mjs\n",
  { mode: 0o755 },
);
const conf = (/** @type {string} */ plugin) => `db = "/db/"
dbParams { mapsize = 1073741824 }
relay {
  bind = "0.0.0.0"
  port = 7777
  nofiles = 0
  writePolicy { plugin = "${plugin}" }
}
`;
writeFileSync(join(work, "relay.conf"), conf("/writepolicy/app.sh"));
writeFileSync(join(work, "peer.conf"), conf(""));
writeFileSync(
  join(work, "router.conf"),
  `connectionTimeout = 2
streams {
  upstream { dir = "down", urls = ["ws://peer:7777"], filter = { "kinds" = [1, 62] }, pluginDown = "/writepolicy/app.sh" }
  zap { dir = "down", urls = ["ws://peer:7777"], filter = { "kinds" = [9735] }, pluginDown = "/writepolicy/nip70.mjs" }
  downstream { dir = "up", urls = ["ws://peer:7777"], pluginUp = "/writepolicy/nip70.mjs" }
}
`,
);
const configPath = join(live, "vanish/config.json");
const base = {
  relay_urls: ["wss://relay.example.com"],
  interval_seconds: 1,
  settle_seconds: 5,
  batch_events: 10,
  pause_ms: 20,
  max_events_per_author: 100,
};
/** @param {object} config */
const configure = (config) => {
  writeFileSync(`${configPath}.new`, JSON.stringify({ ...base, ...config }));
  renameSync(`${configPath}.new`, configPath);
};
const vanishLines = () =>
  logs("vanish")
    .split("\n")
    .filter((l) => l.startsWith("{"))
    .map((l) => JSON.parse(l));

// --- 合成のイベント ---
// 途切れずに書き込む人たち（write policy は 1 人 1 分 100 件まで）
const writers = ["t0", "t1", "t2", "t3", "t4", "t5"];
const names = [
  ...["all", "named", "elsewhere", "bystander", "big", "ours", "wrap"],
  ...writers,
];
const pk = publicKeys(names);
const now = Math.floor(Date.now() / 1000);
const T = now - 600;
/** @param {string} by @param {number} created_at @param {object} [rest] */
const draft = (by, created_at, rest = {}) => ({
  by,
  pubkey: pk[by],
  created_at,
  ...rest,
});
/** @param {string} by @param {string} relay */
const request = (by, relay) =>
  draft(by, T, { kind: 62, tags: [["relay", relay]] });
/** @param {string} by @param {number} n */
const posts = (by, n) => Array.from({ length: n }, (_, i) => draft(by, T - i));
const signed = signAll([
  ...posts("all", 30), // 0-29
  draft("all", T - 5, { kind: 0, content: "{}" }), // 30
  draft("all", T - 5, { kind: 3 }),
  draft("all", T - 5, { kind: 5, tags: [["e", "e".repeat(64)]] }),
  draft("all", T - 5, { kind: 30023, tags: [["d", "x"]] }), // 33
  draft("all", T + 1), // 34: 要求より後
  draft("all", now - 5), // 35
  ...posts("named", 10), // 36-45
  ...posts("elsewhere", 5), // 46-50
  ...posts("bystander", 5), // 51-55
  ...posts("big", 119), // 56-175
  // ジョブの読み取りが、U+2028 で切れて止まらないこと
  draft("big", T - 5, { content: "a\u2028b" }),
  ...posts("ours", 3), // 176-178
  draft("wrap", T - 5, { kind: 1059, tags: [["p", pk.all]] }), // 179
  draft("wrap", T + 5, { kind: 1059, tags: [["p", pk.all]] }), // 180
  draft("bystander", T - 5, { kind: 4, tags: [["p", pk.all]] }), // 181
  request("all", "ALL_RELAYS"), // 182
  request("named", "WSS://Relay.Example.com:443/"),
  request("elsewhere", "wss://relay.example.org"),
  request("big", "ALL_RELAYS"),
  request("ours", "ALL_RELAYS"), // 186
  draft("all", T - 50, { content: "came back by the router" }), // 187
  draft("all", T - 51, { content: "came back by zap", kind: 9735 }), // 188
  draft("all", T - 52, { content: "came back by a client" }), // 189
  draft("all", T - 53, { content: "came back by import" }), // 190
  draft("all", T - 54, { content: "came back by sync" }), // 191
  request("bystander", "ALL_RELAYS"), // 192: 署名を壊して「偽の要求」にする
  ...Array.from({ length: 360 }, (_, i) =>
    draft(writers[i % writers.length], now - 30 + Math.floor(i / 10), {
      content: `live ${i}`,
    }),
  ), // 193-552
]);
const gone = [...signed.slice(0, 34), ...signed.slice(36, 46)];
const big = signed.slice(56, 176);
const kept = [
  ...signed.slice(34, 36),
  ...signed.slice(46, 56),
  ...signed.slice(176, 187),
];
const [byRouter, byZap, byClient, byImport, bySync] = signed.slice(187, 192);
const forged = { ...signed[192], sig: signed[191].sig };
const traffic = signed.slice(193);
const [requestOfAll] = signed.slice(182, 183);
const undo = signAll([
  draft("all", now, { kind: 5, tags: [["e", requestOfAll.id]] }),
])[0];

// U+2028・U+2029 を含むもの（strfry はエスケープせずにプラグインへ渡す）
const separators = signAll([
  draft("bystander", now, {
    content: "a\u2028b\u2029c",
    tags: [["t", "\u2028"]],
  }),
  draft("bystander", now - 1, { content: "\u2028 by the router \u2029" }),
  draft("bystander", now - 2, {
    content: "protected \u2028",
    tags: [["-"]],
  }),
  draft("bystander", now, {
    kind: 6,
    content: JSON.stringify({ tags: [["-"]], content: "\u2028" }, null, 1),
  }),
  draft("all", T - 55, { content: "vanished \u2028" }),
]);

const more = signAll(
  Array.from({ length: 60 }, (_, i) =>
    draft("elsewhere", now + 1 + i, { content: `more ${i}` }),
  ),
);

/** @type {Client[]} */
const clients = [];
const connect = async (/** @type {string} */ service) => {
  // 起動し直すと番号が変わり、直後はまだ無いか、前の番号が返ることがある
  const c = await Client.connect(
    () => `ws://${compose("port", service, "7777").trim()}`,
  );
  clients.push(c);
  return c;
};
/** strfry の DB を直接数える（読み出しの制限を受けない） @param {object} filter */
const count = (filter) =>
  Number(strfry("scan", "--count", JSON.stringify(filter)));
/** @param {{ id: string }[]} events */
const stored = (events) => count({ ids: events.map((e) => e.id) });
const importTo = (
  /** @type {string} */ service,
  /** @type {object[]} */ events,
  /** @type {string[]} */ ...args
) =>
  sh(
    "docker",
    ["exec", "-i", idOf(service), "/app/strfry", "import", ...args],
    { input: events.map((e) => JSON.stringify(e)).join("\n") + "\n" },
  );

try {
  configure({ mode: "off" });
  compose("up", "-d", "--wait");
  let relay = await connect("relay");
  const peer = await connect("peer");
  await until(
    "router",
    () => logs("router").match(/Connected to/g)?.length === 3,
  );

  const first = [...signed.slice(0, 187)];
  importTo("relay", big);
  const oks = await relay.publishAll(first.filter((e) => !big.includes(e)));
  check(
    "off なら、今まで通り全部受け付ける",
    oks.every((r) => r.ok),
  );
  await until(
    "up",
    async () => (await peer.query({ kinds: [62] })).length === 5,
  );
  check("要求（kind 62）は router で写る", true);

  // --- dry run ---
  configure({ mode: "dry_run", protected_pubkeys: [pk.ours] });
  const dry = JSON.parse(
    compose(
      ...["exec", "-T", "vanish", "node", "/writepolicy/vanish.mjs"],
      "--dry-run",
    ),
  );
  const { requests_all_relays, requests_relay, requests_other } = dry;
  check(
    "dry run の件数が合う",
    JSON.stringify([requests_all_relays, requests_relay, requests_other]) ===
      "[2,1,1]" &&
      dry.requests_protected === 1 &&
      dry.authors === 3 &&
      dry.events === gone.length + big.length &&
      dry.largest_author_events === 120 &&
      dry.authors_held === 1,
    dry,
  );
  check("dry run は何も消さない", stored(first) === first.length);

  // --- refuse ---
  configure({ mode: "refuse", protected_pubkeys: [pk.ours] });
  await until("record", () => {
    const { authors } = JSON.parse(
      readFileSync(join(live, "vanish/record.json"), "utf8"),
    );
    return Object.keys(authors).length === 3;
  });
  await sleep(1100);
  const refused = await relay.publish(byClient);
  check(
    "refuse: クライアントからの古いイベントを拒否する",
    !refused.ok && refused.msg.includes("NIP-62"),
    refused,
  );
  const undone = await relay.publish(undo);
  check(
    "refuse: 要求への kind 5 を拒否し、要求が残る",
    !undone.ok && stored([requestOfAll]) === 1,
    undone,
  );
  check("refuse は何も消さない", stored(first) === first.length);

  // --- U+2028・U+2029 を含むイベント ---
  const [plain, viaRouter, protectedOne, repost, vanished] = separators;
  const plainOk = await relay.publish(plain);
  check(
    "U+2028 を含むイベントを受け付け、そのまま返す",
    plainOk.ok &&
      (await relay.query({ ids: [plain.id] }))[0]?.content === plain.content,
    plainOk,
  );
  const repostOk = await relay.publish(repost);
  check(
    "U+2028 を含む、保護イベントの埋め込みを拒否する（NIP-70）",
    !repostOk.ok && repostOk.msg.includes("reposts can't embed"),
    repostOk,
  );
  const vanishedOk = await relay.publish(vanished);
  check(
    "U+2028 を含む、消えた人のイベントを拒否する（NIP-62）",
    !vanishedOk.ok && vanishedOk.msg.includes("NIP-62"),
    vanishedOk,
  );
  await until("up", async () => {
    return (await peer.query({ ids: [plain.id] })).length === 1;
  }).catch(() => {});
  check(
    "U+2028 を含むイベントを router が送る",
    (await peer.query({ ids: [plain.id] })).length === 1,
  );
  importTo("peer", [protectedOne, viaRouter]);
  await until("down", () => stored([viaRouter]) === 1).catch(() => {});
  check("U+2028 を含むイベントを router が受け取る", stored([viaRouter]) === 1);
  check(
    "U+2028 を含む保護イベントを router が受け取らない（NIP-70）",
    stored([protectedOne]) === 0 &&
      logs("router").includes(
        `pluginDown blocked event ${protectedOne.id}: blocked: event marked as protected`,
      ),
  );

  // --- 相手のリレーから戻ってくるもの・偽の要求 ---
  await peer.publishAll([byRouter, byZap]);
  importTo("peer", [forged], "--no-verify");
  await until(
    "router blocks",
    () =>
      logs("router").match(/pluginDown blocked event .*NIP-62/g)?.length === 2,
  );
  await until("forged", () => logs("router").includes("bad signature"));
  check("router の受信（app.mjs・nip70.mjs とも）で拒否する", true);

  // --- apply。消している間も、ほかの人の書き込みが購読者と相手のリレーに届くか ---
  const subscriber = (await connect("relay")).live({
    authors: writers.map((w) => pk[w]),
  });
  const auditBefore = logs("relay").split('{"audit":"accept"').length;
  const publishing = (async () => {
    for (const e of traffic) {
      const { ok, msg } = await relay.publish(e);
      if (!ok) throw new Error(msg);
      await sleep(20);
    }
  })();
  configure({ mode: "apply", protected_pubkeys: [pk.ours] });
  await until("deleted", () => stored(gone) === 0, 30_000);
  check("apply: 要求の時刻までのイベント（kind 5 も）が消える", true);
  check(
    "apply: 要求・要求より後・ほかの人・守る人のものは残る",
    stored(kept) === kept.length,
  );
  check("apply: 上限を超えた人の分は消えない", stored(big) === big.length);
  check("偽の要求には従わない", stored(signed.slice(51, 56)) === 5);
  const heldFile = JSON.parse(
    readFileSync(join(live, "vanish/held.json"), "utf8"),
  );
  check(
    "held.json に、確認を待つ人と件数がある",
    heldFile.length === 1 &&
      heldFile[0].pubkey === pk.big &&
      heldFile[0].events === 120,
  );

  // 確認し、消している途中でジョブを強制終了する
  const confirmed = { [pk.big]: T };
  configure({
    mode: "apply",
    protected_pubkeys: [pk.ours],
    confirmed,
    batch_events: 5,
    pause_ms: 100,
  });
  await until("part of big", () => stored(big) < big.length);
  compose("kill", "vanish");
  const left = stored(big);
  check(
    `消している途中で強制終了しても、relay は動く（残り ${left}）`,
    left > 0,
  );
  configure({ mode: "apply", protected_pubkeys: [pk.ours], confirmed });
  compose("up", "-d", "vanish");
  await until("rest of big", () => stored(big) === 0, 40_000);
  check("起動し直すと残りも消える", true);
  await publishing;
  await until("live", () => subscriber.length >= traffic.length, 5000).catch(
    () => {},
  );
  check(
    `消している間の書き込みが購読者に全部届く（${traffic.length} 件）`,
    new Set(subscriber.map((e) => e.id)).size === traffic.length,
    subscriber.length,
  );
  await sleep(500);
  const atPeer = await peer.query({
    authors: writers.map((w) => pk[w]),
  });
  check("router も全部写す", atPeer.length === traffic.length, atPeer.length);

  // --- 写しからの戻り ---
  const peerUrl = "ws://peer:7777";
  await peer.publish(bySync);
  strfry("sync", peerUrl, "--dir=down", '--filter={"kinds":[0,1,3,30023]}');
  check("strfry sync で戻らない", stored([...gone, ...big, bySync]) === 0);
  // 番号の使い回しを避けるため、ジョブはほかの人のイベントが入るまで消さない
  let trickling = true;
  const trickle = (async () => {
    for (const e of more) {
      if (!trickling) break;
      await relay.publish(e);
      await sleep(500);
    }
  })();
  importTo("relay", [byImport, ...gone.slice(0, 3)]);
  check(
    "（strfry import は write policy を通らない）",
    stored([byImport]) === 1,
  );
  await until("import", () => stored([byImport, ...gone]) === 0);
  check("strfry import で入ったものは次の回で消える", true);

  // --- ギフトラップ ---
  const wraps = signed.slice(179, 181);
  check("ギフトラップは、設定するまで残る", stored(wraps) === 2);
  configure({
    mode: "apply",
    confirmed,
    gift_wraps: true,
    protected_pubkeys: [pk.ours],
  });
  await until("wraps", () => stored(wraps) === 1);
  check(
    "ギフトラップ: 要求の時刻までのものだけ消え、kind 4 は残る",
    stored([wraps[1], signed[181]]) === 2,
  );
  trickling = false;
  await trickle;

  // --- ログ ---
  const relayLog = logs("relay");
  check(
    "消したイベントの監査ログ（IP とイベント id）はログに残る",
    gone.every(
      (e) =>
        relayLog.includes(`{"audit":"accept","ts":`) &&
        new RegExp(
          `"audit":"accept","ts":\\d+,"id":"${e.id}"[^\n]*"ip":"[0-9.]+"`,
        ).test(relayLog),
    ) && auditBefore > 1,
  );
  const vanishLog = logs("vanish");
  check(
    "ジョブのログに公開鍵・id が無い",
    !/[0-9a-f]{32}/.test(vanishLog),
    vanishLog.match(/.*[0-9a-f]{32}.*/)?.[0],
  );
  check(
    "ジョブのエラーが無い",
    !vanishLines().some((l) => l.vanish === "error"),
    vanishLines().filter((l) => l.vanish === "error"),
  );

  // --- プラグインが起動し直していないこと（router は、受信 2 つと送信 1 つ） ---
  for (const [service, plugins] of /** @type {const} */ ([
    ["relay", 1],
    ["router", 3],
  ])) {
    const log = logs(service);
    const starts = log.match(/Setting up write policy plugin/g)?.length;
    const errors = log.match(/Plugin error.*/g) ?? [];
    check(
      `${service}: プラグインのエラーも起動し直しも無い`,
      starts === plugins && errors.length === 0,
      { starts, errors },
    );
  }

  // --- relay が落ちて、Docker が起動し直す ---
  const pid = sh("docker", [
    "inspect",
    "-f",
    "{{.State.Pid}}",
    compose("ps", "-q", "relay").trim(),
  ]).trim();
  process.kill(Number(pid), "SIGKILL");
  await sleep(1000);
  relay = await connect("relay");
  check("relay が落ちた後も拒否が効く", !(await relay.publish(byClient)).ok);
  const states = () =>
    compose("ps", "-a", "--format", "{{.Service}}={{.State}}")
      .trim()
      .split("\n");
  await until(
    "restart",
    () => states().every((s) => s.endsWith("=running")),
    5000,
  ).catch(() => {});
  const why = sh("docker", [
    "inspect",
    "-f",
    "{{.State.Error}}",
    idOf("vanish"),
  ]);
  if (why.trim() !== "") console.log(`     vanish: ${why.trim()}`);
  console.log(`     relay を落とした後: ${states().join(" ")}`);
  compose("up", "-d");
  const starts = logs("vanish").match(/writepolicy started/g)?.length ?? 0;
  await until("job again", () => states().every((s) => s.endsWith("=running")));
  check("ジョブも戻る", starts >= 3, starts);

  // --- DB の復元の後（ほかの書き込みが無い）: 閉じたまま、待たずに全部消す ---
  compose("stop", "vanish", "router");
  importTo("relay", gone);
  const offline = compose(
    ...["run", "--rm", "--no-deps", "-T", "vanish"],
    ...["--once", "--offline"],
  );
  check(
    "--once --offline は、ほかの書き込みが無くても消し終える",
    JSON.parse(offline.trim().split("\n").at(-1) ?? "").deleted ===
      gone.length && stored(gone) === 0,
    offline,
  );

  // --- negentropy の木（最後に見る。配列の filter の木を足した後は、strfry の書き込みが落ちる） ---
  strfry("negentropy", "add", "[{}]");
  strfry("negentropy", "build", "2");
  const trees = [
    ...strfry("negentropy", "list").matchAll(
      /size: (\d+)\s+fingerprint: (\w+)/g,
    ),
  ];
  check(
    "negentropy の木が、消した後の DB から作り直したものと一致する",
    trees.length === 2 &&
      trees[0][1] === trees[1][1] &&
      trees[0][2] === trees[1][2],
  );
} catch (error) {
  failed++;
  console.log(`NG   ${/** @type {Error} */ (error).stack}`);
} finally {
  for (const c of clients) c.close();
  for (const s of ["relay", "router", "vanish"]) {
    try {
      writeFileSync(join(work, `${s}.log`), logs(s));
    } catch {
      // 上がっていない
    }
  }
  if (process.env.KEEP !== "1") {
    compose("down", "-v", "-t", "1");
    for (const d of ["db", "peer-db", "live"]) {
      rmSync(join(work, d), { recursive: true, force: true });
    }
  }
}
console.log(failed === 0 ? "PASS" : `FAILED: ${failed}`);
process.exit(failed === 0 ? 0 : 1);
