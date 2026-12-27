#!/usr/local/bin/node
// 消去の要求（NIP-62）に従うジョブの入口。使い方と設定は docs/vanish.md。
//
//   node vanish.mjs            繰り返す（compose のサービス用。設定が無ければ何もしない）
//   node vanish.mjs --once     設定の mode で 1 回だけ
//   node vanish.mjs --once --offline
//                              リレーを閉じている間（DB の復元の後など）に、待たずに全部消す。消し残し（確認待ち
//                              など）があれば 1 で終わる。終わったら relay と router を起動し直す
//   node vanish.mjs --dry-run  mode によらず、件数だけを数えて 1 回で終わる（何も書かず、何も消さない）
//
// 環境変数: VANISH_DIR（既定はこのファイルの隣の vanish/）、STRFRY_BIN（既定 /app/strfry）、
// STRFRY_CONFIG（strfry が読む。既定 /etc/strfry.conf）、STRFRY_ARGS（lib/strfry-cli.mjs）

import { readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { startupLine } from "./lib/revision.mjs";
import { createStrfry } from "./lib/strfry-cli.mjs";
import { parseConfig, runLoop, runPass } from "./lib/vanish-job.mjs";

const { values } = parseArgs({
  options: {
    once: { type: "boolean" },
    offline: { type: "boolean" },
    "dry-run": { type: "boolean" },
  },
});
if (values.offline && !values.once) throw new Error("--offline needs --once");
const dir =
  process.env.VANISH_DIR ??
  join(dirname(fileURLToPath(import.meta.url)), "vanish");

const stop = new AbortController();
for (const name of /** @type {const} */ (["SIGTERM", "SIGINT"])) {
  process.on(name, () => stop.abort());
}

/** 版が切り替わった（current が別の版を指す）か。前の版に戻してこのファイルが無くなったときも */
const isReplaced = () => {
  try {
    return realpathSync(process.argv[1]) !== realpathSync(import.meta.filename);
  } catch {
    return true;
  }
};

const once = values.once || values["dry-run"];
/** @type {import("./lib/vanish-job.mjs").JobDeps & { signal: AbortSignal }} */
const deps = {
  dir,
  strfry: createStrfry(),
  log: (line) => console.log(JSON.stringify(line)),
  sleep: async (ms) => {
    await delay(ms, undefined, { signal: stop.signal });
    // 古い規則のまま消し続けないように終わる。Docker が新しい版で起動し直す
    if (!once && isReplaced()) {
      deps.log({ vanish: "new_release" });
      stop.abort();
      stop.signal.throwIfAborted();
    }
  },
  signal: stop.signal,
  offline: values.offline ?? false,
};

console.error(startupLine(import.meta.url));
if (once) {
  try {
    const config = parseConfig(readFileSync(join(dir, "config.json"), "utf8"));
    if (values["dry-run"]) config.mode = "dry_run";
    if (config.relay_urls.length === 0)
      throw new Error("config: no relay_urls");
    const report =
      config.mode === "off" ? { vanish: "off" } : await runPass(config, deps);
    deps.log(report);
    if (values.offline && !values["dry-run"]) {
      const done = config.mode === "apply" && report.deleted === report.events;
      if (!done) process.exitCode = 1;
    }
  } catch (error) {
    const e = /** @type {NodeJS.ErrnoException} */ (error);
    deps.log({ vanish: "error", error: e.code ?? e.message });
    process.exitCode = 1;
  }
} else {
  await runLoop(deps);
}
