#!/usr/local/bin/node
// 消去の要求（NIP-62）に従うジョブの入口。使い方と設定は docs/vanish.md。
//
//   node vanish.mjs            繰り返す（compose のサービス用。設定が無ければ何もしない）
//   node vanish.mjs --once     設定の mode で 1 回だけ
//   node vanish.mjs --once --offline
//                              リレーを閉じている間（DB の復元の後など）に、待たずに全部消す。終わったら
//                              relay と router を起動し直す
//   node vanish.mjs --dry-run  mode によらず、件数だけを数えて 1 回で終わる（何も書かず、何も消さない）
//
// 環境変数: VANISH_DIR（既定はこのファイルの隣の vanish/）、STRFRY_BIN（既定 /app/strfry）、
// STRFRY_CONFIG（strfry が読む。既定 /etc/strfry.conf）

import { readFileSync } from "node:fs";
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
/** @type {import("./lib/vanish-job.mjs").JobDeps & { signal: AbortSignal }} */
const deps = {
  dir,
  strfry: createStrfry(),
  log: (line) => console.log(JSON.stringify(line)),
  sleep: async (ms) => {
    await delay(ms, undefined, { signal: stop.signal });
  },
  signal: stop.signal,
  offline: values.offline ?? false,
};

console.error(startupLine(import.meta.url));
if (values.once || values["dry-run"]) {
  try {
    const config = parseConfig(readFileSync(join(dir, "config.json"), "utf8"));
    if (values["dry-run"]) config.mode = "dry_run";
    if (config.relay_urls.length === 0)
      throw new Error("config: no relay_urls");
    deps.log(
      config.mode === "off" ? { vanish: "off" } : await runPass(config, deps),
    );
  } catch (error) {
    const e = /** @type {NodeJS.ErrnoException} */ (error);
    deps.log({ vanish: "error", error: e.code ?? e.message });
    process.exitCode = 1;
  }
} else {
  await runLoop(deps);
}
