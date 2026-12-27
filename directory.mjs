#!/usr/local/bin/node
// プロフィール・フォロー・リレーの一覧だけを集めるリレー（ディレクトリ）の write policy プラグイン。relay の
// writePolicy と router の pluginDown の両方に使う。node_modules・GeoIP・Redis に依存しない。
//
// KINDS のほかの kind を reject し、消去の要求（NIP-62）をした人のイベントも、記録があれば reject する
// （lib/vanish.mjs）。要求（kind 62）は受け取って保存する。消すのはジョブ（vanish.mjs）。docs/directory.md。

import { join } from "node:path";
import { runPlugin } from "./lib/plugin-io.mjs";
import { startupLine } from "./lib/revision.mjs";
import { VANISH_KIND, createVanishCheck } from "./lib/vanish.mjs";

const KINDS = [0, 3, 10002, VANISH_KIND];
/** 前に使っていたプラグイン（strfrui の KindList）と同じ文 */
const MSG_KIND = "blocked: the kind of the event is not in the whitelist";

const vanish = createVanishCheck({
  path: join(import.meta.dirname, "vanish", "record.json"),
});

console.error(startupLine(import.meta.url));

runPlugin(({ event }) => {
  const msg = KINDS.includes(event.kind) ? vanish.violation(event) : MSG_KIND;
  return msg === null ? { action: "accept" } : { action: "reject", msg };
});
