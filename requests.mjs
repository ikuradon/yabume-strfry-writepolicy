#!/usr/local/bin/node
// 消去の要求（NIP-62）を、要求を持つほかのリレーから集め続けるサービスの入口（compose 用。docs/directory.md）。
// 起動したときと 1 日 1 回。失敗したら 10 分後にやり直す。版が切り替わったら終わり、Docker が起動し直す。
//
// 環境変数: REQUESTS_FROM（相手のリレーの URL。必須）、STRFRY_BIN・STRFRY_CONFIG・STRFRY_ARGS（vanish.mjs と同じ）

import { setTimeout as delay } from "node:timers/promises";
import { runRequests } from "./lib/requests.mjs";
import { isReplaced, startupLine } from "./lib/revision.mjs";
import { createStrfry } from "./lib/strfry-cli.mjs";
import { relayUrlKey } from "./lib/vanish.mjs";

const url = process.env.REQUESTS_FROM ?? "";
if (relayUrlKey(url) === null) throw new Error("REQUESTS_FROM: no relay URL");

console.error(startupLine(import.meta.url));
await runRequests({
  strfry: createStrfry(),
  url,
  log: (line) => console.log(JSON.stringify(line)),
  minute: () => delay(60_000),
  isReplaced: () => isReplaced(import.meta.url),
});
