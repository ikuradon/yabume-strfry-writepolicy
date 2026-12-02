#!/usr/local/bin/node
// NIP-70 の検査だけを行う軽い write policy プラグイン（node_modules に依存しない）。
// strfry router の pluginUp（送信）や、GeoIP・Redis の判断が要らない pluginDown（受信）に使う。
// 保護イベント（["-"] タグ付き）と、保護イベントを埋め込んだリポストを reject し、ほかは accept する。

import { nip70Violation } from "./lib/nip70.mjs";
import { runPlugin } from "./lib/plugin-io.mjs";
import { startupLine } from "./lib/revision.mjs";

console.error(startupLine(import.meta.url));

runPlugin((req) => {
  const msg = nip70Violation(req.event);
  return msg === null ? { action: "accept" } : { action: "reject", msg };
});
