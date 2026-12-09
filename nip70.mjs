#!/usr/local/bin/node
// router で写さないイベントの検査だけを行う軽い write policy プラグイン（node_modules に依存しない）。
// strfry router の pluginUp（送信）や、GeoIP・Redis の判断が要らない pluginDown（受信）に使う。
// 保護イベント（NIP-70。["-"] タグ付き）と保護イベントを埋め込んだリポスト、一時イベント、
// 送られたリレーの中だけで意味を持つイベント（NIP-29 のグループ・NIP-43 の参加者）を reject し、
// ほかは accept する（lib/router.mjs）。名前は今の設定との互換のため nip70.mjs のまま。

import { routerViolation } from "./lib/router.mjs";
import { runPlugin } from "./lib/plugin-io.mjs";
import { startupLine } from "./lib/revision.mjs";

console.error(startupLine(import.meta.url));

runPlugin((req) => {
  const msg = routerViolation(req.event);
  return msg === null ? { action: "accept" } : { action: "reject", msg };
});
