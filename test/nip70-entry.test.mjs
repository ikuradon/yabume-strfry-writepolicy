// nip70.mjs（router の pluginUp などに使う軽い入口）を実際に子プロセスで動かす。

import assert from "node:assert/strict";
import { test } from "node:test";
import { PluginProcess } from "./support/plugin-process.mjs";

const req = (
  /** @type {object} */ event,
  sourceType = "Stored",
  sourceInfo = "",
) =>
  JSON.stringify({
    type: "new",
    event,
    receivedAt: 1700000000,
    sourceType,
    sourceInfo,
  });

const ev = (/** @type {string} */ id, /** @type {object} */ fields = {}) => ({
  id,
  pubkey: "b".repeat(64),
  kind: 1,
  tags: [],
  content: "",
  ...fields,
});

test("nip70.mjs は保護イベントだけを reject し、ほかは accept する（起動時の版の 1 行のほかはログを出さない）", async () => {
  const p = new PluginProcess("nip70.mjs", { stubs: false });
  try {
    const out = async (/** @type {string} */ line) =>
      (await p.request(line)).stdout;
    assert.deepEqual(await out(req(ev("1"))), ['{"id":"1","action":"accept"}']);
    assert.deepEqual(await out(req(ev("2", { tags: [["-"]] }))), [
      '{"id":"2","action":"reject","msg":"blocked: event marked as protected"}',
    ]);
    assert.deepEqual(
      await out(
        req(
          ev("3", {
            kind: 6,
            content: JSON.stringify(ev("x", { tags: [["-"]] })),
          }),
          "Stream",
          "wss://example.com",
        ),
      ),
      [
        '{"id":"3","action":"reject","msg":"blocked: reposts can\'t embed protected events"}',
      ],
    );
    // write policy の判断（拒否リストの pubkey など）はしない
    assert.deepEqual(
      await out(
        req(
          ev("4", {
            pubkey:
              "f1ea91eeab7988ed00e3253d5d50c66837433995348d7d97f968a0ceb81e0929",
            kind: 4,
          }),
          "IP4",
          "8.8.8.8",
        ),
      ),
      ['{"id":"4","action":"accept"}'],
    );
  } finally {
    await p.stop();
  }
  // 起動時の版の 1 行だけ（判断のログは出さない）
  assert.equal(p.stderr.length, 1, p.stderr.join("\n"));
  assert.match(
    p.stderr[0],
    /^writepolicy started: nip70\.mjs rev=unknown dir=\/.+$/,
  );
});
