// nip70.mjs（router の pluginUp などに使う軽い入口）を実際に子プロセスで動かす。

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { renderRecord } from "../lib/vanish.mjs";
import { PluginProcess, ROOT } from "./support/plugin-process.mjs";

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

test("nip70.mjs は router で写さないイベントだけを reject し、ほかは accept する（起動時の版の 1 行のほかはログを出さない）", async () => {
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
    // strfry の文字列検索に掛からない、整形した埋め込み
    const pretty = JSON.stringify(ev("x", { tags: [["-"]] }), null, 2);
    assert.deepEqual(
      await out(req(ev("14", { kind: 16, content: pretty }), "Stored", "")),
      [
        '{"id":"14","action":"reject","msg":"blocked: reposts can\'t embed protected events"}',
      ],
    );
    // write policy の判断（拒否リストの pubkey など）はしない
    assert.deepEqual(
      await out(
        req(
          ev("4", {
            pubkey:
              "f1ea91eeab7988ed00e3253d5d50c66837433995348d7d97f968a0ceb81e0929",
            kind: 40,
          }),
          "IP4",
          "8.8.8.8",
        ),
      ),
      ['{"id":"4","action":"accept"}'],
    );
    // 一時イベント・relay-local のイベント・DM は送らない・受け取らない（lib/router.mjs）
    for (const [id, fields, msg] of /** @type {const} */ ([
      ["5", { kind: 20001 }, "blocked: ephemeral events are not routed"],
      ["6", { kind: 22242 }, "blocked: ephemeral events are not routed"],
      [
        "7",
        { kind: 9, tags: [["h", "group"]] },
        "blocked: NIP-29 group events are not routed",
      ],
      ["8", { kind: 39000 }, "blocked: NIP-29 group events are not routed"],
      [
        "9",
        { kind: 33534, tags: [["d", "admin"]] },
        "blocked: NIP-43 relay membership events are not routed",
      ],
      ["11", { kind: 4 }, "blocked: direct messages are not routed"],
      ["12", { kind: 1059 }, "blocked: direct messages are not routed"],
    ])) {
      for (const [sourceType, sourceInfo] of [
        ["Stored", ""],
        ["Stream", "wss://example.com"],
      ]) {
        assert.deepEqual(
          await out(req(ev(id, fields), sourceType, sourceInfo)),
          [JSON.stringify({ id, action: "reject", msg })],
        );
      }
    }
    assert.deepEqual(await out(req(ev("10", { kind: 30023 }))), [
      '{"id":"10","action":"accept"}',
    ]);
    // NIP-62 の消去の要求は送る
    assert.deepEqual(await out(req(ev("13", { kind: 62 }))), [
      '{"id":"13","action":"accept"}',
    ]);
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

test("nip70.mjs は隣の vanish/record.json にある人のイベントを、どちらの向きでも reject する（NIP-62）", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "nip70-"));
  t.after(() => rmSync(dir, { recursive: true }));
  for (const f of ["nip70.mjs", "log.mjs"]) cpSync(join(ROOT, f), join(dir, f));
  cpSync(join(ROOT, "lib"), join(dir, "lib"), { recursive: true });
  mkdirSync(join(dir, "vanish"));
  const gone = "b".repeat(64);
  writeFileSync(
    join(dir, "vanish/record.json"),
    renderRecord({
      authors: new Map([
        [gone, { until: 100, request: "c".repeat(64), relay: "ALL_RELAYS" }],
      ]),
      giftWraps: false,
      openRequests: null,
    }),
  );
  const lines = ["Stored", "Stream"].flatMap((type) => [
    req(ev("1", { created_at: 100 }), type),
    req(ev("2", { created_at: 101 }), type),
    req(ev("3", { created_at: 100, kind: 62 }), type),
  ]);
  const out = execFileSync(process.execPath, [join(dir, "nip70.mjs")], {
    input: lines.join("\n") + "\n",
    encoding: "utf8",
    stdio: ["pipe", "pipe", "ignore"],
  });
  const expected = [
    '{"id":"1","action":"reject","msg":"blocked: the author requested to vanish (NIP-62)"}',
    '{"id":"2","action":"accept"}',
    '{"id":"3","action":"accept"}',
  ];
  assert.deepEqual(out.trim().split("\n"), [...expected, ...expected]);
});
