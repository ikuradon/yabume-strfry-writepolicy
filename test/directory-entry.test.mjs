// directory.mjs（一覧だけを集めるリレーの入口）を実際に子プロセスで動かす。

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { MSG_VANISHED, renderRecord } from "../lib/vanish.mjs";
import { ROOT } from "./support/plugin-process.mjs";

const GONE = "b".repeat(64);
const MSG_KIND = "blocked: the kind of the event is not in the whitelist";

/**
 * @param {import("node:test").TestContext} t
 * @param {boolean} recorded
 * @param {[any, number, string | null][]} cases kind・created_at・reject の msg（accept なら null）
 */
const run = (t, recorded, cases) => {
  const dir = mkdtempSync(join(tmpdir(), "directory-"));
  t.after(() => rmSync(dir, { recursive: true }));
  for (const f of ["directory.mjs", "log.mjs", "lib"]) {
    cpSync(join(ROOT, f), join(dir, f), { recursive: true });
  }
  mkdirSync(join(dir, "vanish"));
  if (recorded) {
    writeFileSync(
      join(dir, "vanish/record.json"),
      renderRecord({
        authors: new Map([
          [GONE, { until: 100, request: "c".repeat(64), relay: "ALL_RELAYS" }],
        ]),
        giftWraps: false,
        openRequests: null,
      }),
    );
  }
  for (const sourceType of ["IP4", "Stream", "Sync"]) {
    const input = cases.map(([kind, created_at], i) => {
      const event = { id: `${i}`, pubkey: GONE, kind, created_at, tags: [] };
      return JSON.stringify({ type: "new", event, sourceType, sourceInfo: "" });
    });
    const out = execFileSync(process.execPath, [join(dir, "directory.mjs")], {
      input: input.join("\n") + "\n",
      encoding: "utf8",
      stdio: ["pipe", "pipe", "ignore"],
    });
    assert.deepEqual(
      out
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l)),
      cases.map(([, , msg], i) =>
        msg === null
          ? { id: `${i}`, action: "accept" }
          : { id: `${i}`, action: "reject", msg },
      ),
    );
  }
};

test("directory.mjs は一覧の kind と消去の要求だけを受け付ける", (t) => {
  run(t, false, [
    [0, 1, null],
    [3, 1, null],
    [10002, 1, null],
    [62, 1, null],
    ...[1, 5, 1059, 20001, 30023, "0", null].map(
      (kind) => /** @type {[any, number, string]} */ ([kind, 1, MSG_KIND]),
    ),
  ]);
});

test("directory.mjs は記録にある人の、要求の時刻までのイベントを reject する（要求は受け付ける）", (t) => {
  run(t, true, [
    [0, 100, MSG_VANISHED],
    [3, 99, MSG_VANISHED],
    [10002, 101, null],
    [62, 100, null],
    [1, 1, MSG_KIND],
  ]);
});
