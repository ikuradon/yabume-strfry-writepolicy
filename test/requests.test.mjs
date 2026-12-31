// 要求を集めるサービス（requests.mjs）の中身。本物の strfry との通しは harness/vanish/directory.mjs。

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { runRequests } from "../lib/requests.mjs";
import { createStrfry, hasPluginError } from "../lib/strfry-cli.mjs";
import { ROOT } from "./support/plugin-process.mjs";

const SOURCE = "wss://relay.example.com";

test("起動したときと 1 日 1 回集め、失敗したら 10 分後にやり直し、版が切り替わったら終わる", async () => {
  let minutes = 0;
  let stored = 2;
  /** @type {number[]} 集めた時刻（分） */
  const at = [];
  /** @type {any[]} */
  const lines = [];
  await runRequests({
    url: SOURCE,
    strfry: {
      scan: async (filter, onEvent) => {
        assert.deepEqual(filter, { kinds: [62] });
        for (let i = 0; i < stored; i++) onEvent({});
      },
      syncDown: async (url, filter) => {
        assert.equal(url, SOURCE);
        assert.deepEqual(filter, { kinds: [62] });
        at.push(minutes);
        if (at.length === 2) throw new Error("strfry sync: exit 1: gone");
        if (at.length === 1) stored += 3;
      },
      deleteIds: async () => assert.fail(),
    },
    log: (line) => lines.push(line),
    minute: async () => {
      minutes++;
    },
    isReplaced: () => minutes === 1455,
  });
  assert.deepEqual(at, [0, 1440, 1450]);
  assert.deepEqual(lines, [
    { requests: "synced", stored: 5, added: 3 },
    { requests: "error", error: "strfry sync: exit 1: gone" },
    { requests: "synced", stored: 5, added: 0 },
    { requests: "new_release" },
  ]);
});

test("strfry sync は受け取るだけで動かし、失敗の行に公開鍵や id を出さない", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "requests-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const bin = join(dir, "strfry");
  writeFileSync(
    bin,
    `#!/bin/sh\nprintf '%s\\n' "$@" > ${dir}/args\necho 'bad ${"a".repeat(64)} {"content":"text"}' >&2\necho '1.0s [main thread     ]INFO| atexit' >&2\nexit 1\n`,
    { mode: 0o755 },
  );
  await assert.rejects(
    createStrfry({ bin, args: [] }).syncDown(SOURCE, { kinds: [62] }),
    /^Error: strfry sync: exit 1: bad <hex> \{\.\.\.$/,
  );
  assert.deepEqual(readFileSync(join(dir, "args"), "utf8").trim().split("\n"), [
    "sync",
    SOURCE,
    '--filter={"kinds":[62]}',
    "--dir=down",
  ]);
});

const HEAD = "2026-01-01 00:00:00.000 (   1.000s) [main thread     ]";

// 1.0.4 は「Couldn't setup plugin」、新しい strfry は「Plugin error:」と書く
for (const wording of ["Couldn't setup plugin: gone", "Plugin error: gone"]) {
  test(`write policy が起動できなければ、strfry sync が正常に終わっても失敗にする（${wording}）`, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "requests-"));
    t.after(() => rmSync(dir, { recursive: true }));
    const bin = join(dir, "strfry");
    writeFileSync(
      bin,
      `#!/bin/sh\necho "${HEAD} ERR| ${wording}" >&2\necho done >&2\n`,
      { mode: 0o755 },
    );
    await assert.rejects(
      createStrfry({ bin, args: [] }).syncDown(SOURCE, { kinds: [62] }),
      /^Error: strfry sync: write policy failed$/,
    );
  });
}

test("プラグインの失敗は、エラーの行の見出しのすぐ後の文言だけで見分ける", () => {
  for (const wording of ["Couldn't setup plugin: gone", "Plugin error: gone"]) {
    const line = `${HEAD} ERR| ${wording}`;
    assert.ok(hasPluginError(line));
    // ログ全体でも（harness/vanish/directory.mjs）
    assert.ok(hasPluginError(`${HEAD}INFO| a\n${line}\n${HEAD}INFO| b\n`));
    // プラグインの改行の無い出力の後につながっても、見落とさない
    assert.ok(hasPluginError(`a || b${line}`));
    // ほかのリレーから来た文字列や、イベントの本文にあるもの
    for (const other of [
      `${HEAD}WARN| NOTICE from relay: ${wording}`,
      `${HEAD}WARN| Rejected event: {"content":"${wording}"} reason: old`,
      `${HEAD}WARN| Rejected event: {"content":"\u2028${wording}"} reason: old`,
      `${HEAD} ERR| Got NEG-ERR response from relay: ["NEG-ERR","N","${wording}"]`,
      `${HEAD}INFO| a\n${wording}`,
    ]) {
      assert.ok(!hasPluginError(other), other);
    }
  }
});

test("失敗の理由の後に出る、書き込みの情報の行と転送量の行を、理由として扱わない", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "requests-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const bin = join(dir, "strfry");
  const after = [
    "1.0s [main thread     ]INFO| Sync transfer stats  UP: 1 KB (0% compressed)  DN: 2 KB (0% compressed)",
    "1.0s [Writer          ]INFO| Writer: added: 1 dups: 0 replaced: 0 deleted: 0",
    "1.0s [main thread     ]INFO| atexit",
  ];
  // 書き込みのスレッドの行でも、エラーは理由として残す
  for (const reason of [
    "1.0s [main thread     ] ERR| gone",
    "1.0s [Writer          ] ERR| gone",
  ]) {
    writeFileSync(
      bin,
      `#!/bin/sh\ncat >&2 <<'EOF'\n${[reason, ...after].join("\n")}\nEOF\nexit 1\n`,
      { mode: 0o755 },
    );
    await assert.rejects(
      createStrfry({ bin, args: [] }).syncDown(SOURCE, { kinds: [62] }),
      { message: `strfry sync: exit 1: ${reason}` },
    );
  }
});

test("requests.mjs は相手の URL が無ければ動かない", () => {
  for (const url of ["", "https://relay.example.com", "--help"]) {
    const { status, stderr } = spawnSync(
      process.execPath,
      [join(ROOT, "requests.mjs")],
      { env: { ...process.env, REQUESTS_FROM: url }, encoding: "utf8" },
    );
    assert.equal(status, 1);
    assert.match(stderr, /REQUESTS_FROM: no relay URL/);
  }
});
