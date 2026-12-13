// strfry とのやりとり: 不正な入力でも待たせない（strfry は応答が来るまで最大 10 秒止まる）。

import assert from "node:assert/strict";
import { test } from "node:test";
import { handleLine } from "../lib/plugin-io.mjs";
import { PluginProcess } from "./support/plugin-process.mjs";

/** @param {string} line @param {import("../lib/plugin-io.mjs").Decide} decide */
const run = async (line, decide, audit = false) => {
  /** @type {string[]} */
  const out = [];
  /** @type {string[]} */
  const err = [];
  const original = console.error;
  console.error = () => {};
  try {
    await handleLine(line, decide, {
      out: (s) => out.push(s),
      err: (s) => err.push(s),
      audit,
    });
  } finally {
    console.error = original;
  }
  return { out, err };
};

const accept = () => /** @type {const} */ ({ action: "accept" });
const INVALID = '{"action":"reject","msg":"error: invalid request"}\n';

test("id が取れない要求には、すぐ id の無いエラー行を返す", async () => {
  for (const line of [
    "{not json",
    "null",
    "5",
    "{}",
    '{"type":"new"}',
    '{"type":"new","event":null}',
    '{"type":"new","event":"x"}',
    '{"type":"new","event":{}}',
    '{"type":"new","event":{"kind":1}}',
  ]) {
    assert.deepEqual((await run(line, accept)).out, [INVALID], line);
  }
});

test("id があれば、判断の途中の例外でも reject で応答する", async () => {
  const line = '{"type":"new","event":{"id":"x","tags":"oops"}}';
  const { out, err } = await run(
    line,
    () => {
      throw new TypeError("boom");
    },
    true,
  );
  assert.deepEqual(out, [
    '{"id":"x","action":"reject","msg":"error: internal error"}\n',
  ]);
  assert.deepEqual(err, []); // reject なので監査ログは出ない
  const rejected = await run(line, async () => {
    throw new Error("async boom");
  });
  assert.deepEqual(rejected.out, [
    '{"id":"x","action":"reject","msg":"error: internal error"}\n',
  ]);
});

test("応答の形と監査ログ", async () => {
  const line = JSON.stringify({
    type: "new",
    event: { id: "x", pubkey: "p", kind: 1 },
    receivedAt: 1,
    sourceType: "IP4",
    sourceInfo: "203.0.113.1",
  });
  const { out, err } = await run(line, accept, true);
  assert.deepEqual(out, ['{"id":"x","action":"accept"}\n']);
  assert.deepEqual(err, [
    '{"audit":"accept","ts":1,"id":"x","pubkey":"p","kind":1,"ip":"203.0.113.1","ipType":"IP4"}\n',
  ]);
  const none = await run(line, () => null);
  assert.deepEqual(none.out, []);
});

for (const entry of ["app.mjs", "nip70.mjs"]) {
  test(`${entry}: 不正な入力に応答し、落ちない`, async () => {
    const p = new PluginProcess(entry, { stubs: true });
    try {
      /** @param {string} line */
      const ask = async (line) => {
        const r = await p.request(line);
        assert.equal(r.exited, false, line);
        return r.stdout;
      };
      assert.deepEqual(await ask("{not json"), [INVALID.trim()]);
      assert.deepEqual(
        await ask('{"type":"new","event":null,"sourceType":"Stream"}'),
        [INVALID.trim()],
      );
      // router の pluginDown には検証前のイベントが来る（tags が配列でないなど）
      const out = await ask(
        JSON.stringify({
          type: "new",
          event: { id: "y", kind: 6, tags: "x", content: 5 },
          receivedAt: 1,
          sourceType: "Stream",
          sourceInfo: "wss://x",
        }),
      );
      assert.deepEqual(out, ['{"id":"y","action":"accept"}']);
      if (entry === "app.mjs") {
        // 旧実装はここで落ちていた（GeoIP が IP として読めない値で例外）
        const crashed = await ask(
          JSON.stringify({
            type: "new",
            event: { id: "z", pubkey: "q".repeat(64), kind: 1, tags: [] },
            receivedAt: 1,
            sourceType: "Stored",
            sourceInfo: "",
          }),
        );
        // パスポートの有無（スタブ）で accept もありうるので、応答があることだけ確かめる
        assert.equal(crashed.length, 1);
      }
    } finally {
      await p.stop();
    }
  });
}

test("判断の途中の例外のあとも rate limit の状態を保つ（旧版はプロセスが落ちて失っていた）", async () => {
  const { createWritePolicy } = await import("../lib/policy.mjs");
  const { createRateLimit } = await import("../lib/rate-limit.mjs");
  const decide = createWritePolicy({
    chatDeny: false,
    isRateLimited: createRateLimit({ points: 3, duration: 60 }),
    isLocalIp: (ip) => ip === "127.0.0.1",
    isPassportHolder: async () => false,
    lookupAsn: () => {
      throw new Error("invalid ip");
    },
    lookupCountry: () => undefined,
    peekAsn: () => {
      throw new Error("invalid ip");
    },
    peekCountry: () => undefined,
  });
  /** @param {string} id @param {string} ip */
  const line = (id, ip) =>
    JSON.stringify({
      type: "new",
      event: { id, pubkey: "p", kind: 1 },
      receivedAt: 1,
      sourceType: "IP4",
      sourceInfo: ip,
    });
  const out = async (/** @type {string} */ l) => (await run(l, decide)).out;
  assert.deepEqual(await out(line("1", "127.0.0.1")), [
    '{"id":"1","action":"accept"}\n',
  ]);
  assert.deepEqual(await out(line("2", "127.0.0.1")), [
    '{"id":"2","action":"accept"}\n',
  ]);
  // 3 件目は GeoIP で例外 → error: internal error（rate limit の 1 点は使っている）
  assert.deepEqual(await out(line("3", "bad")), [
    '{"id":"3","action":"reject","msg":"error: internal error"}\n',
  ]);
  // 旧版ならここでプロセスが起動し直して rate limit が空になり accept になっていた
  assert.deepEqual(await out(line("4", "127.0.0.1")), [
    '{"id":"4","action":"reject","msg":"blocked: pubkey p is rate limited. Please slow down."}\n',
  ]);
});
