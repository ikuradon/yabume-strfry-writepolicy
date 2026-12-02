// 新旧比較: 旧実装（d4183db の app.mjs をそのまま test/legacy に置いたもの）と新実装に、
// 外部依存をスタブにした同じ入力を 1 件ずつ流し、stdout の応答と監査ログ・GeoIP の失敗ログが
// 一致することを確かめる。違ってよいのは NIP-70 の追加分（sourceType=Stream の保護イベント）だけ。
//
// 件数は DIFF_CASES（既定 6000 件 × CHAT の有無 2 通り）、シードは DIFF_SEED で変えられる。

import assert from "node:assert/strict";
import { test } from "node:test";
import { MSG_PROTECTED, MSG_REPOST_EMBEDS_PROTECTED } from "../lib/nip70.mjs";
import { generateCases } from "./support/cases.mjs";
import { PluginProcess } from "./support/plugin-process.mjs";

const CASES = Number(process.env.DIFF_CASES ?? 6000);
const SEED = Number(process.env.DIFF_SEED ?? 20261202);
/** rate limit（60 秒の窓）や GeoIP のログの窓をまたがないよう、この件数ごとに両方を起動し直す */
const SEGMENT = 3000;

/** 比較の基準となる NIP-70 の判定（lib/nip70.mjs とは別に書いたもの） */
const isProtectedOracle = (/** @type {any} */ event) => {
  const tagged = (/** @type {any} */ tags) =>
    Array.isArray(tags) && tags.some((t) => Array.isArray(t) && t[0] === "-");
  if (tagged(event?.tags)) return MSG_PROTECTED;
  return null;
};
const repostOracle = (/** @type {any} */ event) => {
  if (event?.kind !== 6 && event?.kind !== 16) return null;
  if (typeof event.content !== "string") return null;
  if (event.content.includes('["-"]')) return MSG_REPOST_EMBEDS_PROTECTED;
  try {
    const tags = JSON.parse(event.content)?.tags;
    if (
      Array.isArray(tags) &&
      tags.some((t) => Array.isArray(t) && t[0] === "-")
    ) {
      return MSG_REPOST_EMBEDS_PROTECTED;
    }
  } catch {
    // 埋め込みではない
  }
  return null;
};

/** 旧実装の応答から、新実装で期待する応答を作る */
const expectedResponse = (
  /** @type {string} */ line,
  /** @type {string[]} */ oldOut,
) => {
  if (oldOut.length !== 1) return { out: oldOut, nip70: false };
  const req = JSON.parse(line);
  const res = JSON.parse(oldOut[0]);
  if (req?.sourceType !== "Stream" || res.action !== "accept") {
    return { out: oldOut, nip70: false };
  }
  const msg = repostOracle(req.event) ?? isProtectedOracle(req.event);
  if (msg === null) return { out: oldOut, nip70: false };
  return {
    out: [JSON.stringify({ id: res.id, action: "reject", msg })],
    nip70: true,
  };
};

const isComparedStderr = (/** @type {string} */ l) =>
  l.startsWith('{"audit":') || l.startsWith("GeoIP ");

for (const chat of [undefined, "deny"]) {
  test(`新旧で応答とログが一致する（CHAT=${chat ?? "未設定"}、${CASES} 件）`, async () => {
    /** @type {Record<string, string>} */
    const env = chat ? { CHAT: chat } : {};
    const legacy = new PluginProcess("test/legacy/app.mjs", { env });
    const current = new PluginProcess("app.mjs", { env });
    const lines = generateCases(SEED + (chat ? 1 : 0), CASES);
    /** @type {Set<string>} */
    const nip70Rejected = new Set();
    const stats = { accept: 0, reject: 0, none: 0, nip70: 0, crashed: 0 };
    try {
      for (let i = 0; i < lines.length; i++) {
        if (i > 0 && i % SEGMENT === 0) {
          await Promise.all([legacy.restart(), current.restart()]);
        }
        const line = lines[i];
        const [a, b] = await Promise.all([
          legacy.request(line),
          current.request(line),
        ]);
        const expected = expectedResponse(line, a.stdout);
        assert.deepEqual(b.stdout, expected.out, `#${i}: ${line}`);
        assert.equal(b.exited, a.exited, `#${i} exit: ${line}`);
        if (expected.nip70) {
          stats.nip70++;
          nip70Rejected.add(JSON.parse(line).event.id);
        }
        if (a.exited) {
          stats.crashed++;
          await Promise.all([legacy.restart(), current.restart()]);
        }
        if (b.stdout.length === 0) stats.none++;
        else if (b.stdout[0].includes('"accept"')) stats.accept++;
        else stats.reject++;
      }
    } finally {
      await Promise.all([legacy.stop(), current.stop()]);
    }

    const legacyLogs = legacy.stderr
      .filter(isComparedStderr)
      .filter(
        (l) =>
          !(l.startsWith('{"audit":') && nip70Rejected.has(JSON.parse(l).id)),
      );
    const currentLogs = current.stderr.filter(isComparedStderr);
    assert.deepEqual(currentLogs, legacyLogs);
    const audits = currentLogs.filter((l) => l.startsWith('{"audit":')).length;
    const geoIpLogs = currentLogs.length - audits;
    console.log(
      JSON.stringify({
        chat: chat ?? null,
        cases: CASES,
        ...stats,
        audits,
        geoIpLogs,
      }),
    );
    assert.ok(
      stats.nip70 > 0 && stats.accept > 0 && stats.reject > 0 && stats.none > 0,
    );
    assert.ok(geoIpLogs > 0);
  });
}
