// 新旧比較: 旧実装（d4183db の app.mjs をそのまま test/legacy に置いたもの）と新実装に、
// 外部依存をスタブにした同じ入力を 1 件ずつ流し、stdout の応答と監査ログ・GeoIP の失敗ログが
// 一致することを確かめる。スタブの Redis は偽の時計を進め、遅延・応答なし・エラー・期限の境界の値を返す
// （test/stubs/ioredis.mjs）。違ってよいのは次の 4 つだけ:
//   - router の検査の追加分（sourceType=Stream の保護イベント・一時イベント・relay-local・DM を reject。
//     lib/router.mjs）
//   - 直接の書き込み（Stream 以外の new）の kind 6 / 16 で、content に `["-"]` を含むか、content が保護タグを
//     持つイベントの JSON のもの（新実装は reject。lib/policy.mjs）。拒否リストの pubkey と rate limit に
//     掛かるものは旧実装と同じ
//   - 旧実装が応答せずに終わっていた・落ちていた不正な入力に、新実装はすぐ応答する
//     （id があれば reject、id が無ければ id の無いエラー行。lib/plugin-io.mjs）
//   - 旧実装が Redis の応答を待ったまま応答しなかった要求のうち、結果がパスポートによらないもの
//     （新実装は Redis を引かずに accept する。lib/policy.mjs の canAcceptWithoutPassport）
//
// 件数は DIFF_CASES（既定 6000 件 × CHAT の有無 2 通り）、シードは DIFF_SEED で変えられる。

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  asnAllowList,
  asnDenyList,
  countryAllowList,
  kindAllowList,
  pubkeyAllowList,
  pubkeyDenyList,
} from "../lib/config.mjs";
import { MSG_PROTECTED, MSG_REPOST_EMBEDS_PROTECTED } from "../lib/nip70.mjs";
import { MSG_INTERNAL_ERROR, MSG_INVALID_REQUEST } from "../lib/plugin-io.mjs";
import { generateCases } from "./support/cases.mjs";
import { PluginProcess } from "./support/plugin-process.mjs";
import { AddressNotFoundError, Reader } from "./stubs/geoip2-node.mjs";

const CASES = Number(process.env.DIFF_CASES ?? 6000);
const SEED = Number(process.env.DIFF_SEED ?? 20261202);
/** GeoIP のログの窓（実時間 60 秒）をまたがないよう、この件数ごとに両方を起動し直す */
const SEGMENT = 3000;

/**
 * strfry の PackedEvent に入る '-' のタグがあるか（events.cpp を写したもの）。
 * @param {unknown} tags
 */
const hasDashTag = (tags) =>
  (Array.isArray(tags) ? tags : []).some((/** @type {any} */ tag) => {
    if (!Array.isArray(tag) || tag.length < 1 || tag[0] !== "-") return false;
    const val = tag.length >= 2 ? tag[1] : "";
    return typeof val === "string" && Buffer.byteLength(val, "utf8") <= 255;
  });

/**
 * 保護イベントを埋め込んだリポストの基準: strfry の文字列検索か、content（64 KiB まで）を JSON として
 * 読んだオブジェクトに保護タグがある。JSON.parse を使うので、lib/nip70.mjs とは次の点で意図して違う
 * （生成する入力には現れない。test/nip70.test.mjs で確かめる）:
 *   - キーが重複するとき、ここは最後の値だけを見る（lib はどれか 1 つでも該当すれば拒否）
 *   - ここは埋め込まれたイベントがリポストでも、その content を調べない（lib は 3 段まで追う）
 * @param {any} event
 */
const repostEmbeds = (event) => {
  if (event === null || typeof event !== "object") return false;
  const { kind, content } = event;
  if ((kind !== 6 && kind !== 16) || typeof content !== "string") return false;
  if (content.indexOf('["-"]') !== -1) return true;
  if (content.length > 65536) return false;
  const inner = parse(content.trim());
  return (
    typeof inner === "object" &&
    inner !== null &&
    !Array.isArray(inner) &&
    hasDashTag(inner.tags)
  );
};

/**
 * 比較の基準となる NIP-70 の判定（lib/nip70.mjs とは別に書いた）。保護タグは strfry の
 * RelayIngester.cpp と同じで、リポストは上の repostEmbeds。
 * @param {any} event
 */
const expectedNip70 = (event) => {
  if (event === null || typeof event !== "object") return null;
  if (repostEmbeds(event)) return MSG_REPOST_EMBEDS_PROTECTED;
  return hasDashTag(event.tags) ? MSG_PROTECTED : null;
};

/**
 * 直接の書き込みで、rate limit に掛からなければ新実装がリポストを reject する要求か。
 * @param {any} req
 */
const rejectsDirectRepost = (req) =>
  req?.type === "new" &&
  req.sourceType !== "Stream" &&
  repostEmbeds(req.event) &&
  !pubkeyDenyList[req.event.pubkey];

/**
 * 旧実装へ送る行。新実装が rate limit の直後に reject する要求は、旧実装も rate limit を同じだけ消費して
 * Redis・GeoIP に進まないように（GeoIP の失敗ログと以降の判断がずれないように）、接続元をローカル IP に
 * 替えて送る。旧実装の応答は、rate limit に掛かれば reject、そうでなければ accept になる。
 * @param {string} line
 */
const legacyLine = (line) => {
  const req = parse(line);
  if (!rejectsDirectRepost(req)) return line;
  req.sourceInfo = "127.0.0.1";
  return JSON.stringify(req);
};

const stubGeoIp = Reader.openBuffer();

/**
 * スタブの GeoIP で引く。見つからなければ null、IP として読めなければ undefined。
 * @param {"asn" | "country"} method
 * @param {string} ip
 * @returns {any}
 */
const stubLookup = (method, ip) => {
  try {
    return stubGeoIp[method](ip);
  } catch (error) {
    return error instanceof AddressNotFoundError ? null : undefined;
  }
};

/**
 * パスポートの段階に来た要求について、パスポートが無くても（GeoIP の失敗ログも出さずに）accept に
 * なるか。lib/policy.mjs とは別に、旧実装のパスポートの後の段階をそのまま書いたもの。
 * @param {any} req
 */
const acceptsWithoutPassport = (req) => {
  const { event, sourceInfo: ip } = req;
  if (pubkeyAllowList[event.pubkey]) return true;
  const asn = stubLookup("asn", ip);
  if (asn === null || asn === undefined) return false;
  const asnNumber = asn.autonomousSystemNumber;
  if (asnDenyList[asnNumber]) return false;
  if (kindAllowList[event.kind]) return true;
  if (20000 <= event.kind && event.kind < 30000) return true;
  if (asnAllowList[asnNumber]) return true;
  const country = stubLookup("country", ip);
  if (country === null || country === undefined) return false;
  return Boolean(countryAllowList[country.country?.isoCode]);
};

/**
 * router で受け取らないもの（NIP-70 のほか）の基準。lib/router.mjs とは別に書いた。
 * @param {any} event
 * @returns {string | null}
 */
const notRouted = (event) => {
  const kind = event.kind;
  if (kind >= 20000 && kind <= 29999) {
    return "blocked: ephemeral events are not routed";
  }
  const tags = Array.isArray(event.tags) ? event.tags : [];
  if (
    (kind >= 39000 && kind <= 39009) ||
    tags.some((/** @type {any} */ t) => Array.isArray(t) && t[0] === "h")
  ) {
    return "blocked: NIP-29 group events are not routed";
  }
  if ([8000, 8001, 13534, 33534].includes(kind)) {
    return "blocked: NIP-43 relay membership events are not routed";
  }
  if (kind === 4 || kind === 1059) {
    return "blocked: direct messages are not routed";
  }
  return null;
};

/** @param {string} line */
const parse = (line) => {
  try {
    return JSON.parse(line);
  } catch {
    return undefined;
  }
};

/**
 * 旧実装の結果から、新実装で期待する応答を作る。
 * @param {string} line
 * @param {import("./support/plugin-process.mjs").Exchange} old
 */
const expectedResponse = (line, old) => {
  const req = parse(line);
  const event = req !== null && typeof req === "object" ? req.event : undefined;
  const id = event !== null && typeof event === "object" ? event.id : undefined;
  if (id === undefined) {
    return {
      out: [JSON.stringify({ action: "reject", msg: MSG_INVALID_REQUEST })],
      kind: "invalid",
    };
  }
  if (rejectsDirectRepost(req)) {
    if (parse(old.stdout[0]).action !== "accept") {
      return { out: old.stdout, kind: "same" }; // rate limit
    }
    const msg = MSG_REPOST_EMBEDS_PROTECTED;
    return {
      out: [JSON.stringify({ id, action: "reject", msg })],
      kind: "directRepost",
    };
  }
  if (old.stdout.length === 0) {
    if (old.exited) {
      return {
        out: [
          JSON.stringify({ id, action: "reject", msg: MSG_INTERNAL_ERROR }),
        ],
        kind: "internal",
      };
    }
    if (req.type !== "new" && req.type !== "lookback") {
      const msg = "error: unexpected request type";
      return {
        out: [JSON.stringify({ id, action: "reject", msg })],
        kind: "type",
      };
    }
    if (req.type === "new" && acceptsWithoutPassport(req)) {
      // 旧実装は Redis の応答を待ったまま。新実装は Redis を引かずに accept する
      return {
        out: [JSON.stringify({ id, action: "accept" })],
        kind: "noRedis",
      };
    }
    return { out: [], kind: "same" }; // lookback、Redis が応答しない
  }
  const res = parse(old.stdout[0]);
  if (req.sourceType === "Stream" && res.action === "accept") {
    const msg = expectedNip70(event);
    if (msg !== null) {
      return {
        out: [JSON.stringify({ id: res.id, action: "reject", msg })],
        kind: "nip70",
      };
    }
    const routed = notRouted(event);
    if (routed !== null) {
      return {
        out: [JSON.stringify({ id: res.id, action: "reject", msg: routed })],
        kind: "router",
      };
    }
  }
  return { out: old.stdout, kind: "same" };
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
    /** @type {Set<string>} 旧実装が応答せず、新実装が accept した要求（新実装だけ監査ログが出る） */
    const acceptedWithoutRedis = new Set();
    let auditedWithoutRedis = 0;
    /** @type {Record<string, number>} */
    const stats = { accept: 0, reject: 0, none: 0, legacyCrashed: 0 };
    try {
      for (let i = 0; i < lines.length; i++) {
        if (i > 0 && i % SEGMENT === 0) {
          await Promise.all([legacy.restart(), current.restart()]);
        }
        const line = lines[i];
        const [a, b] = await Promise.all([
          legacy.request(legacyLine(line)),
          current.request(line),
        ]);
        const expected = expectedResponse(line, a);
        assert.deepEqual(b.stdout, expected.out, `#${i}: ${line}`);
        assert.equal(b.exited, false, `#${i} exited: ${line}`);
        stats[expected.kind] = (stats[expected.kind] ?? 0) + 1;
        if (["nip70", "router", "directRepost"].includes(expected.kind)) {
          nip70Rejected.add(JSON.parse(line).event.id);
        }
        if (expected.kind === "noRedis") {
          const { id, kind } = JSON.parse(line).event;
          acceptedWithoutRedis.add(id);
          // 一時イベント以外は、新実装だけ監査ログが 1 行出る（log.mjs）
          if (!(20000 <= kind && kind < 30000)) auditedWithoutRedis++;
        }
        if (a.exited) {
          // 旧実装は落ちて状態（rate limit など）を失うので、新実装も起動し直して揃える
          stats.legacyCrashed++;
          await Promise.all([legacy.restart(), current.restart()]);
        }
        if (b.stdout.length === 0) stats.none++;
        else if (b.stdout[0].includes('"accept"')) stats.accept++;
        else stats.reject++;
      }
    } finally {
      await Promise.all([legacy.stop(), current.stop()]);
    }

    assert.deepEqual(legacy.late, [], "遅れて届いた応答（旧）");
    assert.deepEqual(current.late, [], "遅れて届いた応答（新）");
    const legacyLogs = legacy.stderr
      .filter(isComparedStderr)
      .filter(
        (l) =>
          !(l.startsWith('{"audit":') && nip70Rejected.has(JSON.parse(l).id)),
      );
    const currentLogs = current.stderr.filter(isComparedStderr);
    const onlyCurrent = currentLogs.filter(
      (l) =>
        l.startsWith('{"audit":') && acceptedWithoutRedis.has(JSON.parse(l).id),
    );
    assert.deepEqual(
      currentLogs.filter((l) => !onlyCurrent.includes(l)),
      legacyLogs,
    );
    assert.equal(onlyCurrent.length, auditedWithoutRedis);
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
    for (const kind of [
      "nip70",
      "router",
      "directRepost",
      "internal",
      "invalid",
      "type",
      "noRedis",
    ]) {
      assert.ok(stats[kind] > 0, kind);
    }
    assert.ok(stats.accept > 0 && stats.reject > 0 && stats.none > 0);
    assert.ok(geoIpLogs > 0);
  });
}
