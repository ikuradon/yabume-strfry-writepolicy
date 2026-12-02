import assert from "node:assert/strict";
import { test } from "node:test";
import { auditLine, createGeoIpFailureLogger } from "../log.mjs";

const makeReq = (/** @type {number} */ kind) => ({
  type: "new",
  event: {
    id: "a".repeat(64),
    pubkey: "b".repeat(64),
    kind,
    created_at: 1700000000,
    content: "secret body",
    tags: [["p", "c".repeat(64)]],
    sig: "d".repeat(128),
  },
  receivedAt: 1700000001,
  sourceType: "IP4",
  sourceInfo: "203.0.113.5",
});

test("accept の非一時イベントは監査ログを固定の形で 1 行出す", () => {
  const req = makeReq(1);
  const line = auditLine(req, { id: req.event.id, action: "accept" });
  assert.equal(
    line,
    `{"audit":"accept","ts":1700000001,"id":"${"a".repeat(64)}","pubkey":"${"b".repeat(64)}","kind":1,"ip":"203.0.113.5","ipType":"IP4"}`,
  );
  assert.ok(!line.includes("secret body"));
  assert.ok(!line.includes("d".repeat(128)));
  assert.ok(!line.includes("tags"));
});

test("一時イベント（20000〜29999）は accept でも出さない", () => {
  for (const kind of [20000, 22242, 29999]) {
    const req = makeReq(kind);
    assert.equal(auditLine(req, { id: req.event.id, action: "accept" }), null);
  }
  for (const kind of [19999, 30000]) {
    const req = makeReq(kind);
    assert.notEqual(
      auditLine(req, { id: req.event.id, action: "accept" }),
      null,
    );
  }
});

test("reject・shadowReject は出さない", () => {
  const req = makeReq(1);
  for (const action of ["reject", "shadowReject"]) {
    assert.equal(
      auditLine(req, { id: req.event.id, action, msg: "blocked" }),
      null,
    );
  }
});

test("GeoIP の失敗は同じ IP の繰り返しを抑え、窓ごとに件数を 1 行にまとめる", () => {
  /** @type {string[]} */
  const lines = [];
  const logger = createGeoIpFailureLogger({ log: (l) => lines.push(l) });
  logger.report("asn", "198.51.100.1", "not found 1");
  logger.report("country", "198.51.100.1", "not found 1");
  logger.report("asn", "198.51.100.1", "not found 1");
  logger.report("asn", "198.51.100.2", "not found 2");
  assert.deepEqual(lines, [
    "GeoIP asn lookup failed: not found 1",
    "GeoIP asn lookup failed: not found 2",
  ]);
  logger.flush();
  assert.equal(lines.length, 3);
  assert.match(lines[2], /suppressed 2 repeats from 1 IPs/);
  logger.report("asn", "198.51.100.1", "not found 1");
  assert.equal(lines.length, 4);
  logger.stop();
  assert.equal(lines.length, 4); // 抑えたものが無ければ集計行は出さない
});
