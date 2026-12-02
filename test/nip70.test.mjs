import assert from "node:assert/strict";
import { test } from "node:test";
import {
  MSG_PROTECTED,
  MSG_REPOST_EMBEDS_PROTECTED,
  embedsProtectedEvent,
  hasProtectedTag,
  nip70Violation,
} from "../lib/nip70.mjs";

const event = (/** @type {object} */ fields) => ({
  id: "a".repeat(64),
  pubkey: "b".repeat(64),
  created_at: 1700000000,
  kind: 1,
  tags: [],
  content: "",
  sig: "c".repeat(128),
  ...fields,
});

test('["-"] タグ（値があっても）を保護イベントとして拒否する', () => {
  assert.equal(nip70Violation(event({ tags: [["-"]] })), MSG_PROTECTED);
  assert.equal(
    nip70Violation(
      event({
        tags: [
          ["p", "x"],
          ["-", "x"],
        ],
      }),
    ),
    MSG_PROTECTED,
  );
  assert.equal(
    nip70Violation(event({ kind: 30023, tags: [["d", "x"], ["-"]] })),
    MSG_PROTECTED,
  );
});

test("保護タグに見えないものは通す", () => {
  for (const tags of [
    [],
    [["t", "-"]],
    [["-x"]],
    [[]],
    [["", "-"]],
    ["-"],
    null,
    undefined,
    "-",
  ]) {
    assert.equal(nip70Violation(event({ tags })), null, JSON.stringify(tags));
  }
  assert.equal(hasProtectedTag([["-"]]), true);
});

test("保護イベントを埋め込んだリポスト（kind 6・16）を拒否する", () => {
  const embedded = JSON.stringify(event({ tags: [["-"]] }));
  assert.equal(
    nip70Violation(event({ kind: 6, content: embedded })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  assert.equal(
    nip70Violation(event({ kind: 16, content: embedded, tags: [["k", "1"]] })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  // 整形された JSON（strfry の文字列検索では見つからない）も拒否する
  const pretty = JSON.stringify(event({ tags: [["-"]] }), null, 2);
  assert.ok(!pretty.includes('["-"]'));
  assert.equal(
    nip70Violation(event({ kind: 6, content: pretty })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
  // strfry と同じく、content に ["-"] の文字列があれば埋め込みと見なす
  assert.equal(embedsProtectedEvent('see ["-"]'), true);
  // リポスト自体が保護イベントでも、リポストの検査が先（strfry と同じ順序）
  assert.equal(
    nip70Violation(event({ kind: 6, content: embedded, tags: [["-"]] })),
    MSG_REPOST_EMBEDS_PROTECTED,
  );
});

test("保護されていない埋め込みや、リポスト以外の content は見ない", () => {
  const plain = JSON.stringify(event({ tags: [["t", "-"]] }));
  assert.equal(nip70Violation(event({ kind: 6, content: plain })), null);
  assert.equal(nip70Violation(event({ kind: 6, content: "" })), null);
  assert.equal(
    nip70Violation(event({ kind: 6, content: '"-" {broken' })),
    null,
  );
  assert.equal(nip70Violation(event({ kind: 1, content: '["-"]' })), null);
  assert.equal(nip70Violation(event({ kind: "6", content: '["-"]' })), null);
});

test("イベントでないものは通す（id の無い要求の扱いは入出力側）", () => {
  for (const ev of [null, undefined, 1, "x"])
    assert.equal(nip70Violation(ev), null);
});
