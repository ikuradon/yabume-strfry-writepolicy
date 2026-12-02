import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { readRevision, startupLine } from "../lib/revision.mjs";

test("入口と同じディレクトリの REVISION を起動時の 1 行に出す", () => {
  const dir = mkdtempSync(join(tmpdir(), "rev-"));
  try {
    const entry = pathToFileURL(join(dir, "app.mjs")).href;
    assert.equal(readRevision(entry), "unknown");
    writeFileSync(join(dir, "REVISION"), "0123abcd\n");
    assert.equal(readRevision(entry), "0123abcd");
    assert.equal(
      startupLine(entry),
      `writepolicy started: app.mjs rev=0123abcd dir=${dir}`,
    );
  } finally {
    rmSync(dir, { recursive: true });
  }
});
