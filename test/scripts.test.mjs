// scripts/build-release.sh・switch-release.sh を一時的な git リポジトリ（LIVE の代わり）で動かす。

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPTS = fileURLToPath(new URL("../scripts/", import.meta.url));
const BUILD = join(SCRIPTS, "build-release.sh");
const SWITCH = join(SCRIPTS, "switch-release.sh");

const LOCK = JSON.stringify({
  name: "x",
  lockfileVersion: 3,
  packages: {
    "": { name: "x" },
    "node_modules/a": { version: "1.0.0", integrity: "sha512-a" },
    "node_modules/d": { version: "1.0.0", integrity: "sha512-d", dev: true },
  },
});

/** @param {string} cwd @param {string[]} args */
const git = (cwd, ...args) =>
  execFileSync(
    "git",
    ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args],
    { cwd, encoding: "utf8" },
  ).trim();

/**
 * LIVE の代わりのリポジトリ。lock は版（コミット）の中身、liveLock は LIVE の作業ツリーの中身。
 * @param {{ lock?: string, liveLock?: string }} [opts]
 */
const makeLive = ({ lock = LOCK, liveLock = lock } = {}) => {
  const live = mkdtempSync(join(tmpdir(), "live-"));
  git(live, "init", "-q");
  for (const f of [
    "app.mjs",
    "nip70.mjs",
    "directory.mjs",
    "start-without-chat.sh",
  ]) {
    writeFileSync(join(live, f), "#!/bin/sh\n");
    chmodSync(join(live, f), 0o755);
  }
  writeFileSync(join(live, "package-lock.json"), lock);
  git(live, "add", "-A");
  git(live, "commit", "-qm", "v1");
  writeFileSync(join(live, "package-lock.json"), liveLock);
  mkdirSync(join(live, "node_modules/a"), { recursive: true });
  mkdirSync(join(live, "maxmind"));
  return { live, rev: git(live, "rev-parse", "HEAD") };
};

/** @param {string} script @param {string[]} args */
const run = (script, ...args) =>
  spawnSync("bash", [script, ...args], { encoding: "utf8" });

/** @param {string} live */
const releases = (live) =>
  existsSync(join(live, "releases"))
    ? execFileSync("ls", ["-A", join(live, "releases")], {
        encoding: "utf8",
      }).trim()
    : "";

test("build-release: 依存の一覧を両方とも読めなければ止まる（版を作らない）", () => {
  const { live, rev } = makeLive({ lock: "{broken", liveLock: "{broken" });
  try {
    const r = run(BUILD, live, rev);
    assert.notEqual(r.status, 0, r.stdout);
    assert.match(r.stderr, /could not read runtime dependencies/);
    assert.equal(releases(live), "");
  } finally {
    rmSync(live, { recursive: true, force: true });
  }
});

test("build-release: 片方だけ読めない・実行時の依存が空・違うときも止まる", () => {
  const noRuntime = JSON.stringify({ packages: { "": {} } });
  const other = LOCK.replace("1.0.0", "1.0.1");
  for (const [opts, message] of /** @type {const} */ ([
    [{ liveLock: "{broken" }, /could not read runtime dependencies/],
    [{ lock: noRuntime }, /no runtime dependencies found/],
    [{ liveLock: other }, /runtime dependencies differ/],
  ])) {
    const { live, rev } = makeLive(opts);
    try {
      const r = run(BUILD, live, rev);
      assert.notEqual(r.status, 0, r.stdout);
      assert.match(r.stderr, message);
      assert.equal(releases(live), "");
    } finally {
      rmSync(live, { recursive: true, force: true });
    }
  }
});

test("build-release・switch-release: 版を作り、current を付け替える", () => {
  const { live, rev } = makeLive();
  try {
    const short = rev.slice(0, 12);
    const r = run(BUILD, live, rev);
    assert.equal(r.status, 0, r.stderr);
    const dir = join(live, "releases", short);
    assert.equal(releases(live), short); // 一時ディレクトリは残らない
    assert.equal(readFileSync(join(dir, "REVISION"), "utf8").trim(), rev);
    assert.equal(readlinkSync(join(dir, "maxmind")), "../../maxmind");
    assert.equal(readlinkSync(join(dir, ".env")), "../../.env");
    assert.equal(readlinkSync(join(dir, "vanish")), "../../vanish");
    assert.ok(existsSync(join(dir, "node_modules/a")));
    assert.ok(Date.now() - statSync(join(dir, "app.mjs")).mtimeMs < 60000);
    assert.notEqual(run(BUILD, live, rev).status, 0); // 同じ版は作り直さない

    // 2 つめの版（入口の mtime を 1 つめと同じにしておく）
    writeFileSync(join(live, "lib.mjs"), "// v2\n");
    git(live, "add", "lib.mjs");
    git(live, "commit", "-qm", "v2");
    const rev2 = git(live, "rev-parse", "HEAD");
    writeFileSync(join(live, "package-lock.json"), LOCK);
    assert.equal(run(BUILD, live, rev2).status, 0);
    const dir2 = join(live, "releases", rev2.slice(0, 12));
    // ナノ秒まで同じにする（strfry は tv_sec と tv_nsec を比べる）
    execFileSync("touch", ["-r", join(dir, "app.mjs"), join(dir2, "app.mjs")]);
    const t = statSync(join(dir, "app.mjs"), { bigint: true }).mtimeNs;
    assert.equal(statSync(join(dir2, "app.mjs"), { bigint: true }).mtimeNs, t);

    assert.equal(run(SWITCH, live, rev).status, 0);
    assert.equal(readlinkSync(join(live, "current")), `releases/${short}`);
    const s = run(SWITCH, live, rev2);
    assert.equal(s.status, 0, s.stderr);
    assert.equal(
      readlinkSync(join(live, "current")),
      `releases/${rev2.slice(0, 12)}`,
    );
    // 同じ mtime だったので touch され、strfry から見て変わっている
    assert.notEqual(
      statSync(join(live, "current/app.mjs"), { bigint: true }).mtimeNs,
      t,
    );
    assert.notEqual(run(SWITCH, live, "0".repeat(40)).status, 0);
  } finally {
    rmSync(live, { recursive: true, force: true });
  }
});

test("update-release: smoke が失敗したら current を付け替えない", () => {
  const { live, rev } = makeLive();
  const bin = mkdtempSync(join(tmpdir(), "bin-"));
  // smoke を動かす docker の代わり。FAKE_DOCKER_EXIT で終了コードを決め、引数を記録する
  writeFileSync(
    join(bin, "docker"),
    '#!/bin/sh\necho "$@" >>"$FAKE_DOCKER_LOG"\nexit "$FAKE_DOCKER_EXIT"\n',
  );
  chmodSync(join(bin, "docker"), 0o755);
  // 版の中の scripts（switch-release.sh）を使うので、テスト用のリポジトリにも入れる
  mkdirSync(join(live, "scripts"));
  for (const f of ["build-release.sh", "switch-release.sh"]) {
    execFileSync("cp", ["-p", join(SCRIPTS, f), join(live, "scripts", f)]);
  }
  git(live, "add", "scripts");
  git(live, "commit", "-qm", "scripts");
  const rev2 = git(live, "rev-parse", "HEAD");
  const log = join(bin, "log");
  /** @param {string} exit */
  const update = (exit) =>
    spawnSync("bash", [join(SCRIPTS, "update-release.sh"), live, rev2], {
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        FAKE_DOCKER_EXIT: exit,
        FAKE_DOCKER_LOG: log,
      },
    });
  try {
    const failed = update("1");
    assert.notEqual(failed.status, 0, failed.stdout);
    assert.match(failed.stderr, /smoke failed; current is NOT switched/);
    assert.ok(!existsSync(join(live, "current")));
    assert.match(readFileSync(log, "utf8"), /smoke\.mjs --app .* --redis/);

    const passed = update("0"); // 作った版をそのまま使う
    assert.equal(passed.status, 0, passed.stderr);
    assert.match(passed.stdout, /using existing/);
    assert.equal(
      readlinkSync(join(live, "current")),
      `releases/${rev2.slice(0, 12)}`,
    );
    assert.ok(rev); // 1 つめのコミットは使わない
  } finally {
    rmSync(live, { recursive: true, force: true });
    rmSync(bin, { recursive: true, force: true });
  }
});
