// 消去の要求（NIP-62）に従うジョブの中身。入口は vanish.mjs、設計と使い方は docs/vanish.md。
//
// 1 回の処理（runPass）:
//   1. strfry に保存された kind 62 を全部読み、このリレーに向けたものを選ぶ
//   2. 記録（record.json）に足す。プラグインはこれを見て、その人のイベントを拒否し始める
//   3. プラグインが読み直すまで待つ
//   4. 記録にある人の、要求の時刻までのイベントを探し、id で少しずつ消す。kind 62 は消さない
// 2 が 4 より必ず先なので、消したものが入り直すことはない。毎回 4 を記録の全員について行うので、
// 判断と行き違いで入ったもの・プラグインを通らない strfry import で入ったものも次の回で消える。
//
// ログは件数だけ（公開鍵・id・本文を出さない）。

import {
  closeSync,
  fsyncSync,
  linkSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import {
  FUTURE_TOLERANCE_SECONDS,
  GIFT_WRAP_KIND,
  VANISH_KIND,
  isHex64,
  normalizeHex,
  parseRecord,
  relayUrlKey,
  renderRecord,
  vanishReach,
} from "./vanish.mjs";

/** @typedef {import("./strfry-cli.mjs").Strfry} Strfry */
/** @typedef {import("./vanish.mjs").VanishRecord} VanishRecord */
/** @typedef {"off" | "dry_run" | "refuse" | "apply"} Mode */

/**
 * @typedef {object} Config
 * @property {Mode} mode
 * @property {string[]} relay_urls このリレーの公開の URL
 * @property {boolean} gift_wraps 消えた人あてのギフトラップ（kind 1059）も消し、拒否する
 * @property {boolean} accept_requests_from_anywhere 国・ASN・拒否リストによらず、このリレーへの要求を受け付ける
 * @property {string[]} protected_pubkeys 要求に従わない公開鍵（自分で動かしているサービスなど）
 * @property {number} max_events_per_author 1 人でこれを超えたら、確認されるまで消さない
 * @property {number} max_events_per_pass 1 回の合計（確認済みの人を除く）がこれを超えたら、誰の分も消さない
 * @property {Record<string, number>} confirmed 上限を超えてよいと人が確かめた公開鍵と、その要求の時刻
 * @property {number} interval_seconds 次の回までの間
 * @property {number} settle_seconds 記録を書いてから消し始めるまでの間
 * @property {number} batch_events 1 回の書き込みトランザクションで消す数
 * @property {number} pause_ms トランザクションの間の休み（実際は、これと掛かった時間の 4 倍の長い方）
 */

/** @type {Readonly<Config>} */
export const DEFAULTS = Object.freeze({
  mode: "off",
  relay_urls: [],
  gift_wraps: false,
  accept_requests_from_anywhere: false,
  protected_pubkeys: [],
  max_events_per_author: 10_000,
  max_events_per_pass: 50_000,
  confirmed: {},
  interval_seconds: 60,
  settle_seconds: 30,
  batch_events: 100,
  pause_ms: 1000,
});

const MODES = ["off", "dry_run", "refuse", "apply"];
/** 1 つの引数の上限（128 KiB）に収まる数 */
const MAX_BATCH = 1000;
const AUTHORS_PER_SCAN = 200;

/** @param {any} v */
const isCount = (v) => Number.isSafeInteger(v) && v >= 0;

/**
 * config.json を読む。知らない項目や形の違う値は例外（打ち間違いで上限などが効かなくなるのを防ぐ）。
 * @param {string} text
 * @returns {Config}
 */
export const parseConfig = (text) => {
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error("config: not JSON");
  }
  if (json === null || typeof json !== "object" || Array.isArray(json)) {
    throw new Error("config: not an object");
  }
  for (const key of Object.keys(json)) {
    if (!Object.hasOwn(DEFAULTS, key)) throw new Error("config: unknown key");
  }
  const config = { ...DEFAULTS, ...json };
  /** @param {string} key @param {boolean} ok */
  const need = (key, ok) => {
    if (!ok) throw new Error(`config: invalid ${key}`);
  };
  need("mode", MODES.includes(config.mode));
  need(
    "relay_urls",
    Array.isArray(config.relay_urls) &&
      config.relay_urls.every(
        (/** @type {any} */ url) =>
          typeof url === "string" && relayUrlKey(url) !== null,
      ),
  );
  if (config.mode !== "off") need("relay_urls", config.relay_urls.length > 0);
  need("gift_wraps", typeof config.gift_wraps === "boolean");
  need(
    "accept_requests_from_anywhere",
    typeof config.accept_requests_from_anywhere === "boolean",
  );
  need(
    "protected_pubkeys",
    Array.isArray(config.protected_pubkeys) &&
      config.protected_pubkeys.every(isHex64),
  );
  need(
    "confirmed",
    config.confirmed !== null &&
      typeof config.confirmed === "object" &&
      Object.entries(config.confirmed).every(
        ([pubkey, until]) => isHex64(pubkey) && isCount(until),
      ),
  );
  for (const key of /** @type {const} */ ([
    "max_events_per_author",
    "max_events_per_pass",
    "interval_seconds",
    "settle_seconds",
    "pause_ms",
  ])) {
    need(key, isCount(config[key]));
  }
  need(
    "batch_events",
    isCount(config.batch_events) &&
      config.batch_events >= 1 &&
      config.batch_events <= MAX_BATCH,
  );
  return config;
};

/** 途中で落ちても壊れたファイルが見えないように書く @param {string} path @param {string} text */
const writeAtomically = (path, text) => {
  const temp = `${path}.new`;
  rmSync(temp, { force: true });
  // プラグインは別のユーザーで動くことがあるので、記録は読めるようにする（置き場所の権限で守る）
  const fd = openSync(temp, "wx", 0o644);
  try {
    writeFileSync(fd, text);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(temp, path);
  const dir = openSync(dirname(path), "r");
  try {
    fsyncSync(dir);
  } finally {
    closeSync(dir);
  }
};

/** @param {string} path @returns {VanishRecord | null} 無ければ null。読めなければ例外 */
const readRecord = (path) => {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    if (/** @type {NodeJS.ErrnoException} */ (error).code === "ENOENT") {
      return null;
    }
    throw error;
  }
  return parseRecord(text);
};

/**
 * @typedef {object} JobDeps
 * @property {string} dir config.json・record.json・held.json を置くディレクトリ
 * @property {Strfry} strfry
 * @property {(line: object) => void} log 件数だけを 1 行で出す
 * @property {(ms: number) => Promise<void>} sleep 止めるよう言われたら例外
 * @property {() => number} [now] ミリ秒
 * @property {boolean} [offline] リレーに書き込みも購読も無い（復元の後など）。新しいイベントを待たず、休まない
 */

/**
 * 1 回分。出した件数を返す。
 * @param {Config} config
 * @param {JobDeps} deps
 */
export const runPass = async (
  config,
  { dir, strfry, log, sleep, now = Date.now, offline = false },
) => {
  const recordPath = join(dir, "record.json");
  const writes = config.mode === "refuse" || config.mode === "apply";
  const relayKeys = new Set(
    config.relay_urls.map((url) => /** @type {string} */ (relayUrlKey(url))),
  );
  const isProtected = new Set(config.protected_pubkeys);
  /** @type {Record<string, any>} */
  const report = {
    vanish: "pass",
    mode: config.mode,
    requests_all_relays: 0,
    requests_relay: 0,
    requests_other: 0,
    requests_future: 0,
    requests_protected: 0,
  };

  // 前の記録。読めなければ、1 つ前のものから始める（下で要求からも作り直す）
  /** @type {VanishRecord | null} */
  let previous = null;
  let unreadable = false;
  try {
    previous = readRecord(recordPath);
  } catch {
    unreadable = true;
  }
  if (previous === null && writes) {
    try {
      previous = readRecord(`${recordPath}.prev`);
    } catch {
      // 要求だけから作る
    }
  }
  if (unreadable) {
    log({ vanish: "record_unreadable", recovered: previous !== null });
  }

  // 1. 要求を読む
  /** @type {VanishRecord["authors"]} */
  const authors = new Map();
  for (const [pubkey, author] of previous?.authors ?? []) {
    if (!isProtected.has(pubkey)) authors.set(pubkey, author);
  }
  const latest = Math.floor(now() / 1000) + FUTURE_TOLERANCE_SECONDS;
  await strfry.scan({ kinds: [VANISH_KIND] }, (event) => {
    if (event.kind !== VANISH_KIND) throw new Error("not a request");
    const reach = vanishReach(event, relayKeys);
    if (reach === "other") {
      report.requests_other++;
      return;
    }
    const pubkey = normalizeHex(event.pubkey);
    const id = normalizeHex(event.id);
    const until = event.created_at;
    if (!isHex64(pubkey) || !isHex64(id) || !Number.isSafeInteger(until)) {
      throw new Error("not an event");
    }
    if (isProtected.has(pubkey)) {
      report.requests_protected++;
      return;
    }
    // relay は 15 分より先の日付を受け付けないので、import などで入ったもの。時刻が来てから従う
    if (until > latest) {
      report.requests_future++;
      return;
    }
    report[reach === "relay" ? "requests_relay" : "requests_all_relays"]++;
    // いちばん新しい要求。同じ時刻なら id の小さい方（読む順で記録が変わらないように）
    const known = authors.get(pubkey);
    if (
      known === undefined ||
      until > known.until ||
      (until === known.until && id < known.request)
    ) {
      authors.set(pubkey, { until, request: id });
    }
  });
  report.authors = authors.size;

  // 2. 記録に足す（人を減らすのは protected_pubkeys に入れたときだけ）
  if (writes) {
    const text = renderRecord({
      authors,
      giftWraps: config.gift_wraps,
      openRequests: config.accept_requests_from_anywhere ? relayKeys : null,
    });
    let old = null;
    try {
      old = readFileSync(recordPath, "utf8");
    } catch {
      // 無い・読めない: 書く
    }
    if (old !== text) {
      if (old !== null) {
        const aside = `${recordPath}.${unreadable ? "bad" : "prev"}`;
        rmSync(aside, { force: true });
        linkSync(recordPath, aside);
      }
      writeAtomically(recordPath, text);
      log({ vanish: "recorded", authors: authors.size });
    }
  }

  // 3・4. 消えるはずのものを探す。strfry の答えを信じきらず、1 件ずつ確かめる
  if (config.mode === "apply") {
    const age = now() - statSync(recordPath).mtimeMs;
    const settle = config.settle_seconds * 1000;
    // 時計が戻っていたら（age が負）、はじめから待つ
    if (age < settle) await sleep(settle - Math.max(age, 0));
  }
  const since = Math.floor(now() / 1000) - 60;
  /** @type {Map<string, string[]>} 公開鍵 → 消すイベントの id */
  const doomed = new Map();
  const seen = new Set();
  report.gift_wraps = 0;
  const pubkeys = [...authors.keys()];
  for (let i = 0; i < pubkeys.length; i += AUTHORS_PER_SCAN) {
    const filters = pubkeys.slice(i, i + AUTHORS_PER_SCAN).flatMap((pubkey) => {
      // strfry は until: 0 を「指定なし」と読むので 1 にする（下で確かめ直すので広くても消えない）
      const until = Math.max(authors.get(pubkey)?.until ?? 0, 1);
      /** @type {object[]} */
      const own = [{ authors: [pubkey], until }];
      if (config.gift_wraps) {
        own.push({ kinds: [GIFT_WRAP_KIND], "#p": [pubkey], until });
      }
      return own;
    });
    await strfry.scan(filters, (event) => {
      if (event.kind === VANISH_KIND) return; // 要求は控えとして残す
      const covers = (/** @type {any} */ hex) => {
        const pubkey = normalizeHex(hex);
        const author = authors.get(pubkey);
        return author !== undefined && event.created_at <= author.until
          ? pubkey
          : undefined;
      };
      let owner = covers(event.pubkey);
      const isWrap = owner === undefined;
      if (isWrap && config.gift_wraps && event.kind === GIFT_WRAP_KIND) {
        for (const tag of event.tags) {
          if (tag[0] === "p") owner ??= covers(tag[1]);
        }
      }
      const id = normalizeHex(event.id);
      if (owner === undefined || !isHex64(id) || seen.has(id)) return;
      seen.add(id);
      if (isWrap) report.gift_wraps++;
      const ids = doomed.get(owner);
      if (ids === undefined) doomed.set(owner, [id]);
      else ids.push(id);
    });
  }
  report.authors_with_events = doomed.size;
  report.events = seen.size;
  report.largest_author_events = 0;
  for (const { length } of doomed.values()) {
    if (length > report.largest_author_events) {
      report.largest_author_events = length;
    }
  }

  // 上限: 人が確かめるまで消さない（拒否は始まっている）
  /** @type {{ pubkey: string, until: number, events: number }[]} */
  const held = [];
  /** @type {string[]} */
  const ids = [];
  let unconfirmed = 0;
  for (const [pubkey, own] of doomed) {
    const until = authors.get(pubkey)?.until ?? 0;
    const confirmed = (config.confirmed[pubkey] ?? -1) >= until;
    if (!confirmed && own.length > config.max_events_per_author) {
      held.push({ pubkey, until, events: own.length });
      continue;
    }
    if (!confirmed) unconfirmed += own.length;
    for (const id of own) ids.push(id);
  }
  report.authors_held = held.length;
  report.events_held = held.reduce((sum, { events }) => sum + events, 0);
  report.pass_held = unconfirmed > config.max_events_per_pass;
  if (writes) {
    // だれの分かはログに出さず、ここにだけ書く
    const heldPath = join(dir, "held.json");
    if (held.length === 0) rmSync(heldPath, { force: true });
    else {
      writeFileSync(heldPath, JSON.stringify(held, null, 1) + "\n", {
        mode: 0o600,
      });
    }
  }

  report.deleted = 0;
  if (config.mode !== "apply" || ids.length === 0 || report.pass_held) {
    return report;
  }

  // strfry はイベントの番号（levId）を「いちばん大きい番号 + 1」で決めるので、最後に入ったイベントを
  // 消すと次のイベントが同じ番号になり、購読と router に届かない（strfry 自身の期限切れの削除も最後の
  // 1 件を避けている）。消すものを決めた後に、ほかの人のイベントが 1 件入るのを待つ
  /** @type {Set<string> | undefined} */
  let before;
  const deadline = now() + 60_000;
  while (!offline) {
    /** @type {Set<string>} */
    const recent = new Set();
    await strfry.scan({ since }, (event) => {
      if (!authors.has(normalizeHex(event.pubkey))) recent.add(event.id);
    });
    const known = before;
    if (known !== undefined && [...recent].some((id) => !known.has(id))) break;
    before ??= recent;
    if (now() >= deadline) {
      report.waiting_for_newer_event = true;
      return report;
    }
    await sleep(1000);
  }

  let slowest = 0;
  for (let i = 0; i < ids.length; i += config.batch_events) {
    const batch = ids.slice(i, i + config.batch_events);
    const start = performance.now();
    await strfry.deleteIds(batch);
    const ms = performance.now() - start;
    slowest = Math.max(slowest, ms);
    report.deleted += batch.length;
    if (!offline && i + batch.length < ids.length) {
      await sleep(Math.max(config.pause_ms, ms * 4));
    }
  }
  report.slowest_batch_ms = Math.round(slowest);
  return report;
};

/**
 * 止めるよう言われるまで繰り返す。設定は毎回読み直す。同じ結果の行は 1 時間に 1 回だけ出す。
 * @param {JobDeps & { signal: AbortSignal }} deps
 */
export const runLoop = async (deps) => {
  const { dir, log, sleep, signal, now = Date.now } = deps;
  let last = "";
  let loggedAt = -Infinity;
  /** @param {object} line */
  const logChanged = (line) => {
    const text = JSON.stringify(line);
    if (text === last && now() - loggedAt < 3_600_000) return;
    last = text;
    loggedAt = now();
    log(line);
  };
  while (!signal.aborted) {
    let wait = DEFAULTS.interval_seconds;
    try {
      const config = parseConfig(
        readFileSync(join(dir, "config.json"), "utf8"),
      );
      wait = config.interval_seconds;
      logChanged(
        config.mode === "off" ? { vanish: "off" } : await runPass(config, deps),
      );
    } catch (error) {
      if (signal.aborted) break;
      const e = /** @type {NodeJS.ErrnoException} */ (error);
      logChanged({ vanish: "error", error: e.code ?? e.message });
    }
    try {
      await sleep(wait * 1000);
    } catch {
      break;
    }
  }
};
