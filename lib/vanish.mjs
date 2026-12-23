// 消去の要求（NIP-62、kind 62）の判定と、消えた人の記録（record.json）の読み取り。依存なし。
//
// 記録を書くのは消去のジョブ（vanish.mjs）だけで、プラグイン（app.mjs・nip70.mjs）は読むだけ。
// プラグインは通ったイベントから学ばない: router の受信（pluginDown）には署名を確かめる前の
// イベントが来るので、偽の要求で他人のイベントを拒否させられてしまう。ジョブは strfry が検証して
// 保存した要求を読む。docs/vanish.md を参照。

import { readFileSync, statSync } from "node:fs";

export const VANISH_KIND = 62;
export const GIFT_WRAP_KIND = 1059;
/** strfry の events.rejectEventsNewerThanSeconds の既定・Argus と同じ、未来の日付の許容（秒） */
export const FUTURE_TOLERANCE_SECONDS = 900;

export const MSG_VANISHED = "blocked: the author requested to vanish (NIP-62)";
export const MSG_VANISHED_RECIPIENT =
  "blocked: the recipient requested to vanish (NIP-62)";
export const MSG_VANISH_UNDO =
  "blocked: a deletion request against a request to vanish has no effect (NIP-62)";

const WHITE_SPACE = /\p{White_Space}/u;

/** Unicode の White_Space を前後から除く（Rust の str::trim と同じ範囲。Argus と揃える） @param {string} s */
const trim = (s) => {
  let start = 0;
  let end = s.length;
  while (start < end && WHITE_SPACE.test(s[start])) start++;
  while (end > start && WHITE_SPACE.test(s[end - 1])) end--;
  return s.slice(start, end);
};

/** 末尾の ch をすべて除く @param {string} s @param {string} ch */
const trimEnd = (s, ch) => {
  let end = s.length;
  while (end > 0 && s[end - 1] === ch) end--;
  return s.slice(0, end);
};

/**
 * リレーの URL を、同じリレーを指す書き方どうしが一致する形にする: ws と wss は同じ、ホストは小文字
 * （IDNA）、既定のポート・末尾の点と `/`・クエリ・フラグメントは無し。リレーの URL でなければ null。
 * 検索（Argus）の relay_url_key と同じ規則。片方だけを変えないこと。
 * @param {string} value
 * @returns {string | null}
 */
export const relayUrlKey = (value) => {
  const url = URL.parse(trim(value));
  if (url === null || (url.protocol !== "ws:" && url.protocol !== "wss:")) {
    return null;
  }
  const host = trimEnd(url.hostname, ".");
  if (host === "") return null;
  const port =
    url.port === "" || url.port === "80" || url.port === "443"
      ? ""
      : `:${url.port}`;
  return `${host}${port}${trimEnd(url.pathname, "/")}`;
};

export const ALL_RELAYS = "ALL_RELAYS";

/**
 * 要求がこのリレーに向けたものか。
 * @param {any} event kind 62 のイベント
 * @param {ReadonlySet<string>} relayKeys このリレーの URL の relayUrlKey
 * @returns {string | null} 当たったもの（ALL_RELAYS か relayKeys の 1 つ）。このリレー向けでなければ null
 */
export const vanishReach = (event, relayKeys) => {
  /** @type {string | null} */
  let reach = null;
  if (!Array.isArray(event.tags)) return reach;
  for (const tag of event.tags) {
    if (!Array.isArray(tag) || tag[0] !== "relay") continue;
    if (typeof tag[1] !== "string") continue;
    if (tag[1] === ALL_RELAYS) return ALL_RELAYS;
    const key = relayUrlKey(tag[1]);
    if (key !== null && relayKeys.has(key)) reach ??= key;
  }
  return reach;
};

/** strfry は大文字や 0x 付きの 16 進も受け付けるので、そろえてから引く @param {any} hex */
export const normalizeHex = (hex) => {
  if (typeof hex !== "string") return "";
  const lower = hex.toLowerCase();
  return lower.startsWith("0x") ? lower.slice(2) : lower;
};

/**
 * @typedef {object} VanishedAuthor
 * @property {number} until この時刻（要求の created_at）までのイベントを受け取らない
 * @property {string} request その要求の id（これへの kind 5 を拒否する。それより前の要求は、消されても
 *   この記録が残るので覚えない。relay_urls を変えたときだけは、前の要求が無いと戻せないことがある）
 * @property {string} relay 要求が名指ししたもの（vanishReach）。relay_urls から外した URL のものを見分ける
 */

/**
 * @typedef {object} VanishRecord
 * @property {Map<string, VanishedAuthor>} authors
 * @property {boolean} giftWraps 消えた人あてのギフトラップも拒否する
 * @property {Set<string> | null} openRequests null でなければ、これらの URL か ALL_RELAYS を名指しする
 *   要求を、国・ASN・拒否リストによらず受け付ける
 */

const HEX64 = /^[0-9a-f]{64}$/;

/** @param {any} v */
export const isHex64 = (v) => typeof v === "string" && HEX64.test(v);

/**
 * record.json の中身を読む。形が違えば例外（msg に中身を入れない。公開鍵がログに出るため）。
 * @param {string} text
 * @returns {VanishRecord}
 */
export const parseRecord = (text) => {
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error("not JSON");
  }
  if (json === null || typeof json !== "object" || json.version !== 1) {
    throw new Error("unknown version");
  }
  const { authors, gift_wraps: giftWraps, open_requests: open } = json;
  if (authors === null || typeof authors !== "object") {
    throw new Error("no authors");
  }
  /** @type {VanishRecord["authors"]} */
  const map = new Map();
  for (const [pubkey, entry] of Object.entries(authors)) {
    if (
      !isHex64(pubkey) ||
      !Number.isSafeInteger(entry?.until) ||
      !isHex64(entry.request) ||
      typeof entry.relay !== "string"
    ) {
      throw new Error("invalid author entry");
    }
    const { until, request, relay } = entry;
    map.set(pubkey, { until, request, relay });
  }
  if (typeof giftWraps !== "boolean") throw new Error("no gift_wraps");
  if (
    open !== null &&
    !(Array.isArray(open) && open.every((k) => typeof k === "string"))
  ) {
    throw new Error("invalid open_requests");
  }
  return {
    authors: map,
    giftWraps,
    openRequests: open === null ? null : new Set(open),
  };
};

/** @param {VanishRecord} record */
export const renderRecord = ({ authors, giftWraps, openRequests }) =>
  JSON.stringify(
    {
      version: 1,
      gift_wraps: giftWraps,
      open_requests: openRequests === null ? null : [...openRequests].sort(),
      authors: Object.fromEntries(
        [...authors].sort(([a], [b]) => (a < b ? -1 : 1)),
      ),
    },
    null,
    1,
  ) + "\n";

/**
 * @typedef {object} VanishCheck
 * @property {(event: any) => string | null} violation 受け取らない・送らないなら reject の msg
 * @property {(event: any) => boolean} opensRequest 接続元や pubkey によらず受け付ける要求か
 */

/**
 * 記録を引く検査。記録のファイルは、イベントが来たときに 1 秒に 1 回まで stat し、変わっていれば読み直す
 * （記録を書いてから 1 秒より後に判断するイベントは、必ず新しい記録で判断される。ジョブはこれを
 * 前提に、記録を書いてから settle_seconds 待って消し始める）。
 *
 * - ファイルが無い: 何もしない（既定。ジョブを動かすまでこの状態）
 * - 読めない: 最後に読めた記録を使い続け、1 分に 1 回ログに出す。一度も読めていなければ拒否しない
 *   （ジョブが作り直し、その間に入ったものも消す）
 * @param {object} options
 * @param {string} options.path
 * @param {(line: string) => void} [options.log]
 * @param {() => number} [options.now]
 * @returns {VanishCheck}
 */
export const createVanishCheck = ({
  path,
  log = console.error,
  now = Date.now,
}) => {
  /** @type {VanishRecord | null} */
  let record = null;
  let signature = "";
  let checkedAt = -Infinity;
  let complainedAt = -Infinity;

  /** @param {string} reason */
  const complain = (reason) => {
    if (checkedAt - complainedAt < 60_000) return;
    complainedAt = checkedAt;
    log(
      `vanish record unreadable (${reason}): ` +
        (record === null
          ? "nobody is refused"
          : `keeping the last one, authors=${record.authors.size}`),
    );
  };

  const refresh = () => {
    const t = now();
    if (t >= checkedAt && t - checkedAt < 1000) return;
    checkedAt = t;
    try {
      const st = statSync(path, { throwIfNoEntry: false });
      if (st === undefined) {
        if (record !== null) complain("missing");
        return;
      }
      const seen = `${st.ino}:${st.size}:${st.mtimeMs}`;
      if (seen === signature) return;
      record = parseRecord(readFileSync(path, "utf8"));
      signature = seen;
      log(`vanish record loaded: authors=${record.authors.size}`);
    } catch (error) {
      const e = /** @type {NodeJS.ErrnoException} */ (error);
      complain(e.code ?? e.message);
    }
  };

  return {
    violation: (event) => {
      refresh();
      if (record === null || event === null || typeof event !== "object") {
        return null;
      }
      const kind = event.kind;
      if (kind === VANISH_KIND) return null; // 要求そのものは今まで通り保存し、写す
      const author = record.authors.get(normalizeHex(event.pubkey));
      if (author !== undefined) {
        if (event.created_at <= author.until) return MSG_VANISHED;
        if (
          kind === 5 &&
          Array.isArray(event.tags) &&
          event.tags.some(
            (/** @type {any} */ tag) =>
              Array.isArray(tag) &&
              tag[0] === "e" &&
              author.request === normalizeHex(tag[1]),
          )
        ) {
          return MSG_VANISH_UNDO;
        }
      }
      if (
        record.giftWraps &&
        kind === GIFT_WRAP_KIND &&
        Array.isArray(event.tags)
      ) {
        for (const tag of event.tags) {
          if (!Array.isArray(tag) || tag[0] !== "p") continue;
          const recipient = record.authors.get(normalizeHex(tag[1]));
          if (recipient !== undefined && event.created_at <= recipient.until) {
            return MSG_VANISHED_RECIPIENT;
          }
        }
      }
      return null;
    },
    opensRequest: (event) => {
      if (event?.kind !== VANISH_KIND) return false;
      refresh();
      return (
        record !== null &&
        record.openRequests !== null &&
        vanishReach(event, record.openRequests) !== null
      );
    },
  };
};
