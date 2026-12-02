// strfry の write policy プラグインの入出力（stdin に 1 行 1 件の JSON、stdout に 1 行の応答）。
// strfry の relay の writePolicy と、router の pluginDown / pluginUp は同じ形式。

import { createInterface } from "node:readline";
import { auditLine } from "../log.mjs";

/**
 * @typedef {object} PluginRequest
 * @property {string} type "new"（"lookback" は旧版の strfry のみ）
 * @property {any} event
 * @property {number} receivedAt
 * @property {string} sourceType IP4 / IP6 / Import / Stream / Sync / Stored
 * @property {string} sourceInfo 接続元の IP、router の受信では相手のリレーの URL、送信では空
 * @property {string} [authed]
 */

/**
 * @typedef {object} Verdict
 * @property {"accept" | "reject" | "shadowReject"} action
 * @property {string} [msg]
 */

/** @typedef {{ id?: any, action?: Verdict["action"], msg?: string }} PluginResponse */

/**
 * 判断の関数。応答しないときは null（旧実装と同じく、strfry 側は時間切れで扱う）。
 * @typedef {(req: PluginRequest) => Verdict | null | Promise<Verdict | null>} Decide
 */

/**
 * 応答を組み立てる。キーの順序（id, action, msg）は旧実装と同じ。
 * @param {any} id
 * @param {Verdict} verdict
 * @returns {PluginResponse}
 */
export const toResponse = (id, verdict) => {
  /** @type {PluginResponse} */
  const res = { id };
  res.action = verdict.action;
  if (verdict.msg !== undefined) res.msg = verdict.msg;
  return res;
};

/** 判断の途中で例外が出たときの msg（strfry がプラグインの異常のときに返すものと同じ） */
export const MSG_INTERNAL_ERROR = "error: internal error";
/** 要求からイベントの id が取れないときの msg */
export const MSG_INVALID_REQUEST = "error: invalid request";

/**
 * 要求からイベントの id を取る。取れなければ undefined。
 * @param {any} req
 */
const eventIdOf = (req) => {
  if (req === null || typeof req !== "object") return undefined;
  const event = req.event;
  if (event === null || typeof event !== "object") return undefined;
  return event.id;
};

/**
 * 1 行を処理する。stdout・stderr への書き込みもここで行う。
 *
 * strfry は応答を待ち、来なければ期限（writePolicy.timeoutSeconds、既定 10 秒）まで止まる。router の
 * pluginDown には検証前のイベントがそのまま来るので、不正な入力でも待たせないようにする:
 *   - イベントの id があれば必ず応答する。判断の途中で例外が出たら reject（"error: internal error"）
 *   - JSON として読めない、または id が無ければ、すぐに id の無いエラー行を出す
 *     （strfry は id を照合できずにプラグインの異常として reject し、プラグインを起動し直す）
 * 例外は lookback（旧版の strfry だけが送る。応答しない）。
 * @param {string} line
 * @param {Decide} decide
 * @param {object} io
 * @param {(s: string) => void} io.out
 * @param {(s: string) => void} io.err
 * @param {boolean} io.audit accept のとき監査ログを stderr に出すか
 * @returns {Promise<PluginResponse | null>}
 */
export const handleLine = async (line, decide, { out, err, audit }) => {
  let req;
  try {
    req = JSON.parse(line);
  } catch (error) {
    console.error(error);
  }
  const id = eventIdOf(req);
  if (id === undefined) {
    console.error("request without event id"); // will appear in strfry logs
    /** @type {PluginResponse} */
    const res = { action: "reject", msg: MSG_INVALID_REQUEST };
    out(JSON.stringify(res) + "\n");
    return res;
  }

  /** @type {Verdict | null} */
  let verdict;
  try {
    verdict = await decide(req);
  } catch (error) {
    console.error(error);
    verdict = { action: "reject", msg: MSG_INTERNAL_ERROR };
  }
  if (verdict === null) return null;

  const res = toResponse(id, verdict);
  if (audit) {
    const audited = auditLine(req, res);
    if (audited) err(audited + "\n");
  }
  out(JSON.stringify(res) + "\n");
  return res;
};

/**
 * stdin を読み、1 行ごとに decide で判断して応答する。
 * @param {Decide} decide
 * @param {{ audit?: boolean, input?: NodeJS.ReadableStream, output?: NodeJS.WritableStream, errorOutput?: NodeJS.WritableStream }} [options]
 */
export const runPlugin = (
  decide,
  {
    audit = false,
    input = process.stdin,
    output = process.stdout,
    errorOutput = process.stderr,
  } = {},
) => {
  /** @param {string} s */
  const out = (s) => {
    output.write(s);
  };
  /** @param {string} s */
  const err = (s) => {
    errorOutput.write(s);
  };
  const io = { out, err, audit };
  const rl = createInterface({ input, terminal: false });
  rl.on("line", (line) => {
    handleLine(line, decide, io).catch((error) => {
      // 出力の失敗など。応答できないので落として strfry に起動し直させる
      console.error(error);
      process.exit(1);
    });
  });
  return rl;
};
