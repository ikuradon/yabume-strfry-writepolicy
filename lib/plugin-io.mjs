// strfry の write policy プラグインの入出力（stdin に 1 行 1 件の JSON、stdout に 1 行の応答）。
// strfry の relay の writePolicy と、router の pluginDown / pluginUp は同じ形式。

import { auditLine } from "../log.mjs";
import { createLineSplitter } from "./lines.mjs";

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
 * これより長い id（JSON にした文字数。正しい id は 66）は、無いものとして扱う。strfry 1.0.4 は応答を 8191 バイト
 * ずつ読み、JSON として読めない切れ端を捨てて次を待つ（期限も無い）ので、長い id をそのまま返すと、検証前の
 * イベント 1 つで router が止まったままになる。
 */
const MAX_ID_LENGTH = 1024;

/**
 * 要求からイベントの id を取る。取れなければ undefined。
 * @param {any} req
 */
const eventIdOf = (req) => {
  if (req === null || typeof req !== "object") return undefined;
  const event = req.event;
  if (event === null || typeof event !== "object") return undefined;
  const { id } = event;
  if (id === undefined) return undefined;
  return JSON.stringify(id).length > MAX_ID_LENGTH ? undefined : id;
};

/**
 * JSON として読めない行から、文字列としてイベントの id を取る。取れなければ undefined。
 * strfry の eventIdFromJsonStr（src/PluginRequest.h）と同じ並びを探す。キーは整列していて id の前には
 * ほかのキーがあり、文字列の中の " はエスケープされるので、本文の文字列の中の似た並びには当たらない。
 * 検証前のイベント（router の受信）では、入れ子のオブジェクトの id を取りうる。そのときは strfry が
 * id の不一致として、id の無い行と同じく reject して起動し直す。
 * @param {string} line
 */
const eventIdInText = (line) => /,"id":"([^"\\]{0,1000})"/.exec(line)?.[1];

/**
 * 1 行を処理する。stdout・stderr への書き込みもここで行う。
 *
 * strfry は応答を待ち、来なければ期限（writePolicy.timeoutSeconds、既定 10 秒）まで止まる。router の
 * pluginDown には検証前のイベントがそのまま来るので、不正な入力でも待たせないようにする:
 *   - イベントの id があれば必ず応答する。判断の途中で例外が出たら reject（"error: internal error"）
 *   - JSON として読めない行でも、文字列として id が取れれば、その id で reject する
 *   - どうしても id が取れなければ、すぐに id の無いエラー行を出す。strfry はプラグインの異常として
 *     reject し、起動し直す。それを避ける応答は無い: 黙るか JSON でない行を出すと期限まで待たせた上で
 *     起動し直させ、イベントに文字列の id が無ければ、何を答えても strfry の側の照合が例外になる
 * 1 行に 1 つだけ応答し、strfry は id が一致した応答しか使わないので、別のイベントの応答にはならない。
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
  let id;
  let readable = true;
  try {
    req = JSON.parse(line);
    id = eventIdOf(req);
  } catch (error) {
    console.error(error);
    readable = false;
    id = eventIdInText(line);
  }
  if (!readable || id === undefined) {
    if (id === undefined) console.error("request without event id"); // will appear in strfry logs
    // id が undefined なら、JSON.stringify で消えて id の無い行になる
    const res = toResponse(id, { action: "reject", msg: MSG_INVALID_REQUEST });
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
  const lines = createLineSplitter((line) => {
    handleLine(line, decide, io).catch((error) => {
      // 出力の失敗など。応答できないので落として strfry に起動し直させる
      console.error(error);
      process.exit(1);
    });
  });
  input.setEncoding("utf8");
  input.on("data", lines.push);
  input.on("end", lines.end);
};
