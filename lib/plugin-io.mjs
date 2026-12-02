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

/** @typedef {{ id: any, action?: Verdict["action"], msg?: string }} PluginResponse */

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

/**
 * 1 行を処理する。stdout・stderr への書き込みもここで行う。
 * JSON として読めない行は例外をそのまま投げる（旧実装と同じくプロセスが落ち、strfry が起動し直す）。
 * @param {string} line
 * @param {Decide} decide
 * @param {object} io
 * @param {(s: string) => void} io.out
 * @param {(s: string) => void} io.err
 * @param {boolean} io.audit accept のとき監査ログを stderr に出すか
 * @returns {Promise<PluginResponse | null>}
 */
export const handleLine = async (line, decide, { out, err, audit }) => {
  const req = JSON.parse(line);
  let id;
  try {
    id = req.event.id; // must echo the event's id
  } catch (error) {
    console.error(error);
    return null;
  }

  const verdict = await decide(req);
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
  // 例外はそのまま unhandled rejection にする（旧実装と同じ。プロセスが落ちて strfry が起動し直す）
  rl.on("line", (line) => void handleLine(line, decide, io));
  return rl;
};
