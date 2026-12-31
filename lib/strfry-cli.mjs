// strfry のコマンド（scan・delete・sync）を子プロセスで動かす。vanish.mjs と requests.mjs 用。
//
// 失敗のときの例外に、引数や strfry の出力をそのまま入れない（公開鍵・id・本文がログに出るため）。

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { createLineSplitter } from "./lines.mjs";

const TIMEOUT_MS = 600_000;
const SYNC_TIMEOUT_MS = 120_000;

/** JSON（断ったイベントの行にある本文など）から後ろは落とす。 @param {string} line */
const redact = (line) =>
  line
    .replace(/\{.*/, "{...")
    .replace(/[0-9a-fA-F]{16,}/g, "<hex>")
    .slice(0, 200);

/**
 * @typedef {object} Strfry
 * @property {(filter: object, onEvent: (event: any) => void) => Promise<void>} scan
 *   filter（1 つか配列）に当たる保存済みのイベントを渡す。最後まで読めなければ例外
 * @property {(ids: string[]) => Promise<void>} deleteIds id で消す（1 回の書き込みトランザクション）
 * @property {(url: string, filter: object) => Promise<void>} syncDown filter に当たる、こちらに無いものを相手から
 *   受け取る。NIP-77 に応じない相手では終わらないので、2 分で止めて例外にする
 */

/**
 * @param {{ bin?: string, args?: string[] }} [options]
 * @returns {Strfry}
 */
export const createStrfry = ({
  bin = process.env.STRFRY_BIN ?? "/app/strfry",
  // relay と同じ設定ファイルを読むが、開けるファイルの数の上限は変えない（コンテナの上限が低いと落ちる）
  // STRFRY_ARGS（空白で区切る。空でもよい）は、--set の無い古い strfry（1.0.4 など）のためのもの
  args = (process.env.STRFRY_ARGS ?? "--set relay.nofiles=0")
    .split(" ")
    .filter((arg) => arg !== ""),
} = {}) => {
  /**
   * 読めない行があっても、子は止めずに最後まで読み捨てる（読み取りの途中で止めると、LMDB の読み手の枠が
   * 残り、空いたページが使い回されなくなる）。
   * @param {string[]} command
   * @param {(line: string) => void} onLine
   * @param {number} [timeout]
   * @returns {Promise<void>}
   */
  const run = (command, onLine, timeout = TIMEOUT_MS) =>
    new Promise((resolve, reject) => {
      const child = spawn(bin, [...args, ...command], {
        stdio: ["ignore", "pipe", "pipe"],
        timeout,
      });
      let last = "";
      /** @type {unknown} */
      let failed;
      createInterface({ input: child.stderr }).on("line", (line) => {
        // write policy が起動できないと、sync は全部を断って正常に終わる（前の文言は 1.0.4 のもの）
        if (/Couldn't setup plugin|Plugin error:/.test(line)) {
          failed = new Error(`strfry ${command[0]}: write policy failed`);
        }
        // strfry は異常終了のとき、理由の後に転送量・書き込みの情報・「atexit」を書く
        if (
          line.trim() !== "" &&
          !/\| atexit$|\[Writer +\]INFO|INFO\| Sync transfer stats/.test(line)
        )
          last = line;
      });
      const lines = createLineSplitter((line) => {
        if (failed !== undefined || line === "") return;
        try {
          onLine(line);
        } catch {
          failed = new Error(`strfry ${command[0]}: unreadable output`);
        }
      });
      child.stdout.setEncoding("utf8").on("data", lines.push);
      child.on("error", (error) => {
        const code = /** @type {NodeJS.ErrnoException} */ (error).code;
        reject(new Error(`strfry ${command[0]}: ${code}`));
      });
      child.on("close", (code, signal) => {
        if (code === 0) lines.end();
        if (failed !== undefined) return reject(failed);
        if (code !== 0) {
          return reject(
            new Error(
              `strfry ${command[0]}: exit ${code ?? signal}: ${redact(last)}`,
            ),
          );
        }
        resolve();
      });
    });

  return {
    scan: (filter, onEvent) =>
      run(["scan", JSON.stringify(filter)], (line) =>
        onEvent(JSON.parse(line)),
      ),
    deleteIds: (ids) =>
      run(["delete", `--filter=${JSON.stringify({ ids })}`], () => {}),
    syncDown: (url, filter) =>
      run(
        ["sync", url, `--filter=${JSON.stringify(filter)}`, "--dir=down"],
        () => {},
        SYNC_TIMEOUT_MS,
      ),
  };
};
