// strfry のコマンド（scan・delete）を子プロセスで動かす。消去のジョブ（vanish.mjs）用。
//
// 失敗のときの例外に、引数や strfry の出力をそのまま入れない（公開鍵・id・本文がログに出るため）。

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

const TIMEOUT_MS = 600_000;

/** @param {string} line */
const redact = (line) =>
  line.replace(/[0-9a-fA-F]{16,}/g, "<hex>").slice(0, 200);

/**
 * @typedef {object} Strfry
 * @property {(filter: object, onEvent: (event: any) => void) => Promise<void>} scan
 *   filter（1 つか配列）に当たる保存済みのイベントを渡す。最後まで読めなければ例外
 * @property {(ids: string[]) => Promise<void>} deleteIds id で消す（1 回の書き込みトランザクション）
 */

/**
 * @param {{ bin?: string, args?: string[] }} [options]
 * @returns {Strfry}
 */
export const createStrfry = ({
  bin = process.env.STRFRY_BIN ?? "/app/strfry",
  // relay と同じ設定ファイルを読むが、開けるファイルの数の上限は変えない（コンテナの上限が低いと落ちる）
  args = ["--set", "relay.nofiles=0"],
} = {}) => {
  /**
   * 出力の行は \n だけで分ける。readline は U+2028・U+2029 でも分けるが、strfry はそれを本文の中に
   * そのまま出す。読めない行があっても、子は止めずに最後まで読み捨てる（読み取りの途中で止めると、LMDB の
   * 読み手の枠が残り、空いたページが使い回されなくなる）。
   * @param {string[]} command
   * @param {(line: string) => void} onLine
   * @returns {Promise<void>}
   */
  const run = (command, onLine) =>
    new Promise((resolve, reject) => {
      const child = spawn(bin, [...args, ...command], {
        stdio: ["ignore", "pipe", "pipe"],
        timeout: TIMEOUT_MS,
      });
      let last = "";
      /** @type {unknown} */
      let failed;
      createInterface({ input: child.stderr }).on("line", (line) => {
        if (line.trim() !== "") last = line;
      });
      let rest = "";
      const take = (/** @type {string} */ line) => {
        if (failed !== undefined || line === "") return;
        try {
          onLine(line);
        } catch {
          failed = new Error(`strfry ${command[0]}: unreadable output`);
        }
      };
      child.stdout.setEncoding("utf8").on("data", (chunk) => {
        const lines = (rest + chunk).split("\n");
        rest = lines.pop() ?? "";
        for (const line of lines) take(line);
      });
      child.on("error", (error) => {
        const code = /** @type {NodeJS.ErrnoException} */ (error).code;
        reject(new Error(`strfry ${command[0]}: ${code}`));
      });
      child.on("close", (code, signal) => {
        if (code === 0) take(rest);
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
  };
};
