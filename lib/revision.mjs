// 起動したプラグインの版を stderr に 1 行出す（strfry のログに残る）。
// 版ごとのディレクトリ（releases/<rev>）を current で切り替えたとき、実際にどの版が動いているかを
// ログで確かめるため（strfry の "Setting up write policy plugin" はコマンドのパスしか出さない）。

import { readFileSync, realpathSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * 入口と同じディレクトリの REVISION（scripts/build-release.sh が書く）を読む。無ければ "unknown"。
 * @param {string} entryUrl 入口の import.meta.url
 */
export const readRevision = (entryUrl) => {
  try {
    const rev = readFileSync(
      join(dirname(fileURLToPath(entryUrl)), "REVISION"),
      "utf8",
    ).trim();
    return rev === "" ? "unknown" : rev;
  } catch {
    return "unknown";
  }
};

/**
 * 例: `writepolicy started: app.mjs rev=0123abcd... dir=/writepolicy/releases/0123abcd4567`
 * @param {string} entryUrl 入口の import.meta.url
 */
export const startupLine = (entryUrl) => {
  const path = fileURLToPath(entryUrl);
  return `writepolicy started: ${basename(path)} rev=${readRevision(entryUrl)} dir=${dirname(path)}`;
};

/**
 * 動き続ける入口（vanish.mjs・requests.mjs）の版が切り替わった（起動したときのパスの current が別の版を指す）か。
 * 前の版に戻して入口が無くなったときも。
 * @param {string} entryUrl 入口の import.meta.url
 */
export const isReplaced = (entryUrl) => {
  try {
    return (
      realpathSync(process.argv[1]) !== realpathSync(fileURLToPath(entryUrl))
    );
  } catch {
    return true;
  }
};
