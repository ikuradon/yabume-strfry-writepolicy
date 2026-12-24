// strfry の出力（1 行 1 件の JSON）を行に分ける。
//
// strfry は 0x20 未満と 0x7f のほかをエスケープせずに書くので、行の区切りは \n だけ。node:readline は
// U+2028・U+2029・単独の \r でも分ける（文書には無いが、実装がそう）ので、それらを含むイベントが途中で切れる。

/**
 * push には setEncoding("utf8") したストリームの data を渡す（チャンクの境目で切れた文字は、そこでつながる）。
 * end は、改行の無い最後の行が残っていれば渡す。
 * @param {(line: string) => void} onLine
 */
export const createLineSplitter = (onLine) => {
  let rest = "";
  return {
    /** @param {string} chunk */
    push: (chunk) => {
      let start = 0;
      for (;;) {
        const end = chunk.indexOf("\n", start);
        if (end === -1) break;
        const line = rest + chunk.slice(start, end);
        rest = "";
        start = end + 1;
        onLine(line);
      }
      rest += chunk.slice(start);
    },
    end: () => {
      const line = rest;
      rest = "";
      if (line !== "") onLine(line);
    },
  };
};
