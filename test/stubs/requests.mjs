// 新旧比較のための要求の通し番号。stdin に届いた行の数を数える（process.stdin の data を数える）。
//
// スタブの Redis は、この番号とキーから答えを決める。新実装は結果がパスポートによらないときに Redis を
// 引かないので、問い合わせの通し番号で答えを決めると新旧で答えがずれる。要求ごとの番号なら、同じ要求には
// 新旧で同じ答えを返せる。
// test/support/plugin-process.mjs は要求のあとに必ず probe の 1 行を送るので、要求 1 件で 2 行進む。
// 要求と probe が別々に届いても番号が変わらないよう、2 行で 1 件と数える（切り上げ）。

let newlines = 0;

/** 今処理している要求の番号（0 から） */
export const requestIndex = () => Math.max(0, Math.ceil(newlines / 2) - 1);

export const install = () => {
  const stdin = process.stdin;
  const emit = stdin.emit.bind(stdin);
  /** @type {(event: string | symbol, ...args: any[]) => boolean} */
  const counting = (event, ...args) => {
    if (event === "data") newlines += String(args[0]).split("\n").length - 1;
    return emit(event, ...args);
  };
  stdin.emit = /** @type {typeof stdin.emit} */ (counting);
};
