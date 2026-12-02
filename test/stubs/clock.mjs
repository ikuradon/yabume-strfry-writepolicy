// 新旧比較のための偽の時計。Date（引数なしの new Date() と Date.now()）を、スタブの Redis の
// 問い合わせのたびに 1ms だけ進む時計に替える。時刻を取る位置が変わると、パスポートの期限の境界で
// 結果が変わるので、それを比較で見つけられる。rate limit の窓も実時間に左右されなくなる。

export const START = 1700000000000;
const state = { now: START };

export const now = () => state.now;
/** @param {number} ms */
export const advance = (ms) => {
  state.now += ms;
};

const RealDate = Date;

class FakeDate extends RealDate {
  /** @param {any[]} args */
  constructor(...args) {
    if (args.length === 0) super(state.now);
    // @ts-ignore 引数はそのまま Date に渡す
    else super(...args);
  }

  static now() {
    return state.now;
  }
}

export const install = () => {
  globalThis.Date = /** @type {DateConstructor} */ (
    /** @type {unknown} */ (FakeDate)
  );
};
