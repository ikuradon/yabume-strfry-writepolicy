// 通し試験で app.mjs を動かすときの差し替え: GeoIP と Redis だけをスタブにする（時計は本物のまま）。
import { registerHooks } from "node:module";
import { resolve } from "../../test/stubs/hooks.mjs";

registerHooks({ resolve });
