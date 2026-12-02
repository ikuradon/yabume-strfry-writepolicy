// 旧実装は dotenv を使うが、新実装では依存から外したので、ベンチマークではスタブに差し替える
// （環境変数は run.mjs から渡す）。
import { registerHooks } from "node:module";

const dotenv = new URL("../test/stubs/dotenv.mjs", import.meta.url).href;

registerHooks({
  resolve: (specifier, context, nextResolve) =>
    specifier === "dotenv"
      ? { url: dotenv, shortCircuit: true }
      : nextResolve(specifier, context),
});
