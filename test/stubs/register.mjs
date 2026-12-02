// node --import ./test/stubs/register.mjs で使う。
import { registerHooks } from "node:module";
import { resolve } from "./hooks.mjs";

registerHooks({ resolve });
