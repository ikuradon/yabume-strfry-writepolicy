// node --import ./test/stubs/register.mjs で使う。
import { registerHooks } from "node:module";
import { install } from "./clock.mjs";
import { resolve } from "./hooks.mjs";
import { install as installRequestCounter } from "./requests.mjs";

install();
installRequestCounter();
registerHooks({ resolve });
