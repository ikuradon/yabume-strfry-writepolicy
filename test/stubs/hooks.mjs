// 新旧の app.mjs の外部依存（GeoIP・Redis・.mmdb の読み込み）をスタブに差し替える resolve フック。

const stub = (/** @type {string} */ name) =>
  new URL(`./${name}`, import.meta.url).href;

/** @type {Record<string, string>} */
const replaced = {
  "@maxmind/geoip2-node": stub("geoip2-node.mjs"),
  ioredis: stub("ioredis.mjs"),
  dotenv: stub("dotenv.mjs"),
};

const FS_USERS = [/\/test\/legacy\/app\.mjs$/, /\/lib\/geoip\.mjs$/];

/** @type {import("node:module").ResolveHookSync} */
export const resolve = (specifier, context, nextResolve) => {
  const url = replaced[specifier];
  if (url) return { url, shortCircuit: true };
  if (
    (specifier === "fs" || specifier === "node:fs") &&
    context.parentURL &&
    FS_USERS.some((re) => re.test(/** @type {string} */ (context.parentURL)))
  ) {
    return { url: stub("fs.mjs"), shortCircuit: true };
  }
  return nextResolve(specifier, context);
};
