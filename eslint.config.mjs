import js from "@eslint/js";
import globals from "globals";

export default [
  { ignores: ["node_modules/", "test/legacy/", "harness/.work/", ".tmp/"] },
  js.configs.recommended,
  {
    files: ["**/*.mjs"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      globals: { ...globals.node },
    },
    linterOptions: { reportUnusedDisableDirectives: "error" },
    rules: {
      eqeqeq: ["error", "always"],
      "no-var": "error",
      "prefer-const": "error",
      "no-shadow": "error",
      "no-unused-vars": ["error", { caughtErrors: "none" }],
      "no-console": ["error", { allow: ["error", "log"] }],
      "object-shorthand": "error",
      "no-implicit-coercion": "error",
    },
  },
];
