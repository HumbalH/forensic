import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";
import jsxA11y from "eslint-plugin-jsx-a11y";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Next only turns on a handful of jsx-a11y rules; enforce the full recommended set.
  // The plugin itself is already registered by core-web-vitals, so only rules go here.
  {
    files: ["**/*.{js,jsx,ts,tsx}"],
    // Keep each rule's options and anything the preset turns off; make the rest errors.
    rules: Object.fromEntries(
      Object.entries(jsxA11y.flatConfigs.recommended.rules).map(([rule, setting]) => {
        const [level, ...options] = Array.isArray(setting) ? setting : [setting];
        return [rule, level === "off" || level === 0 ? setting : ["error", ...options]];
      }),
    ),
  },
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
  ]),
]);

export default eslintConfig;
