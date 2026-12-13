import { createRequire } from "node:module";
import { readFile, writeFile } from "node:fs/promises";
import { DEFAULT_THEME, convertCssVariables, defaultCssVariablesResolver, mergeMantineTheme } from "@mantine/core";

// Use Vite's locked PostCSS parser. Selector lists may contain nested commas.
const { parse } = createRequire(import.meta.resolve("vite/package.json"))("postcss");
const scope = ".runtime-mantine";
const components = ["UnstyledButton", "Anchor", "Badge", "Group", "SimpleGrid", "Stack", "Stat", "Table", "Text", "Title"];
const sections = await Promise.all(components.map(async (name) => {
  const filename = import.meta.resolve(`@mantine/core/styles/${name}.css`);
  const sheet = parse(await readFile(new URL(filename), "utf8"));
  sheet.walkAtRules(new RegExp("^(keyframes|font-face|import|property)$"), (rule) => {
    throw rule.error(`Review lifetime and scope before including @${rule.name}`);
  });
  sheet.walkRules((rule) => {
    if (rule.selectors.some((selector) => /^(:root|html\b|body\b|:host)/.test(selector))) {
      throw rule.error("Reject global selectors in the runtime stylesheet");
    }
    rule.selectors = rule.selectors.map((selector) => `:where(${scope}) ${selector}`);
  });
  return sheet.toString().trim();
}));

// Keep these settings in sync with the runtime MantineProvider.
const theme = mergeMantineTheme(DEFAULT_THEME, {
  primaryColor: "byul",
  colors: { byul: [...DEFAULT_THEME.colors.indigo.slice(0, 9), "#05123B"] },
  primaryShade: { light: 9, dark: 3 },
  fontFamily: 'Pretendard, "Apple SD Gothic Neo", "Malgun Gothic", system-ui, sans-serif',
});
const variables = convertCssVariables(defaultCssVariablesResolver(theme), scope)
  .replaceAll(`${scope}[data-mantine-color-scheme=`, `${scope} [data-mantine-color-scheme=`);
const output = [
  "/* Generated from @mantine/core. Run node scripts/generate-runtime-mantine-css.mjs to refresh. */",
  ...sections,
  variables.trim(),
].join("\n\n");
await writeFile(new URL("../src/pages/runtime/ui/mantine-vendor.css", import.meta.url), `${output}\n`);
