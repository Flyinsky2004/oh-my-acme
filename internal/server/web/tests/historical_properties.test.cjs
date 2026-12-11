const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

// This file backfills property coverage for the historical CSS-sync fix
// (f9e9bf1). The ledger that maps it back to the commit, production files and
// earlier checks is docs/historical-bug-properties.md.
//
// Rationale: Tailwind scans templates and emits one selector per used class.
// If a template gains/removes a class and static/app.css is not regenerated,
// the committed artifact silently keeps or misses a rule. The authoritative
// oracle is `make web-css-check` (requires the Node dev dependencies); this
// test is the dependency-free invariant for the classes that the historical
// fix actually involved. It deliberately does not scan every template: other
// templates may add semantic hooks (or JS-only class names) that are not
// styled, and a full scan would turn those legitimate changes into false
// failures.

const staticDir = path.join(__dirname, "../static");
const templatesDir = path.join(__dirname, "../templates");
const compiledCSS = fs.readFileSync(path.join(staticDir, "app.css"), "utf8");

// Classes added to agents.html by 4d1ebc9 that f9e9bf1 had to sync into the
// generated stylesheet. Each is a styled class (present in styles/app.css or
// generated from Tailwind utilities), not a selector-only hook.
const historicalStyledClasses = ["checkbox-field", "field-full", "hint"];

// f9e9bf1 removed the stale Tailwind `.fixed` utility after the agents template
// stopped using it. It must stay out of the generated artifact while no
// template uses the class; this is the "stale rule removed" half of the fix.
const historicalStaleSelectors = ["fixed"];

function templateClassTokens(html) {
  const tokens = new Set();
  const classAttribute = /\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let match;
  while ((match = classAttribute.exec(html)) !== null) {
    const value = match[1] !== undefined ? match[1] : match[2];
    for (const token of value.split(/\s+/)) {
      if (!token) continue;
      // Template actions expand to server-side values; their runtime classes
      // are not statically knowable.
      if (token.includes("{{") || token.includes("}}") || token.includes("${")) continue;
      tokens.add(token);
    }
  }
  return tokens;
}

function allTemplateClassTokens() {
  const tokens = new Set();
  for (const name of fs.readdirSync(templatesDir)) {
    if (!name.endsWith(".html")) continue;
    for (const token of templateClassTokens(fs.readFileSync(path.join(templatesDir, name), "utf8"))) {
      tokens.add(token);
    }
  }
  return tokens;
}

// Tailwind escapes every non-identifier character in class selectors, e.g.
// `md:flex` becomes `.md\:flex`. Escape the same way, escape the result for
// RegExp, and require that the class name is not followed by another
// identifier character so `.foo` never matches `.foo-bar` or `.fixed-top`.
function classSelectorPattern(token) {
  const cssEscaped = token.replace(/[^A-Za-z0-9_-]/g, (ch) => "\\" + ch);
  const regexpSafe = cssEscaped.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp("\\." + regexpSafe + "(?![A-Za-z0-9_-])");
}

test("generated CSS carries the styled classes introduced by the agents template fix", () => {
  const agentsHTML = fs.readFileSync(path.join(templatesDir, "agents.html"), "utf8");
  const templateTokens = templateClassTokens(agentsHTML);
  // Follow the template as it evolves: if a historical class is no longer
  // used, stop requiring it; if all are gone, the scoped assertion is stale.
  const expected = historicalStyledClasses.filter((token) => templateTokens.has(token));
  assert.ok(expected.length > 0, "historical styled classes are no longer used; update the scoped list");

  const missing = expected.filter((token) => !classSelectorPattern(token).test(compiledCSS));
  assert.deepEqual(missing, [], "static/app.css is missing classes introduced by the agents template fix; run `make web-css`");
});

test("generated CSS drops the stale utility removed by the historical sync while it stays unused", () => {
  const usedTokens = allTemplateClassTokens();
  for (const token of historicalStaleSelectors) {
    if (usedTokens.has(token)) continue; // legitimate reuse re-enables generation
    assert.equal(
      classSelectorPattern(token).test(compiledCSS),
      false,
      `static/app.css still contains the stale .${token} rule; run \`make web-css\``,
    );
  }
});

test("class selector matching is boundary-aware and finds a known component class", () => {
  assert.equal(classSelectorPattern("hint").test(".hint{color:red}"), true);
  assert.equal(classSelectorPattern("hint").test(".hint-copy{color:red}"), false);
  assert.equal(classSelectorPattern("hint").test(".hint2{color:red}"), false);
  assert.equal(classSelectorPattern("field-full").test(".field-full{display:block}"), true);
  assert.equal(classSelectorPattern("fixed").test(".fixed{position:fixed}"), true);
  assert.equal(classSelectorPattern("fixed").test(".fixed-top{position:fixed}"), false);
  // Positive control: a component class defined in styles/app.css must still
  // be present in the generated artifact.
  assert.equal(classSelectorPattern("glass-panel").test(compiledCSS), true);
});
