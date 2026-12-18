import test from "node:test";
import assert from "node:assert/strict";
import { parseRedirectsFile } from "../src/parsers/redirects.mjs";
import { parseHeadersFile } from "../src/parsers/headers.mjs";
import { parseVercelJson } from "../src/parsers/vercel-json.mjs";
import { analyzeConfigs } from "../src/analyzer.mjs";

function ruleIds(res) {
  return new Set(res.findings.map((f) => f.ruleId));
}

test("clean production Cloudflare Pages config passes with 0 findings", () => {
  const r = parseRedirectsFile(
    [
      "/old-about /about 301",
      "/docs/* /guide/:splat 301"
    ].join("\n"),
    "_redirects"
  );
  const h = parseHeadersFile(
    [
      "/*",
      "  Strict-Transport-Security: max-age=31536000; includeSubDomains",
      "  X-Content-Type-Options: nosniff",
      "  X-Frame-Options: DENY",
      "  Referrer-Policy: strict-origin-when-cross-origin",
      "  Content-Security-Policy: default-src 'self'"
    ].join("\n"),
    "_headers"
  );
  const res = analyzeConfigs([r, h], { platform: "cloudflare" });
  assert.equal(res.findings.length, 0);
});

test("detects ER002, ER003 (BOM + BiDi), ER004 (fragment), ER005 (undefined placeholder), ER011 (multi-splat)", () => {
  const raw = "\uFEFF" + [
    "/bad-status /dest 418",
    "/trojan\u202E /dest 301",
    "/page#section /new 301",
    "/blog /posts/:splat 301",
    "/a/*/b/* /c/:splat 301"
  ].join("\n");
  const r = parseRedirectsFile(raw, "_redirects");
  const ids = ruleIds(analyzeConfigs([r], { platform: "cloudflare" }));
  for (const id of ["ER002", "ER003", "ER004", "ER005", "ER011"]) {
    assert.ok(ids.has(id), `Expected ${id}`);
  }
});

test("detects ER006 (self & multi-hop loop), ER007 (chain), ER008 (shadowed), ER009 (duplicate), ER010 (SPA order)", () => {
  const r = parseRedirectsFile(
    [
      "/self /self 301",
      "/c1 /c2 301",
      "/c2 /c1 301",
      "/step1 /step2 301",
      "/step2 /step3 301",
      "/dup /x 301",
      "/dup /y 301",
      "/blog/* /posts/:splat 301",
      "/blog/specific /specific 301",
      "/* /index.html 200",
      "/contact /support 301"
    ].join("\n"),
    "_redirects"
  );
  const ids = ruleIds(analyzeConfigs([r], { platform: "cloudflare" }));
  for (const id of ["ER006", "ER007", "ER008", "ER009", "ER010"]) {
    assert.ok(ids.has(id), `Expected ${id}`);
  }
});

test("detects ER012 (open redirect variants) and ER013 (http & SSRF metadata IP)", () => {
  const r = parseRedirectsFile(
    [
      "/proto //evil.example/phish 302",
      "/host/:h https://:h/path 302",
      "/legacy/* /:splat 301",
      "/js javascript:alert(1) 302",
      "/plain http://example.com/old 301",
      "/meta http://169.254.169.254/latest/meta-data/ 200"
    ].join("\n"),
    "_redirects"
  );
  const res = analyzeConfigs([r], { platform: "netlify" });
  const er012 = res.findings.filter((f) => f.ruleId === "ER012");
  const er013 = res.findings.filter((f) => f.ruleId === "ER013");
  assert.equal(er012.length, 4);
  assert.ok(er013.length >= 2);
});

test("detects ER014–ER019 header security & semantic rules", () => {
  const h = parseHeadersFile(
    [
      "/*",
      "  Access-Control-Allow-Origin: *",
      "  Access-Control-Allow-Credentials: true",
      "  Content-Security-Policy: script-src 'unsafe-eval' *",
      "  X-Robots-Tag: noindex",
      "  Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890",
      "  Strict-Transport-Security: max-age=120",
      "  X-Frame-Options: ALLOWALL",
      "  Referrer-Policy: unsafe-url",
      "  ! NonExistent-Header",
      "/app/*",
      "  Content-Security-Policy: default-src 'self'"
    ].join("\n"),
    "_headers"
  );
  const ids = ruleIds(analyzeConfigs([h], { platform: "cloudflare" }));
  for (const id of ["ER014", "ER015", "ER016", "ER017", "ER018", "ER019"]) {
    assert.ok(ids.has(id), `Expected ${id}`);
  }
});

test("detects ER020, ER021, ER022, ER023, ER024 platform limits & cross-file rules", () => {
  const cfLines = [];
  for (let i = 0; i < 101; i += 1) {
    cfLines.push(`/d${i}/* /t${i}/:splat 301`);
  }
  cfLines.push(`/long /${"a".repeat(1005)} 301`);
  cfLines.push(`/cf-cond /target 301! Country=us`);
  cfLines.push(`/same-path /elsewhere 301`);

  const r = parseRedirectsFile(cfLines.join("\n"), "_redirects");
  const h = parseHeadersFile(
    [
      "/same-path",
      `  X-Huge: ${"x".repeat(2010)}`
    ].join("\n"),
    "_headers"
  );
  const cfIds = ruleIds(analyzeConfigs([r, h], { platform: "cloudflare" }));
  for (const id of ["ER020", "ER021", "ER023", "ER024"]) {
    assert.ok(cfIds.has(id), `Expected ${id}`);
  }

  const vj = parseVercelJson(
    JSON.stringify({
      routes: [{ src: "/a", dest: "/b" }],
      redirects: [{ source: "/c", destination: "/d", permanent: true }]
    }),
    "vercel.json"
  );
  const vIds = ruleIds(analyzeConfigs([vj], { platform: "vercel" }));
  assert.ok(vIds.has("ER022"));
});

test("--ignore suppresses known rule IDs and reports unknown rule IDs", () => {
  const r = parseRedirectsFile("/a /b 301\n/b /c 301\n", "_redirects");
  const res = analyzeConfigs([r], { platform: "cloudflare", ignore: ["ER007", "ER999"] });
  assert.equal(res.findings.length, 0);
  assert.deepEqual(res.unknownIgnores, ["ER999"]);
});
