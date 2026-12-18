import test from "node:test";
import assert from "node:assert/strict";
import { parseRedirectsFile } from "../src/parsers/redirects.mjs";
import { parseHeadersFile } from "../src/parsers/headers.mjs";
import { parseNetlifyToml } from "../src/parsers/netlify-toml.mjs";
import { parseVercelJson } from "../src/parsers/vercel-json.mjs";
import { matchPath, applyDestination, patternSubsumes } from "../src/matcher.mjs";

test("parseRedirectsFile handles empty, comments, query params, conditions, and malformed lines", () => {
  const empty = parseRedirectsFile("\n# only comment\n   \n", "_redirects");
  assert.equal(empty.rules.length, 0);
  assert.equal(empty.issues.length, 0);

  const parsed = parseRedirectsFile(
    [
      "/old /new 301",
      "/shop id=:id /products/:id 301!",
      "/us /en-us 302 Country=us",
      "/broken-only-one-token"
    ].join("\n"),
    "_redirects"
  );
  assert.equal(parsed.rules.length, 3);
  assert.equal(parsed.rules[1].force, true);
  assert.equal(parsed.rules[1].queryParams.length, 1);
  assert.equal(parsed.rules[2].conditions[0].key, "Country");
  assert.ok(parsed.issues.some((i) => i.ruleId === "ER001" && i.line === 4));
});

test("parseHeadersFile parses blocks, removal syntax, and rejects orphan indented headers", () => {
  const parsed = parseHeadersFile(
    [
      "  Orphan: value",
      "/*",
      "  X-Frame-Options: DENY",
      "  ! Server",
      "  MalformedNoColon"
    ].join("\n"),
    "_headers"
  );
  assert.equal(parsed.blocks.length, 1);
  assert.equal(parsed.blocks[0].headers.length, 2);
  assert.equal(parsed.blocks[0].headers[1].remove, true);
  assert.equal(parsed.blocks[0].headers[1].name, "Server");
  assert.equal(parsed.issues.filter((i) => i.ruleId === "ER001").length, 2);
});

test("parseNetlifyToml parses redirects, conditions, multi-line strings, and headers.values", () => {
  const toml = [
    "[build]",
    '  publish = "dist"',
    "",
    "[[redirects]]",
    '  from = "/docs/*"',
    '  to = "/guide/:splat"',
    "  status = 301",
    "  force = true",
    "  [redirects.conditions]",
    '    Country = ["TR", "DE"]',
    "",
    "[[headers]]",
    '  for = "/*"',
    "  [headers.values]",
    '    X-Content-Type-Options = "nosniff"',
    '    Content-Security-Policy = """',
    "default-src 'self';",
    "img-src 'self' https:",
    '"""'
  ].join("\n");

  const parsed = parseNetlifyToml(toml, "netlify.toml");
  assert.equal(parsed.issues.length, 0);
  assert.equal(parsed.rules.length, 1);
  assert.equal(parsed.rules[0].force, true);
  assert.equal(parsed.rules[0].conditions[0].value, "TR,DE");
  assert.equal(parsed.blocks.length, 1);
  assert.equal(parsed.blocks[0].headers.length, 2);
  assert.ok(parsed.blocks[0].headers[1].value.includes("default-src 'self'"));
});

test("parseVercelJson parses redirects, rewrites (including Services object), headers, and catches invalid JSON", () => {
  const broken = parseVercelJson("{not valid json", "vercel.json");
  assert.equal(broken.issues.length, 1);
  assert.equal(broken.issues[0].ruleId, "ER001");

  const valid = parseVercelJson(
    JSON.stringify(
      {
        redirects: [{ source: "/legacy/:id", destination: "/items/:id", permanent: true }],
        rewrites: [{ source: "/api/:path*", destination: { service: "backend_api" } }],
        headers: [
          {
            source: "/(.*)",
            headers: [{ key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" }]
          }
        ]
      },
      null,
      2
    ),
    "vercel.json"
  );
  assert.equal(valid.issues.length, 0);
  assert.equal(valid.rules.length, 2);
  assert.equal(valid.rules[0].status, 308);
  assert.equal(valid.rules[1].destination, "service://backend_api");
  assert.equal(valid.blocks.length, 1);
});

test("matcher handles splats, params, inline globs, Vercel :path*, and subsumption accurately", () => {
  const m1 = matchPath("/blog/:year/:slug", "/blog/2026/hello-world");
  assert.equal(m1.matched, true);
  assert.equal(applyDestination("/posts/:year/:slug", m1.params), "/posts/2026/hello-world");

  const m2 = matchPath("/docs/:path*", "/docs/a/b/c");
  assert.equal(m2.matched, true);
  assert.equal(applyDestination("/help/:path*", m2.params), "/help/a/b/c");

  const m3 = matchPath("/files/*.pdf", "/files/report-2026.pdf");
  assert.equal(m3.matched, true);
  assert.equal(matchPath("/files/*.pdf", "/files/report-2026.png").matched, false);

  assert.equal(patternSubsumes("/*", "/anything/here"), true);
  assert.equal(patternSubsumes("/(.*)", "/anything"), true);
  assert.equal(patternSubsumes("/blog/*", "/blog/2026/post"), true);
  assert.equal(patternSubsumes("/blog/:slug", "/blog/hello"), true);
  assert.equal(patternSubsumes("/blog/:slug", "/blog/a/b"), false);
});
