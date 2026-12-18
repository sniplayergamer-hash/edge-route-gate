import test from "node:test";
import assert from "node:assert/strict";
import { parseRedirectsFile } from "../src/parsers/redirects.mjs";
import { parseHeadersFile } from "../src/parsers/headers.mjs";
import { parseVercelJson } from "../src/parsers/vercel-json.mjs";
import { simulatePath } from "../src/simulator.mjs";
import { diffConfigs } from "../src/differ.mjs";

test("simulatePath follows multi-hop chain and computes Cloudflare header merges & removals", () => {
  const r = parseRedirectsFile(
    [
      "/old/:slug /mid/:slug 301",
      "/mid/:slug /blog/:slug 301"
    ].join("\n"),
    "_redirects"
  );
  const h = parseHeadersFile(
    [
      "/*",
      "  X-Frame-Options: DENY",
      "  Cache-Control: public",
      "/blog/*",
      "  ! X-Frame-Options",
      "  Cache-Control: max-age=3600"
    ].join("\n"),
    "_headers"
  );

  const sim = simulatePath([r, h], "/old/merhaba-dunya");
  assert.equal(sim.loopDetected, false);
  assert.equal(sim.hops.length, 2);
  assert.equal(sim.finalPath, "/blog/merhaba-dunya");
  assert.equal(sim.headers.some((x) => x.name === "X-Frame-Options"), false);
  const cc = sim.headers.find((x) => x.name === "Cache-Control");
  assert.equal(cc.value, "public, max-age=3600");
});

test("simulatePath uses last-wins header semantics for vercel.json", () => {
  const vj = parseVercelJson(
    JSON.stringify({
      headers: [
        { source: "/(.*)", headers: [{ key: "Cache-Control", value: "no-cache" }] },
        { source: "/assets/:path*", headers: [{ key: "Cache-Control", value: "public, max-age=31536000" }] }
      ]
    }),
    "vercel.json"
  );
  const sim = simulatePath([vj], "/assets/logo.svg");
  assert.equal(sim.headers.length, 1);
  assert.equal(sim.headers[0].value, "public, max-age=31536000");
});

test("simulatePath detects redirect loop and stops safely", () => {
  const r = parseRedirectsFile("/a /b 301\n/b /a 301\n", "_redirects");
  const sim = simulatePath([r], "/a");
  assert.equal(sim.loopDetected, true);
  assert.equal(sim.hops.length, 2);
});

test("diffConfigs reports removed routes, changed routes, and removed security headers", () => {
  const oldR = parseRedirectsFile("/a /b 301\n/keep /v1 301\n", "_redirects");
  const oldH = parseHeadersFile("/*\n  Strict-Transport-Security: max-age=31536000\n  X-Custom: 1\n", "_headers");
  const newR = parseRedirectsFile("/keep /v2 308\n/added /home 301\n", "_redirects");
  const newH = parseHeadersFile("/*\n  X-Custom: 2\n", "_headers");

  const diff = diffConfigs([oldR, oldH], [newR, newH]);
  assert.equal(diff.hasBreakingChanges, true);
  assert.equal(diff.removedRedirects.length, 1);
  assert.equal(diff.removedRedirects[0].source, "/a");
  assert.equal(diff.changedRedirects.length, 1);
  assert.equal(diff.addedRedirects.length, 1);
  assert.equal(diff.removedSecurityHeaders.length, 1);
  assert.equal(diff.removedSecurityHeaders[0].name, "Strict-Transport-Security");
  assert.equal(diff.changedHeaders.length, 1);
});
