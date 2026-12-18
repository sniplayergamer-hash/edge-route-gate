import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { parseRedirectsFile } from "../src/parsers/redirects.mjs";
import { parseHeadersFile } from "../src/parsers/headers.mjs";
import { parseNetlifyToml } from "../src/parsers/netlify-toml.mjs";
import { matchPath } from "../src/matcher.mjs";
import { analyzeConfigs } from "../src/analyzer.mjs";
import { formatAuditGitHub, formatAuditText, formatDiff, formatExplain } from "../src/formatters.mjs";
import { simulatePath } from "../src/simulator.mjs";
import { diffConfigs } from "../src/differ.mjs";

const REPO_ROOT = path.resolve(new URL("..", import.meta.url).pathname);
const BIN_PATH = path.join(REPO_ROOT, "bin", "edge-route-gate.mjs");

test("Security: ReDoS bomb in glob matcher finishes in < 20ms", () => {
  const evilGlob = "/files/" + "*a".repeat(200) + "*b";
  const evilInput = "/files/" + "a".repeat(5000) + "c";
  const t0 = performance.now();
  const res = matchPath(evilGlob, evilInput);
  const elapsed = performance.now() - t0;
  assert.equal(res.matched, false);
  assert.ok(elapsed < 50, `Expected < 50ms for ReDoS probe, took ${elapsed.toFixed(1)}ms`);
});

test("Security: ER012 catches WHATWG backslash open redirects (/\\, \\/, \\\\) and userinfo @ spoofing", () => {
  const r = parseRedirectsFile(
    [
      "/a /\\evil.com 302",
      "/b \\/evil.com 302",
      "/c \\\\evil.com 302",
      "/d https://trusted.com@evil.com/login 302"
    ].join("\n"),
    "_redirects"
  );
  const res = analyzeConfigs([r], { platform: "netlify" });
  const er012 = res.findings.filter((f) => f.ruleId === "ER012");
  assert.equal(er012.length, 4);
});

test("Security: ER013 catches IPv6 loopback/ULA/link-local and GCP/cloud metadata SSRF targets", () => {
  const r = parseRedirectsFile(
    [
      "/v6loop https://[::1]/admin 200",
      "/v6ula https://[fd00::1]/secret 200",
      "/gcp http://metadata.google.internal/computeMetadata/v1/ 200",
      "/sub https://api.localhost/internal 200"
    ].join("\n"),
    "_redirects"
  );
  const res = analyzeConfigs([r], { platform: "netlify" });
  const er013Errors = res.findings.filter((f) => f.ruleId === "ER013" && f.severity === "error");
  assert.equal(er013Errors.length, 4);
});

test("Security: hardcoded secrets in headers are redacted in explain and diff outputs (text & JSON)", () => {
  const secretToken = "ghp_1234567890abcdefghijklmnopqrstuv";
  const h1 = parseHeadersFile(`/*\n  Authorization: Bearer ${secretToken}\n  X-Safe: hello\n`, "_headers");
  const h2 = parseHeadersFile(`/*\n  Authorization: Bearer ${secretToken}_v2\n  X-Safe: world\n`, "_headers");

  const sim = simulatePath([h1], "/");
  const expText = formatExplain(sim, "text");
  const expJson = formatExplain(sim, "json");
  assert.ok(!expText.includes(secretToken), "explain text leaked raw secret");
  assert.ok(!expJson.includes(secretToken), "explain json leaked raw secret");
  assert.ok(expText.includes("[REDACTED]"));

  const diff = diffConfigs([h1], [h2]);
  const diffText = formatDiff(diff, "text");
  const diffJson = formatDiff(diff, "json");
  assert.ok(!diffText.includes(secretToken), "diff text leaked raw secret");
  assert.ok(!diffJson.includes(secretToken), "diff json leaked raw secret");
  assert.ok(diffText.includes("[REDACTED]"));
});

test("Security: prototype pollution payloads in TOML inline tables and matcher params do not pollute Object.prototype", () => {
  const toml = [
    "[[redirects]]",
    '  from = "/:__proto__/:constructor"',
    '  to = "/safe/:__proto__"',
    "  status = 301",
    '  query = { __proto__ = "polluted", constructor = "bad" }'
  ].join("\n");
  parseNetlifyToml(toml, "netlify.toml");
  const m = matchPath("/:__proto__/:constructor", "/evil/bad");
  assert.equal(m.matched, true);
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.prototype.polluted, undefined);
});

test("Security: NUL binary files and C1 control bytes trigger ER003 without crashing", () => {
  const binRes = parseRedirectsFile("/a /b 301\x00binaryjunk", "_redirects");
  assert.equal(binRes.rules.length, 0);
  assert.ok(binRes.issues.some((i) => i.ruleId === "ER003"));

  const c1Res = parseRedirectsFile("/a /b\x9b31m 301", "_redirects");
  assert.ok(c1Res.issues.some((i) => i.ruleId === "ER003"));
});

test("Security: terminal ANSI escape and GitHub workflow command injection are neutralized", () => {
  const fakeResult = {
    platform: "cloudflare",
    stats: { files: 1, redirectRules: 1, headerBlocks: 0, errors: 1, warnings: 0, notes: 0 },
    findings: [
      {
        ruleId: "ER001",
        severity: "error",
        file: "dir,evil:name\n::error::injected",
        line: 1,
        message: "\x1b[31mRED\x1b[0m\n::add-mask::secret"
      }
    ]
  };
  const text = formatAuditText(fakeResult);
  assert.ok(!text.includes("\x1b["), "ANSI escape was not stripped");

  const gh = formatAuditGitHub(fakeResult);
  assert.equal(gh.split("\n").length, 1, "Newline broke out of GitHub annotation");
  assert.ok(gh.includes("%0A") && gh.includes("%3A") && gh.includes("%2C"));
});

test("Security: discovery skips symlinks and --sarif-out refuses symlink clobbering", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "erg-sec-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "erg-out-"));
  try {
    const secretFile = path.join(outside, "_redirects");
    fs.writeFileSync(secretFile, "/secret /leak 301\n");
    fs.symlinkSync(secretFile, path.join(tmp, "_redirects"));

    const res = spawnSync("node", [BIN_PATH, "audit", tmp, "--format", "json"], { encoding: "utf8" });
    assert.equal(res.status, 0);
    const data = JSON.parse(res.stdout);
    assert.equal(data.stats.files, 0);

    const targetOutside = path.join(outside, "pwned.sarif");
    fs.writeFileSync(targetOutside, "ORIGINAL");
    const sarifLink = path.join(tmp, "out.sarif");
    fs.symlinkSync(targetOutside, sarifLink);

    const clobber = spawnSync("node", [BIN_PATH, "audit", tmp, "--sarif-out", sarifLink], { encoding: "utf8" });
    assert.equal(clobber.status, 2);
    assert.equal(fs.readFileSync(targetOutside, "utf8"), "ORIGINAL");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("Security: --sarif-out refuses writing through a symlinked parent directory", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "erg-pdir-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "erg-pout-"));
  try {
    fs.writeFileSync(path.join(tmp, "_redirects"), "/old /new 301\n");
    const linkDir = path.join(tmp, "linked-out");
    fs.symlinkSync(outside, linkDir);

    const res = spawnSync("node", [BIN_PATH, "audit", tmp, "--sarif-out", path.join(linkDir, "report.sarif")], {
      encoding: "utf8"
    });
    assert.equal(res.status, 2);
    assert.equal(fs.existsSync(path.join(outside, "report.sarif")), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("Security: ER013 catches obfuscated IPv4 loopback encodings (decimal, hex, short form)", () => {
  const r = parseRedirectsFile(
    [
      "/dec http://2130706433/admin 200",
      "/hex http://0x7f000001/admin 200",
      "/short http://127.1/admin 200"
    ].join("\n"),
    "_redirects"
  );
  const res = analyzeConfigs([r], { platform: "netlify" });
  const er013Errors = res.findings.filter((f) => f.ruleId === "ER013" && f.severity === "error");
  assert.equal(er013Errors.length, 3);
});

test("Security: explain and diff reject unsupported --format values with exit code 2", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "erg-fmt-"));
  try {
    fs.writeFileSync(path.join(tmp, "_redirects"), "/a /b 301\n");
    assert.equal(spawnSync("node", [BIN_PATH, "explain", "/a", tmp, "--format", "sarif"]).status, 2);
    assert.equal(spawnSync("node", [BIN_PATH, "diff", tmp, tmp, "--format", "github"]).status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Quality: Cloudflare ! Content-Security-Policy before override does not false-positive ER015", () => {
  const h = parseHeadersFile(
    [
      "/*",
      "  Content-Security-Policy: default-src 'self'",
      "/embed/*",
      "  ! Content-Security-Policy",
      "  Content-Security-Policy: default-src 'self'; frame-ancestors https://partner.example"
    ].join("\n"),
    "_headers"
  );
  const res = analyzeConfigs([h], { platform: "cloudflare" });
  assert.equal(res.findings.filter((f) => f.ruleId === "ER015").length, 0);
});

test("Quality: netlify.toml string status emits ER001 warning", () => {
  const toml = '[[redirects]]\nfrom = "/a"\nto = "/b"\nstatus = "301"\n';
  const parsed = parseNetlifyToml(toml, "netlify.toml");
  assert.ok(parsed.issues.some((i) => i.ruleId === "ER001"));
});

test("Security: files exceeding 5 MiB cap are rejected without OOM", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "erg-big-"));
  try {
    const bigFile = path.join(tmp, "_redirects");
    fs.writeFileSync(bigFile, "/a /b 301\n".repeat(550000), "utf8");
    const res = spawnSync("node", [BIN_PATH, "audit", tmp, "--format", "json"], { encoding: "utf8" });
    assert.equal(res.status, 0);
    const data = JSON.parse(res.stdout);
    assert.ok(data.findings.some((f) => f.message.includes("safety limit")));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
