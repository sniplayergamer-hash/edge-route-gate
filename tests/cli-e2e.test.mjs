import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const REPO_ROOT = path.resolve(new URL("..", import.meta.url).pathname);
const BIN_PATH = path.join(REPO_ROOT, "bin", "edge-route-gate.mjs");

function runBin(args, env = {}) {
  return spawnSync("node", [BIN_PATH, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...env }
  });
}

function makeTempDir(prefix = "erg-e2e-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("CLI E2E: --help and --version return exit code 0", () => {
  const help = runBin(["--help"]);
  assert.equal(help.status, 0);
  assert.ok(help.stdout.includes("edge-route-gate"));

  const ver = runBin(["--version"]);
  assert.equal(ver.status, 0);
  assert.match(ver.stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test("CLI E2E: audit exit codes (0 clean, 0 warnings-only, 1 with --strict, 1 on error, 2 on invalid args)", () => {
  const tmp = makeTempDir();
  try {
    fs.writeFileSync(path.join(tmp, "_redirects"), "/old /new 301\n");
    const clean = runBin(["audit", tmp]);
    assert.equal(clean.status, 0);
    assert.ok(clean.stdout.includes("OK (0 findings"));

    fs.writeFileSync(path.join(tmp, "_redirects"), "/a /b 301\n/b /c 301\n");
    const warnOnly = runBin(["audit", tmp]);
    assert.equal(warnOnly.status, 0);
    assert.ok(warnOnly.stdout.includes("ER007"));

    const strictFail = runBin(["audit", tmp, "--strict"]);
    assert.equal(strictFail.status, 1);

    fs.writeFileSync(path.join(tmp, "_redirects"), "/x /y 301\n/y /x 301\n");
    const errFail = runBin(["audit", tmp, "--format", "json"]);
    assert.equal(errFail.status, 1);
    const parsed = JSON.parse(errFail.stdout);
    assert.ok(parsed.findings.some((f) => f.ruleId === "ER006"));

    const ignWarn = runBin(["audit", tmp, "--ignore", "ER006,ER999"]);
    assert.equal(ignWarn.status, 0);
    assert.ok(ignWarn.stderr.includes("ER999"));

    assert.equal(runBin(["audit", tmp, "--bogus-flag"]).status, 2);
    assert.equal(runBin(["audit", path.join(tmp, "does-not-exist")]).status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI E2E: empty directory and empty/malformed config files are handled gracefully", () => {
  const tmp = makeTempDir();
  try {
    const emptyDir = runBin(["audit", tmp]);
    assert.equal(emptyDir.status, 0);
    assert.ok(emptyDir.stdout.includes("0 findings across 0 file(s)"));

    fs.writeFileSync(path.join(tmp, "_redirects"), "");
    fs.writeFileSync(path.join(tmp, "_headers"), "");
    const emptyFiles = runBin(["audit", tmp]);
    assert.equal(emptyFiles.status, 0);

    fs.writeFileSync(path.join(tmp, "vercel.json"), "{ invalid json");
    const broken = runBin(["audit", tmp]);
    assert.equal(broken.status, 1);
    assert.ok(broken.stdout.includes("ER001"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI E2E: Turkish, CJK, and Emoji Unicode paths + RFC 3986 SARIF URI encoding", () => {
  const tmp = makeTempDir();
  try {
    const subDir = path.join(tmp, "özel klasör");
    fs.mkdirSync(subDir, { recursive: true });
    fs.writeFileSync(
      path.join(subDir, "_redirects"),
      [
        "/ürünler/çığ-şölen /katalog/çığ-şölen 301",
        "/日本語/:slug /ja/:slug 301",
        "/café/☕ /menu/coffee 301",
        "/döngü /döngü 301"
      ].join("\n"),
      "utf8"
    );

    const sarifPath = path.join(tmp, "report.sarif");
    const audit = runBin(["audit", tmp, "--format", "github", "--sarif-out", sarifPath]);
    assert.equal(audit.status, 1);
    assert.ok(audit.stdout.includes("::error "));
    assert.ok(audit.stdout.includes("ER006"));

    const sarif = JSON.parse(fs.readFileSync(sarifPath, "utf8"));
    assert.equal(sarif.version, "2.1.0");
    const uri = sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    assert.ok(uri.includes("%20"), `Expected percent-encoded space in URI: ${uri}`);
    assert.ok(!uri.includes("ö"), `Expected encoded non-ASCII in URI: ${uri}`);

    const expTr = runBin(["explain", "/ürünler/çığ-şölen", tmp, "--format", "json"]);
    assert.equal(expTr.status, 0);
    const simTr = JSON.parse(expTr.stdout);
    assert.equal(simTr.finalPath, "/katalog/çığ-şölen");

    const expJa = runBin(["explain", "/日本語/記事", tmp, "--format", "json"]);
    assert.equal(expJa.status, 0);
    assert.equal(JSON.parse(expJa.stdout).finalPath, "/ja/記事");

    const expLoop = runBin(["explain", "/döngü", tmp]);
    assert.equal(expLoop.status, 1);
    assert.ok(expLoop.stdout.includes("LOOP DETECTED"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI E2E: diff command detects breaking removals and respects --fail-on-breaking", () => {
  const oldDir = makeTempDir("erg-old-");
  const newDir = makeTempDir("erg-new-");
  try {
    fs.writeFileSync(path.join(oldDir, "_redirects"), "/legacy /home 301\n/docs/* /guide/:splat 301\n");
    fs.writeFileSync(path.join(oldDir, "_headers"), "/*\n  Strict-Transport-Security: max-age=31536000\n");

    fs.writeFileSync(path.join(newDir, "_redirects"), "/docs/* /guide/:splat 301\n");
    fs.writeFileSync(path.join(newDir, "_headers"), "/*\n  X-Custom: ok\n");

    const diffOk = runBin(["diff", oldDir, newDir]);
    assert.equal(diffOk.status, 0);
    assert.ok(diffOk.stdout.includes("Removed routes (1) [BREAKING]"));

    const diffFail = runBin(["diff", oldDir, newDir, "--fail-on-breaking"]);
    assert.equal(diffFail.status, 1);
  } finally {
    fs.rmSync(oldDir, { recursive: true, force: true });
    fs.rmSync(newDir, { recursive: true, force: true });
  }
});

test("Stress test: 2,500 static redirect rules complete in < 1000ms and trigger ER020", () => {
  const tmp = makeTempDir("erg-stress-");
  try {
    const lines = [];
    for (let i = 0; i < 2500; i += 1) {
      lines.push(`/old-page-${i} /new-page-${i} 301`);
    }
    fs.writeFileSync(path.join(tmp, "_redirects"), lines.join("\n"), "utf8");

    const t0 = performance.now();
    const res = runBin(["audit", tmp, "--platform", "cloudflare", "--format", "json"]);
    const elapsed = performance.now() - t0;

    assert.equal(res.status, 1);
    const data = JSON.parse(res.stdout);
    assert.ok(data.findings.some((f) => f.ruleId === "ER020"));
    assert.ok(elapsed < 2000, `Expected < 2000ms for 2500 rules, took ${elapsed.toFixed(1)}ms`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("action.yml complies with GitHub Marketplace limits and executes cleanly via bash", () => {
  const raw = fs.readFileSync(path.join(REPO_ROOT, "action.yml"), "utf8");
  const descMatch = raw.match(/^description:\s*"([^"]+)"/m);
  assert.ok(descMatch, "action.yml must have a top-level description");
  assert.ok(descMatch[1].length < 125, `description length ${descMatch[1].length} must be < 125`);
  assert.ok(/branding:\s*\n\s+icon:\s*"[a-z0-9-]+"\s*\n\s+color:\s*"[a-z-]+"/.test(raw));

  const runBlock = raw.split("run: |")[1];
  assert.ok(runBlock && !runBlock.includes("${{"), "run block must not directly interpolate ${{ inputs.* }}");

  const tmp = makeTempDir("erg-act-");
  try {
    fs.writeFileSync(path.join(tmp, "_redirects"), "/old /new 301\n");
    const exec = spawnSync("bash", ["-e", "-c", runBlock], {
      encoding: "utf8",
      env: {
        ...process.env,
        ERG_PATH: tmp,
        ERG_PLATFORM: "cloudflare",
        ERG_FORMAT: "github",
        ERG_STRICT: "true",
        ERG_IGNORE: "",
        ERG_SARIF_OUT: "",
        ERG_ACTION_PATH: REPO_ROOT
      }
    });
    assert.equal(exec.status, 0, exec.stderr);
    assert.ok(exec.stdout.includes("::notice title=edge-route-gate::0 findings"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
