/**
 * Command-line interface for edge-route-gate.
 * Commands:
 *   edge-route-gate audit [path] [--platform auto|cloudflare|netlify|vercel]
 *                                [--format text|json|sarif|github]
 *                                [--strict] [--ignore ER007,ER024] [--sarif-out <file>]
 *   edge-route-gate explain <url-path> [target] [--format text|json]
 *   edge-route-gate diff <old-path> <new-path> [--format text|json] [--fail-on-breaking]
 *
 * Exit codes:
 *   0 = clean (or warnings-only without --strict)
 *   1 = findings triggered gate (errors, warnings under --strict, loop in explain, or breaking diff)
 *   2 = CLI usage or runtime I/O error
 */

import fs from "node:fs";
import path from "node:path";
import { auditTarget, explainTarget, diffTargets } from "./index.mjs";
import {
  TOOL_VERSION,
  formatAuditGitHub,
  formatAuditJson,
  formatAuditSarif,
  formatAuditText,
  formatDiff,
  formatExplain
} from "./formatters.mjs";

const VALID_PLATFORMS = new Set(["auto", "cloudflare", "netlify", "vercel"]);
const VALID_FORMATS = new Set(["text", "json", "sarif", "github"]);

function printHelp() {
  return [
    `edge-route-gate v${TOOL_VERSION}`,
    "Offline auditor, route simulator, and diff gate for Cloudflare Pages, Netlify, and Vercel.",
    "",
    "Usage:",
    "  edge-route-gate audit [path] [options]",
    "  edge-route-gate explain <url-path> [target] [--format text|json]",
    "  edge-route-gate diff <old-target> <new-target> [--format text|json] [--fail-on-breaking]",
    "",
    "Audit options:",
    "  --platform <name>    auto | cloudflare | netlify | vercel (default: auto)",
    "  --format <fmt>       text | json | sarif | github (default: text)",
    "  --strict             Fail with exit code 1 on warnings as well as errors",
    "  --ignore <ids>       Comma-separated rule IDs to ignore (e.g. ER007,ER024)",
    "  --sarif-out <file>   Also write SARIF 2.1.0 report to a file (refuses symlinks)",
    "  -v, --version        Print version and exit",
    "  -h, --help           Show this help message"
  ].join("\n");
}

/**
 * Safely write a SARIF file without clobbering symlinks (checks target AND existing parent dirs).
 * @param {string} outPath
 * @param {string} content
 */
function safeWriteSarif(outPath, content) {
  const abs = path.resolve(outPath);

  let probe = abs;
  const checked = new Set();
  while (probe && !checked.has(probe)) {
    checked.add(probe);
    if (fs.existsSync(probe)) {
      const lst = fs.lstatSync(probe);
      if (lst.isSymbolicLink()) {
        if (probe === abs || probe === path.dirname(abs)) {
          throw new Error(`Refusing to write SARIF output through symbolic link: ${outPath}`);
        }
      }
      if (probe === abs && lst.isDirectory()) {
        throw new Error(`SARIF output path is a directory: ${outPath}`);
      }
    }
    const up = path.dirname(probe);
    if (up === probe) break;
    probe = up;
  }

  const parent = path.dirname(abs);
  fs.mkdirSync(parent, { recursive: true });
  fs.writeFileSync(abs, content, "utf8");
}

/**
 * Run CLI with explicit argv and output streams.
 *
 * @param {string[]} argv
 * @param {{ stdout?: (s: string) => void, stderr?: (s: string) => void }} [io]
 * @returns {number} exit code (0, 1, or 2)
 */
export function runCli(argv, io = {}) {
  const out = io.stdout || ((s) => process.stdout.write(s + "\n"));
  const err = io.stderr || ((s) => process.stderr.write(s + "\n"));

  if (!argv || argv.length === 0 || argv.includes("-h") || argv.includes("--help")) {
    out(printHelp());
    return 0;
  }
  if (argv.includes("-v") || argv.includes("--version")) {
    out(TOOL_VERSION);
    return 0;
  }

  let command = argv[0];
  let rest = argv.slice(1);

  if (command !== "audit" && command !== "explain" && command !== "diff") {
    command = "audit";
    rest = argv;
  }

  const positionals = [];
  const opts = {
    platform: "auto",
    format: "text",
    strict: false,
    ignore: [],
    sarifOut: null,
    failOnBreaking: false
  };

  let i = 0;
  while (i < rest.length) {
    const arg = rest[i];
    if (arg === "--") {
      positionals.push(...rest.slice(i + 1));
      break;
    }
    if (arg === "--platform" || arg === "-p") {
      const val = rest[i + 1];
      if (!val || !VALID_PLATFORMS.has(val)) {
        err(`Invalid --platform "${val || ""}". Expected: auto, cloudflare, netlify, or vercel.`);
        return 2;
      }
      opts.platform = val;
      i += 2;
      continue;
    }
    if (arg === "--format" || arg === "-f") {
      const val = rest[i + 1];
      if (!val || !VALID_FORMATS.has(val)) {
        err(`Invalid --format "${val || ""}". Expected: text, json, sarif, or github.`);
        return 2;
      }
      opts.format = val;
      i += 2;
      continue;
    }
    if (arg === "--strict") {
      opts.strict = true;
      i += 1;
      continue;
    }
    if (arg === "--fail-on-breaking") {
      opts.failOnBreaking = true;
      i += 1;
      continue;
    }
    if (arg === "--ignore") {
      const val = rest[i + 1];
      if (!val) {
        err("Missing value for --ignore (expected comma-separated rule IDs like ER007,ER024).");
        return 2;
      }
      opts.ignore.push(...val.split(",").map((s) => s.trim()).filter(Boolean));
      i += 2;
      continue;
    }
    if (arg === "--sarif-out") {
      const val = rest[i + 1];
      if (!val) {
        err("Missing file path for --sarif-out.");
        return 2;
      }
      opts.sarifOut = val;
      i += 2;
      continue;
    }
    if (arg.startsWith("-")) {
      err(`Unknown option: ${arg}`);
      return 2;
    }
    positionals.push(arg);
    i += 1;
  }

  try {
    if (command === "audit") {
      const target = positionals[0] || ".";
      const result = auditTarget(target, { platform: opts.platform, ignore: opts.ignore });

      if (result.unknownIgnores.length > 0) {
        err(`Warning: unknown rule ID(s) in --ignore: ${result.unknownIgnores.join(", ")}`);
      }

      if (opts.sarifOut) {
        safeWriteSarif(opts.sarifOut, formatAuditSarif(result));
      }

      if (opts.format === "json") out(formatAuditJson(result));
      else if (opts.format === "sarif") out(formatAuditSarif(result));
      else if (opts.format === "github") out(formatAuditGitHub(result));
      else out(formatAuditText(result));

      const hasErrors = result.stats.errors > 0;
      const hasWarnings = result.stats.warnings > 0;
      if (hasErrors || (opts.strict && hasWarnings)) {
        return 1;
      }
      return 0;
    }

    if (command === "explain") {
      if (opts.format !== "text" && opts.format !== "json") {
        err(`Invalid --format "${opts.format}" for explain. Expected: text or json.`);
        return 2;
      }
      const reqPath = positionals[0];
      if (!reqPath) {
        err("Usage: edge-route-gate explain <url-path> [target]");
        return 2;
      }
      const target = positionals[1] || ".";
      const sim = explainTarget(target, reqPath);
      out(formatExplain(sim, opts.format));
      return sim.loopDetected ? 1 : 0;
    }

    if (command === "diff") {
      if (opts.format !== "text" && opts.format !== "json") {
        err(`Invalid --format "${opts.format}" for diff. Expected: text or json.`);
        return 2;
      }
      const oldTarget = positionals[0];
      const newTarget = positionals[1];
      if (!oldTarget || !newTarget) {
        err("Usage: edge-route-gate diff <old-target> <new-target>");
        return 2;
      }
      const diff = diffTargets(oldTarget, newTarget);
      out(formatDiff(diff, opts.format));
      return opts.failOnBreaking && diff.hasBreakingChanges ? 1 : 0;
    }
  } catch (e) {
    err(`Error: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }

  return 2;
}
