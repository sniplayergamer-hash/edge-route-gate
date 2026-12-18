/**
 * Output formatters for edge-route-gate:
 * - text (human-readable with terminal control-char neutralization)
 * - json (machine-readable structured report)
 * - sarif (SARIF 2.1.0 for GitHub Code Scanning, RFC 3986 percent-encoded URIs)
 * - github (GitHub Actions workflow annotations with strict escaping)
 * - explain & diff formatters (with automatic secret header redaction)
 */

import { RULES } from "./rules-meta.mjs";
import { redactHeaderValue } from "./redact.mjs";

export const TOOL_VERSION = "0.1.0";

/**
 * Strip ANSI escape sequences and C0/C1 control characters from untrusted strings
 * before printing to terminals.
 * @param {string} str
 * @returns {string}
 */
export function sanitizeTerminalText(str) {
  return String(str)
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/[\x00-\x08\x0B-\x1F\x7F-\x9F]/g, " ");
}

/**
 * Escape GitHub Actions workflow command data/property values.
 * @param {string} val
 * @param {boolean} isProperty
 * @returns {string}
 */
function escapeGitHubCommand(val, isProperty = false) {
  let out = String(val)
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
  if (isProperty) {
    out = out.replace(/:/g, "%3A").replace(/,/g, "%2C");
  }
  return out;
}

/**
 * RFC 3986 percent-encode relative POSIX path segments for SARIF artifactLocation.uri.
 * @param {string} filePath
 * @returns {string}
 */
export function toSarifUri(filePath) {
  const posix = String(filePath).replace(/\\/g, "/");
  return posix
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

/**
 * Format audit result as human-readable text.
 * @param {object} result
 * @returns {string}
 */
export function formatAuditText(result) {
  const lines = [];
  const { platform, findings, stats } = result;

  if (findings.length === 0) {
    lines.push(
      `OK (0 findings across ${stats.files} file(s), ${stats.redirectRules} route rule(s), ${stats.headerBlocks} header block(s); platform=${platform})`
    );
    return lines.join("\n");
  }

  for (const f of findings) {
    const sev = f.severity.toUpperCase().padEnd(7, " ");
    lines.push(
      `${sanitizeTerminalText(f.file)}:${f.line} [${f.ruleId}] ${sev} ${sanitizeTerminalText(f.message)}`
    );
  }

  lines.push("");
  lines.push(
    `Summary: ${stats.errors} error(s), ${stats.warnings} warning(s), ${stats.notes} note(s) across ${stats.files} file(s) (platform=${platform})`
  );
  return lines.join("\n");
}

/**
 * Format audit result as JSON.
 * @param {object} result
 * @returns {string}
 */
export function formatAuditJson(result) {
  return JSON.stringify(
    {
      tool: "edge-route-gate",
      version: TOOL_VERSION,
      platform: result.platform,
      stats: result.stats,
      findings: result.findings
    },
    null,
    2
  );
}

/**
 * Format audit result as SARIF 2.1.0 for GitHub Code Scanning.
 * @param {object} result
 * @returns {string}
 */
export function formatAuditSarif(result) {
  const ruleDescriptors = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.shortDescription },
    defaultConfiguration: {
      level: r.defaultSeverity === "error" ? "error" : r.defaultSeverity === "warning" ? "warning" : "note"
    }
  }));

  const sarifResults = result.findings.map((f) => ({
    ruleId: f.ruleId,
    level: f.severity === "error" ? "error" : f.severity === "warning" ? "warning" : "note",
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: toSarifUri(f.file)
          },
          region: {
            startLine: Math.max(1, Number(f.line) || 1)
          }
        }
      }
    ]
  }));

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "edge-route-gate",
            version: TOOL_VERSION,
            informationUri: "https://github.com/sniplayergamer-hash/edge-route-gate",
            rules: ruleDescriptors
          }
        },
        results: sarifResults
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}

/**
 * Format audit result as GitHub Actions workflow annotations.
 * @param {object} result
 * @returns {string}
 */
export function formatAuditGitHub(result) {
  if (result.findings.length === 0) {
    return `::notice title=edge-route-gate::0 findings across ${result.stats.files} file(s) (platform=${result.platform})`;
  }
  const lines = [];
  for (const f of result.findings) {
    const level = f.severity === "error" ? "error" : f.severity === "warning" ? "warning" : "notice";
    const fileProp = escapeGitHubCommand(f.file, true);
    const lineProp = Math.max(1, Number(f.line) || 1);
    const titleProp = escapeGitHubCommand(`edge-route-gate ${f.ruleId}`, true);
    const msg = escapeGitHubCommand(f.message, false);
    lines.push(`::${level} file=${fileProp},line=${lineProp},title=${titleProp}::${msg}`);
  }
  return lines.join("\n");
}

/**
 * Format `explain <path>` simulation result with secret redaction.
 * @param {object} sim
 * @param {"text"|"json"} format
 * @returns {string}
 */
export function formatExplain(sim, format = "text") {
  const safeHeaders = sim.headers.map((h) => ({
    ...h,
    value: redactHeaderValue(h.name, h.value)
  }));
  if (format === "json") {
    return JSON.stringify({ ...sim, headers: safeHeaders }, null, 2);
  }
  const lines = [];
  lines.push(`Input path   : ${sanitizeTerminalText(sim.inputPath)}`);
  if (sim.hops.length === 0) {
    lines.push("Matched route: (none — served directly)");
  } else {
    lines.push("Route trace  :");
    for (const hop of sim.hops) {
      const condTag = hop.conditional ? " [conditional]" : "";
      lines.push(
        `  ${hop.step}. ${sanitizeTerminalText(hop.from)} -> ${sanitizeTerminalText(hop.to)} [${hop.status} ${hop.kind}] (${sanitizeTerminalText(hop.file)}:${hop.line}, pattern "${sanitizeTerminalText(hop.sourcePattern)}")${condTag}`
      );
    }
  }
  if (sim.loopDetected) {
    lines.push(`Final result : LOOP DETECTED at ${sanitizeTerminalText(sim.finalPath)}`);
  } else {
    lines.push(`Final path   : ${sanitizeTerminalText(sim.finalPath)} (status ${sim.finalStatus})`);
  }

  if (safeHeaders.length === 0) {
    lines.push("Headers      : (none)");
  } else {
    lines.push("Headers      :");
    for (const h of safeHeaders) {
      lines.push(`  ${sanitizeTerminalText(h.name)}: ${sanitizeTerminalText(h.value)}`);
    }
  }
  return lines.join("\n");
}

/**
 * Format `diff <old> <new>` structural comparison result with secret redaction.
 * @param {object} diff
 * @param {"text"|"json"} format
 * @returns {string}
 */
export function formatDiff(diff, format = "text") {
  const safeDiff = {
    ...diff,
    removedSecurityHeaders: diff.removedSecurityHeaders.map((h) => ({
      ...h,
      value: redactHeaderValue(h.name, h.value)
    })),
    changedHeaders: diff.changedHeaders.map((h) => ({
      ...h,
      oldValue: redactHeaderValue(h.name, h.oldValue),
      newValue: redactHeaderValue(h.name, h.newValue)
    })),
    addedHeaders: diff.addedHeaders.map((h) => ({
      ...h,
      value: redactHeaderValue(h.name, h.value)
    }))
  };

  if (format === "json") {
    return JSON.stringify(safeDiff, null, 2);
  }
  const lines = [];
  if (
    safeDiff.removedRedirects.length === 0 &&
    safeDiff.addedRedirects.length === 0 &&
    safeDiff.changedRedirects.length === 0 &&
    safeDiff.removedSecurityHeaders.length === 0 &&
    safeDiff.changedHeaders.length === 0 &&
    safeDiff.addedHeaders.length === 0
  ) {
    return "No routing or header changes detected.";
  }

  if (safeDiff.removedRedirects.length > 0) {
    lines.push(`Removed routes (${safeDiff.removedRedirects.length}) [BREAKING]:`);
    for (const r of safeDiff.removedRedirects) {
      lines.push(`  - ${sanitizeTerminalText(r.source)} -> ${sanitizeTerminalText(r.destination)} (${r.status})`);
    }
  }
  if (safeDiff.changedRedirects.length > 0) {
    lines.push(`Changed routes (${safeDiff.changedRedirects.length}):`);
    for (const r of safeDiff.changedRedirects) {
      lines.push(
        `  ~ ${sanitizeTerminalText(r.source)}: ${sanitizeTerminalText(r.oldDestination)} (${r.oldStatus}) -> ${sanitizeTerminalText(r.newDestination)} (${r.newStatus})`
      );
    }
  }
  if (safeDiff.addedRedirects.length > 0) {
    lines.push(`Added routes (${safeDiff.addedRedirects.length}):`);
    for (const r of safeDiff.addedRedirects) {
      lines.push(`  + ${sanitizeTerminalText(r.source)} -> ${sanitizeTerminalText(r.destination)} (${r.status})`);
    }
  }
  if (safeDiff.removedSecurityHeaders.length > 0) {
    lines.push(`Removed security headers (${safeDiff.removedSecurityHeaders.length}) [BREAKING]:`);
    for (const h of safeDiff.removedSecurityHeaders) {
      lines.push(`  - [${sanitizeTerminalText(h.source)}] ${sanitizeTerminalText(h.name)}: ${sanitizeTerminalText(h.value)}`);
    }
  }
  if (safeDiff.changedHeaders.length > 0) {
    lines.push(`Changed headers (${safeDiff.changedHeaders.length}):`);
    for (const h of safeDiff.changedHeaders) {
      lines.push(
        `  ~ [${sanitizeTerminalText(h.source)}] ${sanitizeTerminalText(h.name)}: "${sanitizeTerminalText(h.oldValue)}" -> "${sanitizeTerminalText(h.newValue)}"`
      );
    }
  }
  if (safeDiff.addedHeaders.length > 0) {
    lines.push(`Added headers (${safeDiff.addedHeaders.length}):`);
    for (const h of safeDiff.addedHeaders) {
      lines.push(`  + [${sanitizeTerminalText(h.source)}] ${sanitizeTerminalText(h.name)}: ${sanitizeTerminalText(h.value)}`);
    }
  }

  return lines.join("\n");
}
