/**
 * Public programmatic ESM API for edge-route-gate.
 */

import { discoverConfigFiles } from "./discovery.mjs";
import { parseRedirectsFile } from "./parsers/redirects.mjs";
import { parseHeadersFile } from "./parsers/headers.mjs";
import { parseNetlifyToml } from "./parsers/netlify-toml.mjs";
import { parseVercelJson } from "./parsers/vercel-json.mjs";
import { analyzeConfigs } from "./analyzer.mjs";
import { simulatePath } from "./simulator.mjs";
import { diffConfigs } from "./differ.mjs";
import { RULES } from "./rules-meta.mjs";

/**
 * Parse raw configuration text given its format kind.
 * @param {"redirects"|"headers"|"netlify-toml"|"vercel-json"} kind
 * @param {string} content
 * @param {string} displayPath
 * @returns {object}
 */
export function parseConfigText(kind, content, displayPath) {
  if (kind === "redirects") return parseRedirectsFile(content, displayPath);
  if (kind === "headers") return parseHeadersFile(content, displayPath);
  if (kind === "netlify-toml") return parseNetlifyToml(content, displayPath);
  if (kind === "vercel-json") return parseVercelJson(content, displayPath);
  throw new Error(`Unsupported config kind: ${kind}`);
}

/**
 * Discover and parse all edge routing/header files under a file or directory target.
 * @param {string} targetPath
 * @returns {{ rootDir: string, parsedFiles: Array<object>, discoveryWarnings: Array<object> }}
 */
export function loadTarget(targetPath) {
  const { rootDir, files, warnings } = discoverConfigFiles(targetPath);
  const parsedFiles = files.map((f) => parseConfigText(f.kind, f.content, f.displayPath));
  if (warnings.length > 0 && parsedFiles.length > 0) {
    parsedFiles[0].issues.push(...warnings);
  }
  return { rootDir, parsedFiles, discoveryWarnings: warnings };
}

/**
 * Audit a file or directory for edge routing and header issues.
 * @param {string} targetPath
 * @param {{ platform?: "auto"|"cloudflare"|"netlify"|"vercel", ignore?: string[] }} [options]
 */
export function auditTarget(targetPath, options = {}) {
  const { parsedFiles, discoveryWarnings } = loadTarget(targetPath);
  const result = analyzeConfigs(parsedFiles, options);
  if (parsedFiles.length === 0 && discoveryWarnings.length > 0) {
    result.findings.push(...discoveryWarnings);
  }
  return result;
}

/**
 * Simulate how a concrete URL path resolves through redirects/rewrites and headers.
 * @param {string} targetPath
 * @param {string} requestPath
 */
export function explainTarget(targetPath, requestPath) {
  const { parsedFiles } = loadTarget(targetPath);
  return simulatePath(parsedFiles, requestPath);
}

/**
 * Compare two config files or directories for breaking route/header changes.
 * @param {string} oldTarget
 * @param {string} newTarget
 */
export function diffTargets(oldTarget, newTarget) {
  const oldLoaded = loadTarget(oldTarget);
  const newLoaded = loadTarget(newTarget);
  return diffConfigs(oldLoaded.parsedFiles, newLoaded.parsedFiles);
}

export {
  analyzeConfigs,
  simulatePath,
  diffConfigs,
  discoverConfigFiles,
  parseRedirectsFile,
  parseHeadersFile,
  parseNetlifyToml,
  parseVercelJson,
  RULES
};
