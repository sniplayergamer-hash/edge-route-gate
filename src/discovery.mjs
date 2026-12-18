/**
 * Symlink-safe, bounded-size configuration file discovery for
 * `_redirects`, `_headers`, `netlify.toml`, and `vercel.json`.
 */

import fs from "node:fs";
import path from "node:path";

export const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB safety cap
const MAX_SCAN_DEPTH = 6;
const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".turbo",
  "coverage",
  "__pycache__",
  ".venv",
  "venv",
  "target"
]);

const KNOWN_FILES = new Map([
  ["_redirects", "redirects"],
  ["_headers", "headers"],
  ["netlify.toml", "netlify-toml"],
  ["vercel.json", "vercel-json"]
]);

/**
 * Classify a filename into a supported config type.
 * @param {string} filePath
 * @returns {"redirects"|"headers"|"netlify-toml"|"vercel-json"|null}
 */
export function detectConfigKind(filePath) {
  const base = path.basename(filePath);
  if (KNOWN_FILES.has(base)) return KNOWN_FILES.get(base);
  if (base.endsWith(".redirects")) return "redirects";
  if (base.endsWith(".headers")) return "headers";
  return null;
}

/**
 * Convert an absolute path to a clean POSIX-style relative display path.
 * @param {string} rootDir
 * @param {string} targetPath
 * @returns {string}
 */
export function toDisplayPath(rootDir, targetPath) {
  const rel = path.relative(rootDir, targetPath);
  if (!rel || rel.startsWith("..")) {
    return path.basename(targetPath);
  }
  return rel.split(path.sep).join("/");
}

/**
 * Safely read a UTF-8 config file with symlink and size guards.
 *
 * @param {string} absPath
 * @param {string} rootReal
 * @param {boolean} allowExplicitSymlink
 * @returns {{ content: string|null, error: string|null }}
 */
export function safeReadFile(absPath, rootReal, allowExplicitSymlink = false) {
  let lstat;
  try {
    lstat = fs.lstatSync(absPath);
  } catch (err) {
    return { content: null, error: `Cannot stat file: ${err instanceof Error ? err.message : String(err)}` };
  }

  if (lstat.isSymbolicLink()) {
    if (!allowExplicitSymlink) {
      return { content: null, error: "Skipped symbolic link for safety." };
    }
  }

  let realPath;
  try {
    realPath = fs.realpathSync(absPath);
  } catch (err) {
    return { content: null, error: `Cannot resolve real path: ${err instanceof Error ? err.message : String(err)}` };
  }

  if (!allowExplicitSymlink) {
    const rel = path.relative(rootReal, realPath);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      return { content: null, error: "Refused to read path outside target directory boundary." };
    }
  }

  let stat;
  try {
    stat = fs.statSync(realPath);
  } catch (err) {
    return { content: null, error: `Cannot read file metadata: ${err instanceof Error ? err.message : String(err)}` };
  }

  if (!stat.isFile()) {
    return { content: null, error: "Target is not a regular file." };
  }

  if (stat.size > MAX_FILE_BYTES) {
    return {
      content: null,
      error: `File exceeds ${MAX_FILE_BYTES} byte safety limit (${stat.size} bytes).`
    };
  }

  try {
    const content = fs.readFileSync(realPath, "utf8");
    return { content, error: null };
  } catch (err) {
    return { content: null, error: `Failed to read file: ${err instanceof Error ? err.message : String(err)}` };
  }
}

/**
 * Discover edge routing/header config files under a file or directory target.
 *
 * @param {string} targetPath
 * @returns {{ rootDir: string, files: Array<{ absPath: string, displayPath: string, kind: string, content: string }>, warnings: Array<object> }}
 */
export function discoverConfigFiles(targetPath) {
  const absTarget = path.resolve(targetPath);
  const warnings = [];
  const files = [];

  let targetStat;
  try {
    targetStat = fs.lstatSync(absTarget);
  } catch {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }

  if (targetStat.isFile() || targetStat.isSymbolicLink()) {
    const rootDir = path.dirname(absTarget);
    const rootReal = fs.realpathSync(rootDir);
    const kind = detectConfigKind(absTarget);
    if (!kind) {
      throw new Error(
        `Unsupported file "${path.basename(absTarget)}". Expected _redirects, _headers, netlify.toml, or vercel.json.`
      );
    }
    const { content, error } = safeReadFile(absTarget, rootReal, false);
    if (error) {
      throw new Error(`${path.basename(absTarget)}: ${error}`);
    }
    files.push({
      absPath: absTarget,
      displayPath: path.basename(absTarget),
      kind,
      content
    });
    return { rootDir, files, warnings };
  }

  if (!targetStat.isDirectory()) {
    throw new Error(`Target is neither a file nor a directory: ${targetPath}`);
  }

  const rootReal = fs.realpathSync(absTarget);
  const visitedDirs = new Set([rootReal]);

  function walk(dirPath, depth) {
    if (depth > MAX_SCAN_DEPTH) return;
    let entries;
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch (err) {
      warnings.push({
        ruleId: "ER001",
        severity: "warning",
        file: toDisplayPath(absTarget, dirPath),
        line: 1,
        message: `Could not read directory: ${err instanceof Error ? err.message : String(err)}`
      });
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const fullPath = path.join(dirPath, entry.name);
      if (entry.isSymbolicLink()) {
        continue;
      }
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        let realSub;
        try {
          realSub = fs.realpathSync(fullPath);
        } catch (err) {
          warnings.push({
            ruleId: "ER001",
            severity: "warning",
            file: toDisplayPath(absTarget, fullPath),
            line: 1,
            message: `Could not resolve subdirectory: ${err instanceof Error ? err.message : String(err)}`
          });
          continue;
        }
        if (visitedDirs.has(realSub)) continue;
        visitedDirs.add(realSub);
        walk(fullPath, depth + 1);
        continue;
      }
      if (entry.isFile()) {
        const kind = KNOWN_FILES.get(entry.name);
        if (!kind) continue;
        const displayPath = toDisplayPath(absTarget, fullPath);
        const { content, error } = safeReadFile(fullPath, rootReal, false);
        if (error) {
          warnings.push({
            ruleId: "ER001",
            severity: "warning",
            file: displayPath,
            line: 1,
            message: error
          });
          continue;
        }
        files.push({ absPath: fullPath, displayPath, kind, content });
      }
    }
  }

  walk(absTarget, 0);
  return { rootDir: absTarget, files, warnings };
}
