/**
 * Parser for Cloudflare Pages & Netlify `_headers` plain-text files.
 * Format:
 *   /path/*
 *     Header-Name: value
 *     ! Removed-Header
 */

import { scanRawText, isDynamicPattern } from "./common.mjs";

/**
 * Parse a `_headers` file.
 *
 * @param {string} rawText
 * @param {string} displayPath
 * @returns {{ kind: "headers", file: string, blocks: Array<object>, issues: Array<object> }}
 */
export function parseHeadersFile(rawText, displayPath) {
  const { lines, issues } = scanRawText(rawText, displayPath);
  const blocks = [];
  let currentBlock = null;

  for (const line of lines) {
    if (!line.text || line.text.startsWith("#")) continue;

    const isIndented = /^[ \t]+/.test(line.raw);

    if (!isIndented) {
      const pathPattern = line.text;
      if (/\s/.test(pathPattern)) {
        issues.push({
          ruleId: "ER001",
          severity: "error",
          file: displayPath,
          line: line.number,
          message: `Header path pattern "${pathPattern}" contains whitespace; header lines must be indented.`
        });
      }
      currentBlock = {
        file: displayPath,
        line: line.number,
        format: "_headers",
        source: pathPattern,
        isDynamic: isDynamicPattern(pathPattern),
        headers: []
      };
      blocks.push(currentBlock);
      continue;
    }

    if (!currentBlock) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: line.number,
        message: "Indented header line appears before any path pattern."
      });
      continue;
    }

    const trimmed = line.text;
    if (trimmed.startsWith("!")) {
      const removedName = trimmed.slice(1).trim();
      if (!removedName || /[:\s]/.test(removedName)) {
        issues.push({
          ruleId: "ER001",
          severity: "error",
          file: displayPath,
          line: line.number,
          message: `Invalid header removal directive "${trimmed}"; expected "! Header-Name".`
        });
        continue;
      }
      currentBlock.headers.push({
        file: displayPath,
        line: line.number,
        rawLine: line.raw,
        lineLength: line.raw.length,
        name: removedName,
        value: "",
        remove: true
      });
      continue;
    }

    const colonIdx = trimmed.indexOf(":");
    if (colonIdx <= 0) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: line.number,
        message: `Malformed header entry "${trimmed}"; expected "Header-Name: value".`
      });
      continue;
    }

    const name = trimmed.slice(0, colonIdx).trim();
    const value = trimmed.slice(colonIdx + 1).trim();

    if (!/^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/.test(name)) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: line.number,
        message: `Invalid HTTP header name "${name}" (contains disallowed token characters).`
      });
    }

    currentBlock.headers.push({
      file: displayPath,
      line: line.number,
      rawLine: line.raw,
      lineLength: line.raw.length,
      name,
      value,
      remove: false
    });
  }

  return { kind: "headers", file: displayPath, blocks, issues };
}
