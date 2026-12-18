/**
 * Parser for Cloudflare Pages & Netlify `_redirects` plain-text files.
 * Format: <source> <destination> [status[!]] [key=value conditions...]
 */

import { scanRawText, isDynamicPattern } from "./common.mjs";

const STATUS_TOKEN_RE = /^(\d{3})(!)?$/;
const CONDITION_TOKEN_RE = /^([A-Za-z][A-Za-z0-9_-]*)(=)(.*)$/;

function tokenizeRedirectLine(line) {
  const tokens = [];
  let current = "";
  let inQuote = null;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuote) {
      if (ch === inQuote) {
        inQuote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "#") {
      if (current.length === 0) break;
      current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      if (current.length === 0) {
        inQuote = ch;
        continue;
      }
      current += ch;
      continue;
    }
    if (ch === " " || ch === "\t") {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }

  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

export function parseRedirectsFile(rawText, displayPath) {
  const { lines, issues } = scanRawText(rawText, displayPath);
  const rules = [];

  for (const line of lines) {
    if (!line.text || line.text.startsWith("#")) continue;

    const tokens = tokenizeRedirectLine(line.text);
    if (tokens.length < 2) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: line.number,
        message: `Invalid redirect rule: expected "<source> <destination> [status]", got ${tokens.length} token(s).`
      });
      continue;
    }

    const source = tokens[0];
    let idx = 1;
    const queryParams = [];

    while (idx < tokens.length - 1 && CONDITION_TOKEN_RE.test(tokens[idx])) {
      const m = CONDITION_TOKEN_RE.exec(tokens[idx]);
      if (tokens[idx].startsWith("/") || /^https?:\/\//i.test(tokens[idx])) break;
      queryParams.push({ key: m[1], value: m[3] });
      idx += 1;
    }

    if (idx >= tokens.length) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: line.number,
        message: "Redirect rule is missing a destination path or URL."
      });
      continue;
    }

    const destination = tokens[idx];
    idx += 1;

    let status = 301;
    let explicitStatus = false;
    let force = false;
    let rawStatusToken = null;
    const conditions = [];

    if (idx < tokens.length) {
      const statusMatch = STATUS_TOKEN_RE.exec(tokens[idx]);
      if (statusMatch) {
        status = Number.parseInt(statusMatch[1], 10);
        force = Boolean(statusMatch[2]);
        explicitStatus = true;
        rawStatusToken = tokens[idx];
        idx += 1;
      } else if (/^\d+!?$/.test(tokens[idx])) {
        issues.push({
          ruleId: "ER002",
          severity: "error",
          file: displayPath,
          line: line.number,
          message: `Malformed HTTP status token "${tokens[idx]}".`
        });
        rawStatusToken = tokens[idx];
        explicitStatus = true;
        status = Number.parseInt(tokens[idx], 10);
        idx += 1;
      }
    }

    while (idx < tokens.length) {
      const tok = tokens[idx];
      const condMatch = CONDITION_TOKEN_RE.exec(tok);
      if (condMatch) {
        conditions.push({ key: condMatch[1], value: condMatch[3] });
      } else {
        issues.push({
          ruleId: "ER001",
          severity: "warning",
          file: displayPath,
          line: line.number,
          message: `Unexpected trailing token "${tok}" in redirect rule.`
        });
      }
      idx += 1;
    }

    rules.push({
      file: displayPath,
      line: line.number,
      rawLine: line.raw,
      lineLength: line.raw.length,
      format: "_redirects",
      kind: status === 200 ? "rewrite" : "redirect",
      source,
      destination,
      status,
      explicitStatus,
      rawStatusToken,
      force,
      queryParams,
      conditions,
      isDynamic: isDynamicPattern(source)
    });
  }

  return { kind: "redirects", file: displayPath, rules, issues };
}
