/**
 * Minimal, zero-dependency, prototype-safe TOML subset parser tailored for
 * `netlify.toml` (`[[redirects]]`, `[redirects.query]`, `[redirects.conditions]`,
 * `[[headers]]`, `[headers.values]`).
 */

import { scanRawText, isDynamicPattern } from "./common.mjs";

function stripTomlComment(line) {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#") {
      return line.slice(0, i).trim();
    }
  }
  return line.trim();
}

function parseTomlValue(rawVal) {
  const v = rawVal.trim();
  if (!v) return "";

  if (v === "true") return true;
  if (v === "false") return false;
  if (/^[+-]?\d+$/.test(v)) return Number.parseInt(v, 10);

  if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) {
    try {
      return JSON.parse(v);
    } catch {
      return v.slice(1, -1);
    }
  }

  if (v.startsWith("'") && v.endsWith("'") && v.length >= 2) {
    return v.slice(1, -1);
  }

  if (v.startsWith("[") && v.endsWith("]")) {
    const inner = v.slice(1, -1).trim();
    if (!inner) return [];
    const items = splitTopLevel(inner, ",");
    return items.map((item) => parseTomlValue(item));
  }

  if (v.startsWith("{") && v.endsWith("}")) {
    const inner = v.slice(1, -1).trim();
    const obj = Object.create(null);
    if (!inner) return obj;
    const pairs = splitTopLevel(inner, ",");
    for (const pair of pairs) {
      const eq = findTopLevelChar(pair, "=");
      if (eq <= 0) continue;
      const k = unquoteKey(pair.slice(0, eq).trim());
      const val = parseTomlValue(pair.slice(eq + 1));
      if (k) obj[k] = val;
    }
    return obj;
  }

  return v;
}

function unquoteKey(k) {
  if ((k.startsWith('"') && k.endsWith('"')) || (k.startsWith("'") && k.endsWith("'"))) {
    return k.slice(1, -1);
  }
  return k;
}

function findTopLevelChar(str, target) {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depth = 0;

  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === "[" || ch === "{") depth += 1;
    else if (ch === "]" || ch === "}") depth = Math.max(0, depth - 1);
    else if (ch === target && depth === 0) return i;
  }
  return -1;
}

function splitTopLevel(str, sep) {
  const parts = [];
  let start = 0;
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depth = 0;

  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === "[" || ch === "{") depth += 1;
    else if (ch === "]" || ch === "}") depth = Math.max(0, depth - 1);
    else if (ch === sep && depth === 0) {
      const piece = str.slice(start, i).trim();
      if (piece) parts.push(piece);
      start = i + 1;
    }
  }
  const tail = str.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

export function parseNetlifyToml(rawText, displayPath) {
  const { lines, issues } = scanRawText(rawText, displayPath);
  const rawRedirects = [];
  const rawHeaders = [];

  let section = null;
  let currentRedirect = null;
  let currentHeader = null;

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const clean = stripTomlComment(line.raw);
    i += 1;

    if (!clean) continue;

    if (clean.startsWith("[[") && clean.endsWith("]]")) {
      const name = clean.slice(2, -2).trim();
      if (name === "redirects") {
        section = "redirects";
        currentRedirect = {
          line: line.number,
          from: null,
          to: null,
          status: null,
          force: false,
          query: Object.create(null),
          conditions: Object.create(null)
        };
        rawRedirects.push(currentRedirect);
      } else if (name === "headers") {
        section = "headers";
        currentHeader = {
          line: line.number,
          forPath: null,
          values: []
        };
        rawHeaders.push(currentHeader);
      } else {
        section = "other";
      }
      continue;
    }

    if (clean.startsWith("[") && clean.endsWith("]")) {
      const name = clean.slice(1, -1).trim();
      if (name === "redirects.query" && currentRedirect) {
        section = "redirects.query";
      } else if (name === "redirects.conditions" && currentRedirect) {
        section = "redirects.conditions";
      } else if (name === "headers.values" && currentHeader) {
        section = "headers.values";
      } else {
        section = "other";
      }
      continue;
    }

    if (!section || section === "other") continue;

    const eqIdx = findTopLevelChar(clean, "=");
    if (eqIdx <= 0) continue;

    const key = unquoteKey(clean.slice(0, eqIdx).trim());
    let valStr = clean.slice(eqIdx + 1).trim();

    if (valStr.startsWith('"""') && !(valStr.length >= 6 && valStr.endsWith('"""'))) {
      let acc = valStr.slice(3);
      let closed = false;
      while (i < lines.length) {
        const nextRaw = lines[i].raw;
        i += 1;
        const endIdx = nextRaw.indexOf('"""');
        if (endIdx !== -1) {
          acc += "\n" + nextRaw.slice(0, endIdx);
          closed = true;
          break;
        }
        acc += "\n" + nextRaw;
      }
      if (!closed) {
        issues.push({
          ruleId: "ER001",
          severity: "error",
          file: displayPath,
          line: line.number,
          message: `Unterminated multi-line TOML string for key "${key}".`
        });
      }
      valStr = JSON.stringify(acc.replace(/^\r?\n/, ""));
    } else if (valStr.startsWith("'''") && !(valStr.length >= 6 && valStr.endsWith("'''"))) {
      let acc = valStr.slice(3);
      let closed = false;
      while (i < lines.length) {
        const nextRaw = lines[i].raw;
        i += 1;
        const endIdx = nextRaw.indexOf("'''");
        if (endIdx !== -1) {
          acc += "\n" + nextRaw.slice(0, endIdx);
          closed = true;
          break;
        }
        acc += "\n" + nextRaw;
      }
      if (!closed) {
        issues.push({
          ruleId: "ER001",
          severity: "error",
          file: displayPath,
          line: line.number,
          message: `Unterminated multi-line TOML literal string for key "${key}".`
        });
      }
      valStr = JSON.stringify(acc.replace(/^\r?\n/, ""));
    } else if (valStr.startsWith("[") && !valStr.endsWith("]")) {
      let acc = valStr;
      while (i < lines.length) {
        const nextClean = stripTomlComment(lines[i].raw);
        i += 1;
        acc += " " + nextClean;
        if (nextClean.endsWith("]")) break;
      }
      valStr = acc;
    }

    const parsedVal = parseTomlValue(valStr);

    if (section === "redirects" && currentRedirect) {
      if (key === "from") currentRedirect.from = String(parsedVal);
      else if (key === "to") currentRedirect.to = String(parsedVal);
      else if (key === "status") currentRedirect.status = parsedVal;
      else if (key === "force") currentRedirect.force = Boolean(parsedVal);
      else if (key === "query" && typeof parsedVal === "object" && parsedVal !== null) {
        Object.assign(currentRedirect.query, parsedVal);
      } else if (key === "conditions" && typeof parsedVal === "object" && parsedVal !== null) {
        Object.assign(currentRedirect.conditions, parsedVal);
      }
    } else if (section === "redirects.query" && currentRedirect) {
      currentRedirect.query[key] = parsedVal;
    } else if (section === "redirects.conditions" && currentRedirect) {
      currentRedirect.conditions[key] = parsedVal;
    } else if (section === "headers" && currentHeader) {
      if (key === "for") currentHeader.forPath = String(parsedVal);
      else if (key === "values" && typeof parsedVal === "object" && parsedVal !== null) {
        for (const [hk, hv] of Object.entries(parsedVal)) {
          currentHeader.values.push({
            file: displayPath,
            line: line.number,
            rawLine: line.raw,
            lineLength: line.raw.length,
            name: hk,
            value: Array.isArray(hv) ? hv.join(", ") : String(hv),
            remove: false
          });
        }
      }
    } else if (section === "headers.values" && currentHeader) {
      currentHeader.values.push({
        file: displayPath,
        line: line.number,
        rawLine: line.raw,
        lineLength: line.raw.length,
        name: key,
        value: Array.isArray(parsedVal) ? parsedVal.join(", ") : String(parsedVal),
        remove: false
      });
    }
  }

  const rules = [];
  for (const r of rawRedirects) {
    if (!r.from || !r.to) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: r.line,
        message: '[[redirects]] block in netlify.toml must define both "from" and "to".'
      });
      continue;
    }
    if (typeof r.status === "string") {
      issues.push({
        ruleId: "ER001",
        severity: "warning",
        file: displayPath,
        line: r.line,
        message: `[[redirects]] status should be an integer (e.g. 301), not string "${r.status}".`
      });
    }
    const status = r.status === null ? 301 : Number(r.status);
    const queryParams = Object.entries(r.query).map(([k, v]) => ({ key: k, value: String(v) }));
    const conditions = Object.entries(r.conditions).map(([k, v]) => ({
      key: k,
      value: Array.isArray(v) ? v.join(",") : String(v)
    }));

    rules.push({
      file: displayPath,
      line: r.line,
      rawLine: `from = "${r.from}", to = "${r.to}"`,
      lineLength: r.from.length + r.to.length + 10,
      format: "netlify.toml",
      kind: status === 200 ? "rewrite" : "redirect",
      source: r.from,
      destination: r.to,
      status: Number.isNaN(status) ? -1 : status,
      explicitStatus: r.status !== null,
      rawStatusToken: r.status !== null ? String(r.status) : null,
      force: r.force,
      queryParams,
      conditions,
      isDynamic: isDynamicPattern(r.from)
    });
  }

  const blocks = [];
  for (const h of rawHeaders) {
    if (!h.forPath) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: h.line,
        message: '[[headers]] block in netlify.toml is missing required "for" path.'
      });
      continue;
    }
    blocks.push({
      file: displayPath,
      line: h.line,
      format: "netlify.toml",
      source: h.forPath,
      isDynamic: isDynamicPattern(h.forPath),
      headers: h.values
    });
  }

  return { kind: "netlify-toml", file: displayPath, rules, blocks, issues };
}
