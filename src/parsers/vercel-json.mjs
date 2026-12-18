/**
 * Parser for Vercel `vercel.json` routing & headers configuration.
 * Supports: `redirects`, `rewrites`, `headers`, and detects legacy `routes` conflicts.
 */

import { scanRawText, isDynamicPattern } from "./common.mjs";

function findApproxLine(lines, needle, startLineIdx = 0) {
  if (!needle) return startLineIdx + 1;
  const quoted = JSON.stringify(needle);
  for (let i = Math.max(0, startLineIdx); i < lines.length; i += 1) {
    if (lines[i].raw.includes(quoted)) {
      return lines[i].number;
    }
  }
  return Math.max(1, startLineIdx + 1);
}

export function parseVercelJson(rawText, displayPath) {
  const { lines, issues } = scanRawText(rawText, displayPath);
  const rules = [];
  const blocks = [];

  let data;
  try {
    const cleanText = rawText.startsWith("\uFEFF") ? rawText.slice(1) : rawText;
    data = JSON.parse(cleanText);
  } catch (err) {
    issues.push({
      ruleId: "ER001",
      severity: "error",
      file: displayPath,
      line: 1,
      message: `Invalid JSON in vercel.json: ${err instanceof Error ? err.message : String(err)}`
    });
    return { kind: "vercel-json", file: displayPath, rules, blocks, issues, hasLegacyRoutes: false };
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    issues.push({
      ruleId: "ER001",
      severity: "error",
      file: displayPath,
      line: 1,
      message: "vercel.json root must be a JSON object."
    });
    return { kind: "vercel-json", file: displayPath, rules, blocks, issues, hasLegacyRoutes: false };
  }

  const hasLegacyRoutes = Array.isArray(data.routes) && data.routes.length > 0;
  const hasModernRouting =
    (Array.isArray(data.redirects) && data.redirects.length > 0) ||
    (Array.isArray(data.rewrites) && data.rewrites.length > 0) ||
    (Array.isArray(data.headers) && data.headers.length > 0);

  if (hasLegacyRoutes && hasModernRouting) {
    issues.push({
      ruleId: "ER022",
      severity: "error",
      file: displayPath,
      line: findApproxLine(lines, "routes", 0),
      message: 'vercel.json mixes legacy "routes" with "redirects"/"rewrites"/"headers", which Vercel rejects at deploy time.'
    });
  }

  if (data.redirects !== undefined) {
    if (!Array.isArray(data.redirects)) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: findApproxLine(lines, "redirects", 0),
        message: 'vercel.json "redirects" must be an array.'
      });
    } else {
      let cursor = findApproxLine(lines, "redirects", 0) - 1;
      for (const entry of data.redirects) {
        if (!entry || typeof entry !== "object") {
          issues.push({
            ruleId: "ER001",
            severity: "error",
            file: displayPath,
            line: cursor + 1,
            message: "Each entry in vercel.json redirects must be an object."
          });
          continue;
        }
        const lineNum = findApproxLine(lines, typeof entry.source === "string" ? entry.source : "", cursor);
        cursor = lineNum;

        if (typeof entry.source !== "string" || typeof entry.destination !== "string") {
          issues.push({
            ruleId: "ER001",
            severity: "error",
            file: displayPath,
            line: lineNum,
            message: 'Vercel redirect entry must define string "source" and "destination".'
          });
          continue;
        }

        let status = 307;
        let explicitStatus = false;
        if (typeof entry.statusCode === "number") {
          status = entry.statusCode;
          explicitStatus = true;
        } else if (typeof entry.permanent === "boolean") {
          status = entry.permanent ? 308 : 307;
          explicitStatus = true;
        }

        const conditions = [];
        if (Array.isArray(entry.has)) {
          for (const h of entry.has) {
            if (h && typeof h === "object") {
              conditions.push({ key: `has:${h.type || "unknown"}`, value: String(h.key || h.value || "") });
            }
          }
        }
        if (Array.isArray(entry.missing)) {
          for (const m of entry.missing) {
            if (m && typeof m === "object") {
              conditions.push({ key: `missing:${m.type || "unknown"}`, value: String(m.key || m.value || "") });
            }
          }
        }

        rules.push({
          file: displayPath,
          line: lineNum,
          rawLine: `${entry.source} -> ${entry.destination}`,
          lineLength: entry.source.length + entry.destination.length,
          format: "vercel.json",
          kind: "redirect",
          source: entry.source,
          destination: entry.destination,
          status,
          explicitStatus,
          rawStatusToken: String(status),
          force: false,
          queryParams: [],
          conditions,
          isDynamic: isDynamicPattern(entry.source)
        });
      }
    }
  }

  if (data.rewrites !== undefined) {
    if (!Array.isArray(data.rewrites)) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: findApproxLine(lines, "rewrites", 0),
        message: 'vercel.json "rewrites" must be an array.'
      });
    } else {
      let cursor = findApproxLine(lines, "rewrites", 0) - 1;
      for (const entry of data.rewrites) {
        if (!entry || typeof entry !== "object") {
          issues.push({
            ruleId: "ER001",
            severity: "error",
            file: displayPath,
            line: cursor + 1,
            message: "Each entry in vercel.json rewrites must be an object."
          });
          continue;
        }
        const lineNum = findApproxLine(lines, typeof entry.source === "string" ? entry.source : "", cursor);
        cursor = lineNum;

        const isServiceDest =
          entry.destination &&
          typeof entry.destination === "object" &&
          typeof entry.destination.service === "string";

        if (typeof entry.source !== "string" || (!isServiceDest && typeof entry.destination !== "string")) {
          issues.push({
            ruleId: "ER001",
            severity: "error",
            file: displayPath,
            line: lineNum,
            message: 'Vercel rewrite entry must define string "source" and string (or service object) "destination".'
          });
          continue;
        }

        const destStr = isServiceDest ? `service://${entry.destination.service}` : entry.destination;
        const conditions = [];
        if (Array.isArray(entry.has)) {
          for (const h of entry.has) {
            if (h && typeof h === "object") {
              conditions.push({ key: `has:${h.type || "unknown"}`, value: String(h.key || h.value || "") });
            }
          }
        }
        if (Array.isArray(entry.missing)) {
          for (const m of entry.missing) {
            if (m && typeof m === "object") {
              conditions.push({ key: `missing:${m.type || "unknown"}`, value: String(m.key || m.value || "") });
            }
          }
        }

        rules.push({
          file: displayPath,
          line: lineNum,
          rawLine: `${entry.source} -> ${destStr}`,
          lineLength: entry.source.length + destStr.length,
          format: "vercel.json",
          kind: "rewrite",
          source: entry.source,
          destination: destStr,
          status: 200,
          explicitStatus: true,
          rawStatusToken: "200",
          force: false,
          queryParams: [],
          conditions,
          isDynamic: isDynamicPattern(entry.source)
        });
      }
    }
  }

  if (data.headers !== undefined) {
    if (!Array.isArray(data.headers)) {
      issues.push({
        ruleId: "ER001",
        severity: "error",
        file: displayPath,
        line: findApproxLine(lines, "headers", 0),
        message: 'vercel.json "headers" must be an array.'
      });
    } else {
      let cursor = findApproxLine(lines, "headers", 0) - 1;
      for (const entry of data.headers) {
        if (!entry || typeof entry !== "object") continue;
        const lineNum = findApproxLine(lines, typeof entry.source === "string" ? entry.source : "", cursor);
        cursor = lineNum;

        if (typeof entry.source !== "string" || !Array.isArray(entry.headers)) {
          issues.push({
            ruleId: "ER001",
            severity: "error",
            file: displayPath,
            line: lineNum,
            message: 'Vercel header block must define string "source" and array "headers".'
          });
          continue;
        }

        const headerList = [];
        for (const h of entry.headers) {
          if (!h || typeof h !== "object" || typeof h.key !== "string" || typeof h.value !== "string") {
            issues.push({
              ruleId: "ER001",
              severity: "error",
              file: displayPath,
              line: lineNum,
              message: 'Each header in vercel.json must define string "key" and "value".'
            });
            continue;
          }
          const hLine = findApproxLine(lines, h.key, lineNum - 1);
          headerList.push({
            file: displayPath,
            line: hLine,
            rawLine: `${h.key}: ${h.value}`,
            lineLength: h.key.length + h.value.length + 2,
            name: h.key,
            value: h.value,
            remove: false
          });
        }

        blocks.push({
          file: displayPath,
          line: lineNum,
          format: "vercel.json",
          source: entry.source,
          isDynamic: isDynamicPattern(entry.source),
          headers: headerList
        });
      }
    }
  }

  return { kind: "vercel-json", file: displayPath, rules, blocks, issues, hasLegacyRoutes };
}
