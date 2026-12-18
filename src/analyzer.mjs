/**
 * Core static analysis engine implementing rules ER001–ER024 across
 * Cloudflare Pages (_redirects, _headers), Netlify (netlify.toml, _redirects, _headers),
 * and Vercel (vercel.json).
 */

import {
  applyDestination,
  extractDestinationPlaceholders,
  inspectSourcePlaceholders,
  matchPath,
  patternSubsumes,
  samplePathForPattern,
  splitPathParts
} from "./matcher.mjs";
import { VALID_RULE_IDS } from "./rules-meta.mjs";
import { isSecretHeader } from "./redact.mjs";

const CLOUDFLARE_VALID_STATUSES = new Set([200, 301, 302, 303, 307, 308]);
const GENERAL_VALID_STATUSES = new Set([200, 301, 302, 303, 307, 308, 404, 410, 451]);

const PRIVATE_OR_LOCAL_HOST_RE =
  /^(localhost|.*\.localhost|.*\.internal|.*\.local|metadata\.google\.internal|metadata\.goog|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1\]|\[::\]|\[::ffff:[^\]]+\]|\[f[cd][0-9a-f]{2}:[^\]]*\]|\[fe80:[^\]]*\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})$/i;

const CATCH_ALL_PATTERNS = new Set(["/*", "/**", "/(.*)", "/(.+)", "/:path*", "/:splat*", "/:slug*"]);

/**
 * Infer effective platform from discovered files unless explicitly forced.
 * @param {Array<object>} parsedFiles
 * @param {"auto"|"cloudflare"|"netlify"|"vercel"} requestedPlatform
 * @returns {"cloudflare"|"netlify"|"vercel"|"generic"}
 */
export function resolvePlatform(parsedFiles, requestedPlatform = "auto") {
  if (requestedPlatform && requestedPlatform !== "auto") {
    return requestedPlatform;
  }
  const kinds = new Set(parsedFiles.map((p) => p.kind));
  if (kinds.has("netlify-toml")) return "netlify";
  if (kinds.has("vercel-json") && !kinds.has("redirects") && !kinds.has("headers")) {
    return "vercel";
  }
  for (const pf of parsedFiles) {
    if (pf.kind === "headers" && pf.blocks.some((b) => b.headers.some((h) => h.remove))) {
      return "cloudflare";
    }
  }
  if (kinds.has("redirects") || kinds.has("headers")) {
    return "cloudflare";
  }
  return "generic";
}

function isExternalUrl(dest) {
  return /^https?:\/\//i.test(dest);
}

function isRedirectStatus(status) {
  return status >= 300 && status <= 399;
}

function isCatchAllPattern(source) {
  return CATCH_ALL_PATTERNS.has(source.trim());
}

/**
 * Analyze parsed config files with rules ER001–ER024.
 * Uses O(1) static-rule indexing to handle 2,500+ rule files in milliseconds.
 *
 * @param {Array<object>} parsedFiles
 * @param {{ platform?: "auto"|"cloudflare"|"netlify"|"vercel", ignore?: string[], maxChainHops?: number }} [options]
 * @returns {{ platform: string, findings: Array<object>, unknownIgnores: string[], stats: object }}
 */
export function analyzeConfigs(parsedFiles, options = {}) {
  const platform = resolvePlatform(parsedFiles, options.platform || "auto");
  const ignoreList = Array.isArray(options.ignore) ? options.ignore.map((x) => x.trim().toUpperCase()).filter(Boolean) : [];
  const unknownIgnores = ignoreList.filter((id) => !VALID_RULE_IDS.has(id));
  const ignoreSet = new Set(ignoreList.filter((id) => VALID_RULE_IDS.has(id)));
  const maxChainHops = typeof options.maxChainHops === "number" && options.maxChainHops > 0 ? options.maxChainHops : 10;

  const rawFindings = [];
  const allRules = [];
  const allBlocks = [];

  for (const pf of parsedFiles) {
    if (Array.isArray(pf.issues)) {
      for (const iss of pf.issues) rawFindings.push(iss);
    }
    if (Array.isArray(pf.rules)) {
      for (const r of pf.rules) allRules.push(r);
    }
    if (Array.isArray(pf.blocks)) {
      for (const b of pf.blocks) allBlocks.push(b);
    }
  }

  // ---- Per-file platform limits (ER020, ER021, ER022) ----
  for (const pf of parsedFiles) {
    if (pf.kind === "redirects" && platform === "cloudflare") {
      let staticCount = 0;
      let dynamicCount = 0;
      for (const r of pf.rules) {
        if (r.isDynamic) dynamicCount += 1;
        else staticCount += 1;
        if (r.lineLength > 1000) {
          rawFindings.push({
            ruleId: "ER020",
            severity: "error",
            file: r.file,
            line: r.line,
            message: `Cloudflare Pages _redirects line is ${r.lineLength} characters (maximum is 1,000 characters per declaration).`
          });
        }
      }
      if (staticCount > 2000) {
        rawFindings.push({
          ruleId: "ER020",
          severity: "error",
          file: pf.file,
          line: 1,
          message: `Cloudflare Pages _redirects has ${staticCount} static rules (maximum is 2,000 static redirects).`
        });
      }
      if (dynamicCount > 100) {
        rawFindings.push({
          ruleId: "ER020",
          severity: "error",
          file: pf.file,
          line: 1,
          message: `Cloudflare Pages _redirects has ${dynamicCount} dynamic rules (maximum is 100 dynamic redirects).`
        });
      }
    }

    if (pf.kind === "headers" && platform === "cloudflare") {
      if (pf.blocks.length > 100) {
        rawFindings.push({
          ruleId: "ER021",
          severity: "error",
          file: pf.file,
          line: 1,
          message: `Cloudflare Pages _headers has ${pf.blocks.length} path rules (maximum is 100 rules per file).`
        });
      }
      for (const b of pf.blocks) {
        for (const h of b.headers) {
          if (h.lineLength > 2000) {
            rawFindings.push({
              ruleId: "ER021",
              severity: "error",
              file: h.file,
              line: h.line,
              message: `Cloudflare Pages _headers line is ${h.lineLength} characters (maximum is 2,000 characters per line).`
            });
          }
        }
      }
    }

    if (pf.kind === "vercel-json") {
      const redirectCount = pf.rules.filter((r) => r.kind === "redirect").length;
      if (redirectCount > 2048) {
        rawFindings.push({
          ruleId: "ER022",
          severity: "error",
          file: pf.file,
          line: 1,
          message: `vercel.json defines ${redirectCount} redirects (maximum is 2,048 configuration redirects).`
        });
      }
    }
  }

  // ---- Per-rule checks (ER002, ER004, ER005, ER011, ER012, ER013, ER023) ----
  for (const r of allRules) {
    const isCfFile = r.format === "_redirects" && platform === "cloudflare";
    const validSet = isCfFile ? CLOUDFLARE_VALID_STATUSES : GENERAL_VALID_STATUSES;
    if (r.explicitStatus && !validSet.has(r.status)) {
      rawFindings.push({
        ruleId: "ER002",
        severity: "error",
        file: r.file,
        line: r.line,
        message: isCfFile
          ? `Status code ${r.status} is not supported in Cloudflare Pages _redirects (allowed: 200, 301, 302, 303, 307, 308).`
          : `Unsupported or invalid HTTP status code ${r.status} in routing rule.`
      });
    }

    if (r.source.includes("#")) {
      rawFindings.push({
        ruleId: "ER004",
        severity: "warning",
        file: r.file,
        line: r.line,
        message: `Source path "${r.source}" contains a URL fragment (#); browsers never send fragments to the edge server.`
      });
    }

    const srcInfo = inspectSourcePlaceholders(r.source);
    if (srcInfo.splatCount > 1) {
      rawFindings.push({
        ruleId: "ER011",
        severity: "error",
        file: r.file,
        line: r.line,
        message: `Source pattern "${r.source}" contains ${srcInfo.splatCount} splats (*); edge platforms support at most one splat per rule.`
      });
    }
    if (srcInfo.duplicatePlaceholders.length > 0) {
      rawFindings.push({
        ruleId: "ER011",
        severity: "error",
        file: r.file,
        line: r.line,
        message: `Source pattern "${r.source}" defines duplicate placeholder(s): ${srcInfo.duplicatePlaceholders.map((p) => ":" + p).join(", ")}.`
      });
    }

    const destPlaceholders = extractDestinationPlaceholders(r.destination);
    const declaredSet = new Set(srcInfo.placeholders);
    for (const dp of destPlaceholders) {
      if (dp === "splat") {
        if (!srcInfo.hasSplat) {
          rawFindings.push({
            ruleId: "ER005",
            severity: "error",
            file: r.file,
            line: r.line,
            message: `Destination "${r.destination}" references :splat, but source "${r.source}" has no wildcard (*).`
          });
        }
      } else if (!declaredSet.has(dp)) {
        const fromQuery = r.queryParams.some((q) => q.value === `:${dp}`);
        if (!fromQuery) {
          rawFindings.push({
            ruleId: "ER005",
            severity: "error",
            file: r.file,
            line: r.line,
            message: `Destination "${r.destination}" references undefined placeholder ":${dp}" not present in source "${r.source}".`
          });
        }
      }
    }

    // ER012: Open Redirect risks (including WHATWG backslash `/\` / `\/` / `\\` and userinfo `@` spoofing)
    const destTrimmed = r.destination.trim();
    const destLower = destTrimmed.toLowerCase();
    if (destLower.startsWith("javascript:") || destLower.startsWith("data:") || destLower.startsWith("vbscript:")) {
      rawFindings.push({
        ruleId: "ER012",
        severity: "error",
        file: r.file,
        line: r.line,
        message: `Destination "${r.destination}" uses a dangerous executable URI scheme.`
      });
    } else if (/^[/\\]{2}/.test(destTrimmed)) {
      rawFindings.push({
        ruleId: "ER012",
        severity: "error",
        file: r.file,
        line: r.line,
        message: `Protocol-relative or backslash-prefixed destination "${r.destination}" can cause open redirects across hosts.`
      });
    } else if (/^https?:\/\/[^/]*@/.test(destTrimmed)) {
      rawFindings.push({
        ruleId: "ER012",
        severity: "error",
        file: r.file,
        line: r.line,
        message: `Destination "${r.destination}" contains URL userinfo (@), which can spoof authority/hostname or leak credentials.`
      });
    } else if (/^https?:\/\/[^/]*:[A-Za-z_][A-Za-z0-9_]*/i.test(destTrimmed)) {
      rawFindings.push({
        ruleId: "ER012",
        severity: "error",
        file: r.file,
        line: r.line,
        message: `Destination "${r.destination}" interpolates a user-controlled placeholder into the hostname (open redirect / SSRF risk).`
      });
    } else if (/^\/:(splat|[A-Za-z_][A-Za-z0-9_]*[*+]?)\b/.test(destTrimmed) && srcInfo.hasSplat) {
      rawFindings.push({
        ruleId: "ER012",
        severity: "error",
        file: r.file,
        line: r.line,
        message: `Wildcard destination "${r.destination}" directly follows leading slash; a double-slash input (e.g. //evil.com) can trigger a protocol-relative open redirect.`
      });
    }

    // ER013: Plaintext http:// or localhost/private-IP/IPv6/cloud-metadata SSRF destination
    if (/^http:\/\//i.test(destTrimmed)) {
      rawFindings.push({
        ruleId: "ER013",
        severity: "warning",
        file: r.file,
        line: r.line,
        message: `Destination "${r.destination}" uses unencrypted http:// instead of https://.`
      });
    }
    if (isExternalUrl(destTrimmed)) {
      try {
        const parsedUrl = new URL(destTrimmed.replace(/:[A-Za-z_][A-Za-z0-9_]*/g, "placeholder"));
        if (PRIVATE_OR_LOCAL_HOST_RE.test(parsedUrl.hostname)) {
          rawFindings.push({
            ruleId: "ER013",
            severity: "error",
            file: r.file,
            line: r.line,
            message: `Destination "${r.destination}" targets a loopback, link-local, metadata, or private network host (${parsedUrl.hostname}) — SSRF / broken production route risk.`
          });
        }
      } catch {
        // Ignore non-standard placeholder URLs already checked above
      }
    }

    // ER023: Cloudflare Pages unsupported Netlify features
    if (isCfFile) {
      if (r.force) {
        rawFindings.push({
          ruleId: "ER023",
          severity: "warning",
          file: r.file,
          line: r.line,
          message: `Force flag "${r.rawStatusToken}" is Netlify syntax; Cloudflare Pages ignores "!" and always evaluates redirects before static assets.`
        });
      }
      if (r.queryParams.length > 0) {
        rawFindings.push({
          ruleId: "ER023",
          severity: "error",
          file: r.file,
          line: r.line,
          message: "Query-parameter redirect matching is not supported on Cloudflare Pages _redirects."
        });
      }
      if (r.conditions.length > 0) {
        rawFindings.push({
          ruleId: "ER023",
          severity: "error",
          file: r.file,
          line: r.line,
          message: `Conditional redirects (${r.conditions.map((c) => c.key).join(", ")}) are Netlify-only and unsupported on Cloudflare Pages.`
        });
      }
      if (/^https?:\/\//i.test(r.source)) {
        rawFindings.push({
          ruleId: "ER023",
          severity: "error",
          file: r.file,
          line: r.line,
          message: `Domain-level source redirect "${r.source}" is not supported in Cloudflare Pages _redirects (use Cloudflare Bulk/Single Redirect Rules instead).`
        });
      }
    }
  }

  // ---- Cross-rule ordering, duplicates, shadowing (ER008, ER009, ER010) — O(N + N*D) ----
  const rulesByFile = new Map();
  for (const r of allRules) {
    if (!rulesByFile.has(r.file)) rulesByFile.set(r.file, []);
    rulesByFile.get(r.file).push(r);
  }

  for (const [, fileRules] of rulesByFile) {
    let firstDynamicRule = null;
    const seenExactSources = new Map();
    const earlierDynamicRules = [];

    for (let i = 0; i < fileRules.length; i += 1) {
      const curr = fileRules[i];
      const scope = curr.format === "vercel.json" ? curr.kind : "all";
      const isUnconditional = curr.conditions.length === 0 && curr.queryParams.length === 0;

      if (curr.isDynamic && !firstDynamicRule && isUnconditional) {
        firstDynamicRule = curr;
      } else if (!curr.isDynamic && firstDynamicRule && curr.kind === firstDynamicRule.kind) {
        const shadowedByFirstDynamic = patternSubsumes(firstDynamicRule.source, curr.source);
        if (!shadowedByFirstDynamic && platform === "cloudflare") {
          rawFindings.push({
            ruleId: "ER010",
            severity: "warning",
            file: curr.file,
            line: curr.line,
            message: `Static rule "${curr.source}" appears after dynamic rule "${firstDynamicRule.source}" (line ${firstDynamicRule.line}); place static redirects before dynamic ones.`
          });
        }
      }

      const exactKey = `${scope}::${curr.source}`;
      const prevExact = seenExactSources.get(exactKey);

      if (prevExact && isUnconditional) {
        rawFindings.push({
          ruleId: "ER009",
          severity: "warning",
          file: curr.file,
          line: curr.line,
          message: `Duplicate rule for source "${curr.source}" (first defined on line ${prevExact.line}); this rule will never be reached.`
        });
      } else {
        for (const prev of earlierDynamicRules) {
          if (curr.format === "vercel.json" && prev.kind !== curr.kind) continue;
          if (patternSubsumes(prev.source, curr.source)) {
            const isSpaCatchAll = prev.kind === "rewrite" && isCatchAllPattern(prev.source);
            rawFindings.push({
              ruleId: isSpaCatchAll ? "ER010" : "ER008",
              severity: isSpaCatchAll ? "error" : "warning",
              file: curr.file,
              line: curr.line,
              message: isSpaCatchAll
                ? `Rule "${curr.source}" is swallowed by earlier SPA/catch-all rewrite "${prev.source} -> ${prev.destination}" on line ${prev.line}; move catch-all rules to the bottom.`
                : `Rule "${curr.source}" is shadowed by broader rule "${prev.source}" on line ${prev.line} and will never match.`
            });
            break;
          }
        }
      }

      if (isUnconditional) {
        if (!seenExactSources.has(exactKey)) {
          seenExactSources.set(exactKey, curr);
        }
        if (curr.isDynamic) {
          earlierDynamicRules.push(curr);
        }
      }
    }
  }

  // ---- Redirect loops & multi-hop chains (ER006, ER007) — O(1) static lookup ----
  for (const [, fileRules] of rulesByFile) {
    const staticRedirectsBySource = new Map();
    const dynamicRedirects = [];

    for (let idx = 0; idx < fileRules.length; idx += 1) {
      const r = fileRules[idx];
      if (!isRedirectStatus(r.status)) continue;
      if (r.conditions.length > 0 || r.queryParams.length > 0) continue;
      if (r.isDynamic) {
        dynamicRedirects.push({ rule: r, index: idx });
      } else {
        const key = splitPathParts(r.source).pathname;
        if (!staticRedirectsBySource.has(key)) {
          staticRedirectsBySource.set(key, { rule: r, index: idx });
        }
      }
    }

    function findFirstRedirectMatch(pathname) {
      const staticHit = staticRedirectsBySource.get(pathname) || null;
      let bestRule = staticHit ? staticHit.rule : null;
      let bestIdx = staticHit ? staticHit.index : Infinity;
      let bestParams = Object.create(null);

      for (const dyn of dynamicRedirects) {
        if (dyn.index >= bestIdx) break;
        const m = matchPath(dyn.rule.source, pathname);
        if (m.matched) {
          bestRule = dyn.rule;
          bestIdx = dyn.index;
          bestParams = m.params;
          break;
        }
      }
      return bestRule ? { rule: bestRule, params: bestParams } : null;
    }

    for (const startRule of fileRules) {
      if (!isRedirectStatus(startRule.status) && startRule.kind !== "rewrite") continue;
      if (startRule.conditions.length > 0 || startRule.queryParams.length > 0) continue;
      if (isExternalUrl(startRule.destination) || startRule.destination.startsWith("service://")) continue;

      const startPath = samplePathForPattern(startRule.source);
      const { matched, params } = matchPath(startRule.source, startPath);
      if (!matched) continue;

      const firstDest = splitPathParts(applyDestination(startRule.destination, params)).pathname;

      if (firstDest === startPath) {
        rawFindings.push({
          ruleId: "ER006",
          severity: "error",
          file: startRule.file,
          line: startRule.line,
          message: `Self-redirect loop: "${startRule.source}" resolves back to itself ("${firstDest}").`
        });
        continue;
      }

      if (!isRedirectStatus(startRule.status)) continue;

      const visited = new Set([startPath]);
      const trail = [startPath, firstDest];
      let current = firstDest;
      let hops = 1;

      while (hops <= maxChainHops) {
        if (visited.has(current)) {
          rawFindings.push({
            ruleId: "ER006",
            severity: "error",
            file: startRule.file,
            line: startRule.line,
            message: `Redirect cycle detected: ${trail.join(" -> ")} (loops back to "${current}").`
          });
          hops = -1;
          break;
        }
        visited.add(current);

        const nextHit = findFirstRedirectMatch(current);
        if (!nextHit) break;

        if (isExternalUrl(nextHit.rule.destination) || nextHit.rule.destination.startsWith("service://")) {
          trail.push(nextHit.rule.destination);
          hops += 1;
          break;
        }

        const nextDest = splitPathParts(applyDestination(nextHit.rule.destination, nextHit.params)).pathname;
        trail.push(nextDest);
        current = nextDest;
        hops += 1;
      }

      if (hops > 1) {
        rawFindings.push({
          ruleId: "ER007",
          severity: "warning",
          file: startRule.file,
          line: startRule.line,
          message: `Multi-hop redirect chain (${hops} hops): ${trail.join(" -> ")}; point directly to the final destination.`
        });
      }
    }
  }

  // ---- Header security & semantics checks (ER014–ER019) ----
  const addedHeadersHistory = [];

  for (const block of allBlocks) {
    let allowOrigin = null;
    let allowOriginLine = block.line;
    let allowCreds = null;
    let allowCredsLine = block.line;
    let cspCountInBlock = 0;
    const removedInBlock = new Set();

    for (const h of block.headers) {
      const nameLower = h.name.toLowerCase();

      if (h.remove) {
        removedInBlock.add(nameLower);
        const hadEarlier = addedHeadersHistory.some(
          (prev) => prev.nameLower === nameLower && (patternSubsumes(prev.source, block.source) || patternSubsumes(block.source, prev.source))
        );
        if (!hadEarlier) {
          rawFindings.push({
            ruleId: "ER019",
            severity: "warning",
            file: h.file,
            line: h.line,
            message: `Header removal "! ${h.name}" has no earlier matching rule setting "${h.name}"; on Cloudflare Pages "!" only removes headers added by earlier _headers rules.`
          });
        }
        continue;
      }

      if (/[\r\n\x00]/.test(h.value)) {
        rawFindings.push({
          ruleId: "ER017",
          severity: "error",
          file: h.file,
          line: h.line,
          message: `Header "${h.name}" contains CR/LF or NUL byte (HTTP response splitting risk).`
        });
      }
      if (isSecretHeader(h.name, h.value)) {
        rawFindings.push({
          ruleId: "ER017",
          severity: "error",
          file: h.file,
          line: h.line,
          message: `Header "${h.name}" appears to embed a hardcoded credential or token in a committed static config file.`
        });
      }

      if (nameLower === "access-control-allow-origin") {
        allowOrigin = h.value.trim();
        allowOriginLine = h.line;
      } else if (nameLower === "access-control-allow-credentials") {
        allowCreds = h.value.trim().toLowerCase();
        allowCredsLine = h.line;
      }

      if (nameLower === "content-security-policy") {
        cspCountInBlock += 1;
        if (/'unsafe-eval'/i.test(h.value)) {
          rawFindings.push({
            ruleId: "ER015",
            severity: "warning",
            file: h.file,
            line: h.line,
            message: `Content-Security-Policy on "${block.source}" allows 'unsafe-eval', weakening XSS protection.`
          });
        }
        if (/script-src[^;]*\s\*(?:\s|;|$)/i.test(h.value)) {
          rawFindings.push({
            ruleId: "ER015",
            severity: "warning",
            file: h.file,
            line: h.line,
            message: `Content-Security-Policy on "${block.source}" uses wildcard "*" in script-src.`
          });
        }
        const priorCsp = removedInBlock.has("content-security-policy")
          ? null
          : addedHeadersHistory.find(
              (prev) => prev.nameLower === "content-security-policy" && patternSubsumes(prev.source, block.source)
            );
        if (cspCountInBlock > 1 || priorCsp) {
          rawFindings.push({
            ruleId: "ER015",
            severity: "warning",
            file: h.file,
            line: h.line,
            message: priorCsp
              ? `Content-Security-Policy on "${block.source}" stacks with earlier CSP on "${priorCsp.source}" (line ${priorCsp.line}); browsers enforce BOTH policies as intersection unless removed first.`
              : `Multiple Content-Security-Policy headers defined in the same "${block.source}" block.`
          });
        }
      }

      if (nameLower === "x-robots-tag" && isCatchAllPattern(block.source) && /\b(noindex|none)\b/i.test(h.value)) {
        rawFindings.push({
          ruleId: "ER016",
          severity: "error",
          file: h.file,
          line: h.line,
          message: `Site-wide header "${block.source}" sets "X-Robots-Tag: ${h.value}", which de-indexes the entire site from search engines.`
        });
      }

      if (nameLower === "strict-transport-security") {
        const m = /max-age\s*=\s*(\d+)/i.exec(h.value);
        if (!m) {
          rawFindings.push({
            ruleId: "ER018",
            severity: "warning",
            file: h.file,
            line: h.line,
            message: 'Strict-Transport-Security header is missing a valid "max-age=<seconds>" directive.'
          });
        } else {
          const maxAge = Number.parseInt(m[1], 10);
          if (maxAge < 15552000) {
            rawFindings.push({
              ruleId: "ER018",
              severity: "warning",
              file: h.file,
              line: h.line,
              message: `Strict-Transport-Security max-age=${maxAge} is below 6 months (15552000s); recommend at least 31536000.`
            });
          }
        }
      } else if (nameLower === "x-frame-options" && /^allowall$/i.test(h.value.trim())) {
        rawFindings.push({
          ruleId: "ER018",
          severity: "warning",
          file: h.file,
          line: h.line,
          message: 'X-Frame-Options: ALLOWALL is non-standard and disables clickjacking protection; use DENY, SAMEORIGIN, or CSP frame-ancestors.'
        });
      } else if (nameLower === "referrer-policy" && /\bunsafe-url\b/i.test(h.value)) {
        rawFindings.push({
          ruleId: "ER018",
          severity: "warning",
          file: h.file,
          line: h.line,
          message: 'Referrer-Policy "unsafe-url" leaks full paths and query parameters across origins; prefer "strict-origin-when-cross-origin".'
        });
      }

      addedHeadersHistory.push({
        source: block.source,
        nameLower,
        file: h.file,
        line: h.line
      });
    }

    if (allowOrigin === "*" && allowCreds === "true") {
      rawFindings.push({
        ruleId: "ER014",
        severity: "error",
        file: block.file,
        line: Math.max(allowOriginLine, allowCredsLine),
        message: `Header block "${block.source}" combines "Access-Control-Allow-Origin: *" with "Access-Control-Allow-Credentials: true" (rejected by browsers and a CORS misconfiguration).`
      });
    }
  }

  // ---- ER024: Redirect executes before _headers on exact same static path ----
  const staticRedirectSources = new Map();
  for (const r of allRules) {
    if (!r.isDynamic && isRedirectStatus(r.status) && r.conditions.length === 0) {
      if (!staticRedirectSources.has(r.source)) {
        staticRedirectSources.set(r.source, r);
      }
    }
  }
  for (const block of allBlocks) {
    if (!block.isDynamic && staticRedirectSources.has(block.source)) {
      const redir = staticRedirectSources.get(block.source);
      rawFindings.push({
        ruleId: "ER024",
        severity: "note",
        file: block.file,
        line: block.line,
        message: `Path "${block.source}" also matches redirect on ${redir.file}:${redir.line} (${redir.status} -> ${redir.destination}); edge platforms execute redirects before response headers.`
      });
    }
  }

  const findings = rawFindings
    .filter((f) => !ignoreSet.has(f.ruleId))
    .sort((a, b) => {
      if (a.file !== b.file) return a.file.localeCompare(b.file);
      if (a.line !== b.line) return a.line - b.line;
      return a.ruleId.localeCompare(b.ruleId);
    });

  const stats = {
    files: parsedFiles.length,
    redirectRules: allRules.length,
    headerBlocks: allBlocks.length,
    errors: findings.filter((f) => f.severity === "error").length,
    warnings: findings.filter((f) => f.severity === "warning").length,
    notes: findings.filter((f) => f.severity === "note").length
  };

  return { platform, findings, unknownIgnores, stats };
}
