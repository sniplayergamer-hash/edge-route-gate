/**
 * Deterministic offline route & header simulator (`explain <path>`).
 * Traces matching redirect/rewrite rules (including multi-hop chains and loops)
 * and computes the merged effective HTTP response headers for the final path.
 */

import { applyDestination, matchPath, splitPathParts } from "./matcher.mjs";

const MAX_HOPS = 10;

export function simulatePath(parsedFiles, inputPath) {
  const normalizedInput = inputPath.startsWith("/") ? inputPath : "/" + inputPath;
  const allRules = [];
  const allBlocks = [];

  for (const pf of parsedFiles) {
    if (Array.isArray(pf.rules)) allRules.push(...pf.rules);
    if (Array.isArray(pf.blocks)) allBlocks.push(...pf.blocks);
  }

  const hops = [];
  const visited = new Set();
  let currentPath = normalizedInput;
  let finalStatus = 200;
  let loopDetected = false;
  let externalDestination = null;

  for (let step = 0; step < MAX_HOPS; step += 1) {
    if (visited.has(currentPath)) {
      loopDetected = true;
      break;
    }
    visited.add(currentPath);

    let matchedRule = null;
    let matchedParams = null;

    for (const rule of allRules) {
      const res = matchPath(rule.source, currentPath);
      if (res.matched) {
        matchedRule = rule;
        matchedParams = res.params;
        break;
      }
    }

    if (!matchedRule) break;

    const expanded = applyDestination(matchedRule.destination, matchedParams);
    hops.push({
      step: step + 1,
      from: currentPath,
      to: expanded,
      status: matchedRule.status,
      kind: matchedRule.kind,
      file: matchedRule.file,
      line: matchedRule.line,
      sourcePattern: matchedRule.source,
      conditional: matchedRule.conditions.length > 0 || matchedRule.queryParams.length > 0
    });

    finalStatus = matchedRule.status;

    if (/^https?:\/\//i.test(expanded) || expanded.startsWith("service://")) {
      externalDestination = expanded;
      currentPath = expanded;
      break;
    }

    const nextPathname = splitPathParts(expanded).pathname;

    if (matchedRule.status === 200 || matchedRule.kind === "rewrite") {
      currentPath = nextPathname;
      break;
    }

    if (nextPathname === currentPath) {
      loopDetected = true;
      break;
    }

    currentPath = nextPathname;
  }

  const headerMap = new Map();

  if (!externalDestination && !loopDetected) {
    for (const block of allBlocks) {
      const m = matchPath(block.source, currentPath);
      if (!m.matched) continue;

      for (const h of block.headers) {
        const lower = h.name.toLowerCase();
        if (h.remove) {
          headerMap.delete(lower);
          continue;
        }
        const originTag = `${block.file}:${h.line} (${block.source})`;
        if (!headerMap.has(lower)) {
          headerMap.set(lower, { name: h.name, values: [h.value], sources: [originTag] });
        } else {
          const entry = headerMap.get(lower);
          if (block.format === "vercel.json") {
            entry.name = h.name;
            entry.values = [h.value];
            entry.sources = [originTag];
          } else {
            entry.values.push(h.value);
            entry.sources.push(originTag);
          }
        }
      }
    }
  }

  const headers = Array.from(headerMap.values()).map((entry) => ({
    name: entry.name,
    value: entry.values.join(", "),
    sources: entry.sources
  }));

  return {
    inputPath: normalizedInput,
    finalPath: currentPath,
    finalStatus,
    loopDetected,
    externalDestination,
    hops,
    headers
  };
}
