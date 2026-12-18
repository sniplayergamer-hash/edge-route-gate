/**
 * Structural diff engine (`diff <old> <new>`) comparing two edge routing/header
 * configs to catch accidentally removed redirects (SEO regressions), changed
 * destinations/status codes, and dropped security headers.
 */

const SECURITY_HEADERS = new Set([
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy",
  "cross-origin-embedder-policy",
  "cross-origin-resource-policy"
]);

function ruleKey(r) {
  return `${r.kind}::${r.source}`;
}

function headerBlockKey(b, h) {
  return `${b.source}::${h.name.toLowerCase()}`;
}

/**
 * Compute structural diff between two sets of parsed config files.
 *
 * @param {Array<object>} oldParsed
 * @param {Array<object>} newParsed
 * @returns {{
 *   removedRedirects: Array<object>,
 *   addedRedirects: Array<object>,
 *   changedRedirects: Array<object>,
 *   removedSecurityHeaders: Array<object>,
 *   changedHeaders: Array<object>,
 *   addedHeaders: Array<object>,
 *   hasBreakingChanges: boolean
 * }}
 */
export function diffConfigs(oldParsed, newParsed) {
  const oldRules = new Map();
  const newRules = new Map();

  for (const pf of oldParsed) {
    for (const r of pf.rules || []) {
      if (!oldRules.has(ruleKey(r))) oldRules.set(ruleKey(r), r);
    }
  }
  for (const pf of newParsed) {
    for (const r of pf.rules || []) {
      if (!newRules.has(ruleKey(r))) newRules.set(ruleKey(r), r);
    }
  }

  const removedRedirects = [];
  const addedRedirects = [];
  const changedRedirects = [];

  for (const [key, oldR] of oldRules) {
    if (!newRules.has(key)) {
      removedRedirects.push({
        source: oldR.source,
        destination: oldR.destination,
        status: oldR.status,
        file: oldR.file,
        line: oldR.line
      });
    } else {
      const newR = newRules.get(key);
      if (oldR.destination !== newR.destination || oldR.status !== newR.status) {
        changedRedirects.push({
          source: oldR.source,
          oldDestination: oldR.destination,
          newDestination: newR.destination,
          oldStatus: oldR.status,
          newStatus: newR.status
        });
      }
    }
  }

  for (const [key, newR] of newRules) {
    if (!oldRules.has(key)) {
      addedRedirects.push({
        source: newR.source,
        destination: newR.destination,
        status: newR.status,
        file: newR.file,
        line: newR.line
      });
    }
  }

  const oldHeaders = new Map();
  const newHeaders = new Map();

  for (const pf of oldParsed) {
    for (const b of pf.blocks || []) {
      for (const h of b.headers || []) {
        if (h.remove) continue;
        oldHeaders.set(headerBlockKey(b, h), { source: b.source, name: h.name, value: h.value });
      }
    }
  }
  for (const pf of newParsed) {
    for (const b of pf.blocks || []) {
      for (const h of b.headers || []) {
        if (h.remove) continue;
        newHeaders.set(headerBlockKey(b, h), { source: b.source, name: h.name, value: h.value });
      }
    }
  }

  const removedSecurityHeaders = [];
  const changedHeaders = [];
  const addedHeaders = [];

  for (const [key, oldH] of oldHeaders) {
    if (!newHeaders.has(key)) {
      if (SECURITY_HEADERS.has(oldH.name.toLowerCase())) {
        removedSecurityHeaders.push(oldH);
      }
    } else {
      const newH = newHeaders.get(key);
      if (oldH.value !== newH.value) {
        changedHeaders.push({
          source: oldH.source,
          name: oldH.name,
          oldValue: oldH.value,
          newValue: newH.value
        });
      }
    }
  }

  for (const [key, newH] of newHeaders) {
    if (!oldHeaders.has(key)) {
      addedHeaders.push(newH);
    }
  }

  const hasBreakingChanges = removedRedirects.length > 0 || removedSecurityHeaders.length > 0;

  return {
    removedRedirects,
    addedRedirects,
    changedRedirects,
    removedSecurityHeaders,
    changedHeaders,
    addedHeaders,
    hasBreakingChanges
  };
}
