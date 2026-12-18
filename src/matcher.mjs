/**
 * Linear-time, ReDoS-proof URL path matcher, placeholder extractor,
 * destination template expander, and pattern subsumption checker.
 *
 * Never compiles untrusted user patterns into dynamic RegExp objects.
 */

const PLACEHOLDER_RE = /^:([A-Za-z_][A-Za-z0-9_]*)([*+]?)$/;

/**
 * Strip query string and fragment from a URL path for matching.
 * @param {string} rawPath
 * @returns {{ pathname: string, query: string, hash: string }}
 */
export function splitPathParts(rawPath) {
  let rest = rawPath;
  let hash = "";
  let query = "";

  const hashIdx = rest.indexOf("#");
  if (hashIdx !== -1) {
    hash = rest.slice(hashIdx);
    rest = rest.slice(0, hashIdx);
  }
  const qIdx = rest.indexOf("?");
  if (qIdx !== -1) {
    query = rest.slice(qIdx);
    rest = rest.slice(0, qIdx);
  }
  return { pathname: rest, query, hash };
}

/**
 * Normalize a pattern into path segments.
 * Handles common catch-all notations: `/*`, `/(.*)`, `/:path*`, `/**`.
 *
 * @param {string} pattern
 * @returns {Array<{ type: "literal"|"param"|"splat"|"glob", value: string, name?: string, modifier?: string }>}
 */
export function tokenizePattern(pattern) {
  const { pathname } = splitPathParts(pattern);
  let pathOnly = pathname;
  if (/^https?:\/\//i.test(pathOnly)) {
    try {
      pathOnly = new URL(pathOnly).pathname;
    } catch {
      // keep raw
    }
  }

  const trimmed = pathOnly.startsWith("/") ? pathOnly.slice(1) : pathOnly;
  if (trimmed === "") return [];

  const rawSegments = trimmed.split("/");
  const tokens = [];

  for (const seg of rawSegments) {
    if (seg === "*" || seg === "**" || seg === "(.*)" || seg === "(.+)") {
      tokens.push({
        type: "splat",
        value: seg,
        name: "splat",
        modifier: seg === "(.+)" ? "+" : "*"
      });
      continue;
    }

    const pMatch = PLACEHOLDER_RE.exec(seg);
    if (pMatch) {
      const [, name, mod] = pMatch;
      if (mod === "*" || mod === "+") {
        tokens.push({ type: "splat", value: seg, name, modifier: mod });
      } else {
        tokens.push({ type: "param", value: seg, name });
      }
      continue;
    }

    const inlineRegexParam = /^:([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$/.exec(seg);
    if (inlineRegexParam) {
      const [, name, inner] = inlineRegexParam;
      if (inner === ".*" || inner === ".+") {
        tokens.push({ type: "splat", value: seg, name, modifier: inner === ".+" ? "+" : "*" });
      } else {
        tokens.push({ type: "param", value: seg, name });
      }
      continue;
    }

    if (seg.includes("*")) {
      tokens.push({ type: "glob", value: seg });
      continue;
    }

    tokens.push({ type: "literal", value: seg });
  }

  return tokens;
}

/**
 * Linear-time single-segment wildcard matcher (`*` matches 0+ chars within segment).
 * Uses classic two-pointer O(n + m) algorithm (zero backtracking).
 *
 * @param {string} glob
 * @param {string} text
 * @returns {{ matched: boolean, captured: string }}
 */
function matchSegmentGlob(glob, text) {
  let g = 0;
  let t = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (t < text.length) {
    if (g < glob.length && glob[g] === text[t]) {
      g += 1;
      t += 1;
    } else if (g < glob.length && glob[g] === "*") {
      starIdx = g;
      matchIdx = t;
      g += 1;
    } else if (starIdx !== -1) {
      g = starIdx + 1;
      matchIdx += 1;
      t = matchIdx;
    } else {
      return { matched: false, captured: "" };
    }
  }
  while (g < glob.length && glob[g] === "*") {
    g += 1;
  }
  if (g !== glob.length) return { matched: false, captured: "" };

  const firstStar = glob.indexOf("*");
  const lastStar = glob.lastIndexOf("*");
  let captured = "";
  if (firstStar !== -1 && firstStar === lastStar) {
    const suffixLen = glob.length - firstStar - 1;
    captured = text.slice(firstStar, text.length - suffixLen);
  }
  return { matched: true, captured };
}

/**
 * Match a concrete request path against a route pattern in O(segments) time.
 *
 * @param {string} pattern
 * @param {string} concretePath
 * @returns {{ matched: boolean, params: Record<string, string> }}
 */
export function matchPath(pattern, concretePath) {
  const { pathname } = splitPathParts(concretePath);
  const tokens = tokenizePattern(pattern);
  const trimmed = pathname.startsWith("/") ? pathname.slice(1) : pathname;
  const segs = trimmed === "" ? [] : trimmed.split("/");

  const params = Object.create(null);

  if (tokens.length === 0) {
    return { matched: segs.length === 0, params };
  }

  let ti = 0;
  let si = 0;

  while (ti < tokens.length) {
    const tok = tokens[ti];

    if (tok.type === "splat") {
      if (ti === tokens.length - 1) {
        const rest = segs.slice(si);
        if (tok.modifier === "+" && rest.length === 0) {
          return { matched: false, params };
        }
        const captured = rest.join("/");
        params[tok.name || "splat"] = captured;
        params.splat = captured;
        return { matched: true, params };
      }

      const remainingTokens = tokens.length - ti - 1;
      const splitPoint = segs.length - remainingTokens;
      if (splitPoint < si || (tok.modifier === "+" && splitPoint === si)) {
        return { matched: false, params };
      }
      const captured = segs.slice(si, splitPoint).join("/");
      params[tok.name || "splat"] = captured;
      params.splat = captured;
      si = splitPoint;
      ti += 1;
      continue;
    }

    if (si >= segs.length) {
      return { matched: false, params };
    }

    if (tok.type === "param") {
      if (segs[si] === "") return { matched: false, params };
      params[tok.name] = segs[si];
      ti += 1;
      si += 1;
      continue;
    }

    if (tok.type === "glob") {
      const res = matchSegmentGlob(tok.value, segs[si]);
      if (!res.matched) return { matched: false, params };
      if (res.captured && !params.splat) params.splat = res.captured;
      ti += 1;
      si += 1;
      continue;
    }

    if (tok.value !== segs[si]) {
      return { matched: false, params };
    }
    ti += 1;
    si += 1;
  }

  if (si !== segs.length) {
    return { matched: false, params };
  }

  return { matched: true, params };
}

/**
 * Expand a destination template with captured parameters (`:splat`, `:name`, `:name*`).
 *
 * @param {string} destination
 * @param {Record<string, string>} params
 * @returns {string}
 */
export function applyDestination(destination, params) {
  return destination.replace(/:([A-Za-z_][A-Za-z0-9_]*)([*+]?)/g, (full, name) => {
    if (Object.prototype.hasOwnProperty.call(params, name)) {
      return params[name];
    }
    return full;
  });
}

/**
 * Extract all declared placeholders & splat presence from a source pattern.
 *
 * @param {string} source
 * @returns {{ hasSplat: boolean, splatCount: number, placeholders: string[], duplicatePlaceholders: string[] }}
 */
export function inspectSourcePlaceholders(source) {
  const { pathname } = splitPathParts(source);
  const tokens = tokenizePattern(pathname);
  const placeholders = [];
  const seen = new Set();
  const duplicatePlaceholders = [];
  let splatCount = 0;

  for (const tok of tokens) {
    if (tok.type === "splat") {
      splatCount += 1;
      if (tok.name && tok.name !== "splat") {
        if (seen.has(tok.name)) duplicatePlaceholders.push(tok.name);
        seen.add(tok.name);
        placeholders.push(tok.name);
      }
    } else if (tok.type === "glob") {
      const stars = (tok.value.match(/\*/g) || []).length;
      splatCount += stars;
    } else if (tok.type === "param" && tok.name) {
      if (seen.has(tok.name)) duplicatePlaceholders.push(tok.name);
      seen.add(tok.name);
      placeholders.push(tok.name);
    }
  }

  return {
    hasSplat: splatCount > 0,
    splatCount,
    placeholders,
    duplicatePlaceholders
  };
}

/**
 * Extract all placeholder references (`:name`, `:splat`) used in a destination template.
 * Ignores scheme colons (`https://`), ports (`:8080`), and IPv6 literals.
 *
 * @param {string} destination
 * @returns {string[]}
 */
export function extractDestinationPlaceholders(destination) {
  const cleaned = destination.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
  const found = [];
  const re = /:([A-Za-z_][A-Za-z0-9_]*)/g;
  let m;
  while ((m = re.exec(cleaned)) !== null) {
    found.push(m[1]);
  }
  return found;
}

/**
 * Check if an earlier pattern strictly or equivalently subsumes (shadows) a later pattern.
 * Used for deterministic ER008 shadowed-rule detection.
 *
 * @param {string} earlierPattern
 * @param {string} laterPattern
 * @returns {boolean}
 */
export function patternSubsumes(earlierPattern, laterPattern) {
  if (earlierPattern === laterPattern) return true;

  const eTokens = tokenizePattern(earlierPattern);
  const lTokens = tokenizePattern(laterPattern);

  if (eTokens.length === 1 && eTokens[0].type === "splat") {
    if (eTokens[0].modifier === "+" && lTokens.length === 0) return false;
    return true;
  }

  let i = 0;
  while (i < eTokens.length) {
    const et = eTokens[i];
    if (et.type === "splat" && i === eTokens.length - 1) {
      if (et.modifier === "+" && lTokens.length <= i) return false;
      return true;
    }
    if (i >= lTokens.length) return false;
    const lt = lTokens[i];

    if (et.type === "literal") {
      if (lt.type !== "literal" || lt.value !== et.value) return false;
    } else if (et.type === "param") {
      if (lt.type === "splat") return false;
    } else if (et.type === "glob") {
      if (lt.type === "literal") {
        if (!matchSegmentGlob(et.value, lt.value).matched) return false;
      } else if (lt.value !== et.value) {
        return false;
      }
    } else {
      return false;
    }
    i += 1;
  }

  return eTokens.length === lTokens.length;
}

/**
 * Synthesize a concrete sample path for a pattern (for cycle/chain probing).
 * @param {string} pattern
 * @returns {string}
 */
export function samplePathForPattern(pattern) {
  const { pathname } = splitPathParts(pattern);
  const tokens = tokenizePattern(pathname);
  if (tokens.length === 0) return "/";
  const parts = tokens.map((tok, idx) => {
    if (tok.type === "literal") return tok.value;
    if (tok.type === "param") return `sample_${tok.name || idx}`;
    if (tok.type === "splat") return "sample/path";
    if (tok.type === "glob") return tok.value.replace(/\*/g, "sample");
    return "sample";
  });
  return "/" + parts.join("/");
}
