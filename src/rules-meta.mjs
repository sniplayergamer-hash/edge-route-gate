/**
 * Metadata catalog for all 24 edge-route-gate rules (ER001-ER024).
 * Used by the analyzer, CLI, and SARIF 2.1.0 formatter.
 */

export const RULES = Object.freeze({
  ER001: {
    id: "ER001",
    name: "syntax-or-schema-error",
    defaultSeverity: "error",
    shortDescription: "Invalid syntax or schema in edge routing/header config"
  },
  ER002: {
    id: "ER002",
    name: "invalid-status-code",
    defaultSeverity: "error",
    shortDescription: "Invalid or unsupported HTTP status code"
  },
  ER003: {
    id: "ER003",
    name: "encoding-or-trojan-source",
    defaultSeverity: "error",
    shortDescription: "BOM, bare-CR, control byte, or Trojan Source BiDi character"
  },
  ER004: {
    id: "ER004",
    name: "source-url-fragment",
    defaultSeverity: "warning",
    shortDescription: "URL fragment (#...) in source path is never sent to the edge"
  },
  ER005: {
    id: "ER005",
    name: "undefined-placeholder-or-splat",
    defaultSeverity: "error",
    shortDescription: "Destination references an undefined :placeholder or :splat"
  },
  ER006: {
    id: "ER006",
    name: "redirect-loop",
    defaultSeverity: "error",
    shortDescription: "Self-redirect or multi-hop redirect cycle detected"
  },
  ER007: {
    id: "ER007",
    name: "redirect-chain",
    defaultSeverity: "warning",
    shortDescription: "Multi-hop redirect chain (>1 hop) hurts SEO and latency"
  },
  ER008: {
    id: "ER008",
    name: "shadowed-rule",
    defaultSeverity: "warning",
    shortDescription: "Rule is shadowed and unreachable due to an earlier broader rule"
  },
  ER009: {
    id: "ER009",
    name: "duplicate-rule",
    defaultSeverity: "warning",
    shortDescription: "Duplicate redirect rule for the same source path"
  },
  ER010: {
    id: "ER010",
    name: "dynamic-or-spa-order",
    defaultSeverity: "warning",
    shortDescription: "Dynamic or SPA catch-all rule appears before static rules"
  },
  ER011: {
    id: "ER011",
    name: "multiple-splats-or-duplicate-param",
    defaultSeverity: "error",
    shortDescription: "Multiple splats (*) or duplicate placeholder names in one source"
  },
  ER012: {
    id: "ER012",
    name: "open-redirect-risk",
    defaultSeverity: "error",
    shortDescription: "Potential open redirect via protocol-relative URL, dynamic host, or unsafe scheme"
  },
  ER013: {
    id: "ER013",
    name: "insecure-or-ssrf-destination",
    defaultSeverity: "error",
    shortDescription: "Plaintext http:// external target or localhost/private-IP SSRF destination"
  },
  ER014: {
    id: "ER014",
    name: "cors-wildcard-credentials",
    defaultSeverity: "error",
    shortDescription: "CORS wildcard origin combined with Access-Control-Allow-Credentials: true"
  },
  ER015: {
    id: "ER015",
    name: "unsafe-or-duplicate-csp",
    defaultSeverity: "warning",
    shortDescription: "Unsafe Content-Security-Policy directive or stacked duplicate CSP headers"
  },
  ER016: {
    id: "ER016",
    name: "sitewide-noindex",
    defaultSeverity: "error",
    shortDescription: "Site-wide X-Robots-Tag noindex/none blocks search engine indexing"
  },
  ER017: {
    id: "ER017",
    name: "header-injection-or-secret",
    defaultSeverity: "error",
    shortDescription: "Header contains CRLF/control characters or hardcoded secret material"
  },
  ER018: {
    id: "ER018",
    name: "weak-security-header",
    defaultSeverity: "warning",
    shortDescription: "Weak HSTS max-age, X-Frame-Options ALLOWALL, or unsafe Referrer-Policy"
  },
  ER019: {
    id: "ER019",
    name: "ineffective-header-removal",
    defaultSeverity: "warning",
    shortDescription: "Header removal (! Name) has no earlier matching rule to remove"
  },
  ER020: {
    id: "ER020",
    name: "cloudflare-redirects-limit",
    defaultSeverity: "error",
    shortDescription: "Cloudflare Pages _redirects limit exceeded (2000 static / 100 dynamic / 1000 chars)"
  },
  ER021: {
    id: "ER021",
    name: "cloudflare-headers-limit",
    defaultSeverity: "error",
    shortDescription: "Cloudflare Pages _headers limit exceeded (100 rules / 2000 chars per line)"
  },
  ER022: {
    id: "ER022",
    name: "vercel-config-limit-or-conflict",
    defaultSeverity: "error",
    shortDescription: "Vercel redirect limit (>2048) exceeded or legacy routes mixed with modern fields"
  },
  ER023: {
    id: "ER023",
    name: "cloudflare-unsupported-feature",
    defaultSeverity: "error",
    shortDescription: "Netlify-only redirect syntax is ignored or unsupported on Cloudflare Pages"
  },
  ER024: {
    id: "ER024",
    name: "redirect-precedes-headers",
    defaultSeverity: "note",
    shortDescription: "Redirect matches the same path as a header block; headers are skipped on redirect"
  }
});

export const VALID_RULE_IDS = new Set(Object.keys(RULES));
