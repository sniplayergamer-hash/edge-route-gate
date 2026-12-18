# edge-route-gate

**Zero-dependency offline auditor, route simulator, and diff CI gate for Cloudflare Pages (`_redirects`, `_headers`), Netlify (`netlify.toml`, `_redirects`, `_headers`), and Vercel (`vercel.json`).**

Catch infinite redirect loops, multi-hop SEO chains, shadowed catch-all rules, protocol-relative open redirects, SSRF metadata proxies, CORS wildcard+credentials bugs, accidental site-wide `X-Robots-Tag: noindex`, and platform quota overflows before deploy — in milliseconds, 100% offline, with SARIF 2.1.0 and GitHub Actions support.

## Quick Start

Requires **Node.js 18+**. Runs directly from GitHub with zero third-party runtime dependencies:

```bash
# Audit all edge routing & header configs in the current repository
npx github:sniplayergamer-hash/edge-route-gate audit .

# Enforce strict mode (fail on warnings too) and emit SARIF 2.1.0
npx github:sniplayergamer-hash/edge-route-gate audit . --strict --sarif-out edge-route.sarif

# Trace how a URL resolves through redirects, rewrites, and merged response headers
npx github:sniplayergamer-hash/edge-route-gate explain /old-blog .

# Diff two config directories and fail CI if routes or security headers were dropped
npx github:sniplayergamer-hash/edge-route-gate diff ./old-config ./new-config --fail-on-breaking
```

Or clone and run locally:

```bash
git clone https://github.com/sniplayergamer-hash/edge-route-gate.git
cd edge-route-gate
node bin/edge-route-gate.mjs audit /path/to/your-site
npm test
```

## Real Example (Verified Output)

Given a Cloudflare Pages project with `_redirects` and `_headers`:

```text
# _redirects
/old-blog /mid-blog 301
/mid-blog /blog 301
/legacy/* /:splat 301
/* /index.html 200
/pricing /plans 301
```

```text
# _headers
/*
  Access-Control-Allow-Origin: *
  Access-Control-Allow-Credentials: true
  X-Robots-Tag: noindex
  X-Frame-Options: DENY
```

Running `audit`:

```text
$ npx github:sniplayergamer-hash/edge-route-gate audit . --platform cloudflare
_headers:3 [ER014] ERROR   Header block "/*" combines "Access-Control-Allow-Origin: *" with "Access-Control-Allow-Credentials: true" (rejected by browsers and a CORS misconfiguration).
_headers:4 [ER016] ERROR   Site-wide header "/*" sets "X-Robots-Tag: noindex", which de-indexes the entire site from search engines.
_redirects:1 [ER007] WARNING Multi-hop redirect chain (2 hops): /old-blog -> /mid-blog -> /blog; point directly to the final destination.
_redirects:3 [ER012] ERROR   Wildcard destination "/:splat" directly follows leading slash; a double-slash input (e.g. //evil.com) can trigger a protocol-relative open redirect.
_redirects:5 [ER010] WARNING Static rule "/pricing" appears after dynamic rule "/legacy/*" (line 3); place static redirects before dynamic ones.
_redirects:5 [ER010] ERROR   Rule "/pricing" is swallowed by earlier SPA/catch-all rewrite "/* -> /index.html" on line 4; move catch-all rules to the bottom.

Summary: 4 error(s), 2 warning(s), 0 note(s) across 2 file(s) (platform=cloudflare)
```

Tracing `/old-blog` with `explain`:

```text
$ npx github:sniplayergamer-hash/edge-route-gate explain /old-blog .
Input path   : /old-blog
Route trace  :
  1. /old-blog -> /mid-blog [301 redirect] (_redirects:1, pattern "/old-blog")
  2. /mid-blog -> /blog [301 redirect] (_redirects:2, pattern "/mid-blog")
  3. /blog -> /index.html [200 rewrite] (_redirects:4, pattern "/*")
Final path   : /index.html (status 200)
Headers      :
  Access-Control-Allow-Origin: *
  Access-Control-Allow-Credentials: true
  X-Robots-Tag: noindex
  X-Frame-Options: DENY
```

## GitHub Action

```yaml
name: Edge Route & Header Gate
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  edge-route-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - uses: sniplayergamer-hash/edge-route-gate@main
        with:
          path: "."
          platform: "auto"
          format: "github"
          strict: "false"
          sarif-out: "edge-route.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: edge-route.sarif
```

## Rules (`ER001`–`ER024`)

| Range | Category | What It Catches |
| --- | --- | --- |
| `ER001`–`ER005` | Syntax & Hygiene | Malformed `_redirects`/`_headers`/TOML/JSON, invalid HTTP status codes, UTF-8 BOM, bare-CR, NUL/C0/C1 control bytes, Trojan Source BiDi characters, `#fragment` in source paths, undefined `:placeholder` / `:splat` |
| `ER006`–`ER011` | Routing Graph & Order | Self-redirects (`A -> A`), multi-hop redirect loops (`A -> B -> A`), multi-hop chains (>1 hop), shadowed/unreachable rules, duplicates, SPA catch-all (`/*`) swallowing later routes, multiple splats or duplicate placeholders |
| `ER012`–`ER019` | Security (Routes & Headers) | Open redirects (`//`, `/\`, `\/`, `\\`, `https://trusted@evil`, `https://:host`, `/* /:splat`), plaintext `http://` & SSRF targets (`127.0.0.1`, `169.254.169.254`, `[::1]`, `[fd00::1]`, `metadata.google.internal`, decimal/hex IPv4), CORS `*` + `Credentials: true`, unsafe/stacked CSP (respects `! Content-Security-Policy` removal), site-wide `X-Robots-Tag: noindex`/`none`, header CRLF or hardcoded tokens, weak HSTS / `X-Frame-Options: ALLOWALL` / `Referrer-Policy: unsafe-url`, ineffective `! Header` removal |
| `ER020`–`ER024` | Platform Limits & Cross-File | Cloudflare Pages `_redirects` (2,000 static / 100 dynamic / 1,000-char line) & `_headers` (100 rules / 2,000-char line), Vercel `vercel.json` (2,048 redirects & legacy `routes` conflict), Netlify-only syntax on Cloudflare (`Country=`, `Cookie=`, query params, `301!`), redirect-before-headers interaction |

## Programmatic API (ESM)

```js
import { auditTarget, explainTarget, diffTargets } from "./src/index.mjs";

const audit = auditTarget("./public", { platform: "cloudflare", ignore: ["ER024"] });
console.log(audit.stats, audit.findings);

const trace = explainTarget("./public", "/old-blog");
console.log(trace.finalPath, trace.headers);

const diff = diffTargets("./v1", "./v2");
console.log(diff.hasBreakingChanges, diff.removedRedirects);
```

## Comparison with Existing Tools

| Tool | Platforms | Security & Loop Audit | Route Simulator (`explain`) | Structural `diff` | SARIF 2.1.0 & GH Action | Runtime Deps | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **edge-route-gate** | Cloudflare Pages, Netlify, Vercel | 24 rules (`ER001`–`ER024`) | Yes (redirects + merged headers) | Yes | Yes | **0** (Node 18+ stdlib) | Active |
| [kdeldycke/cloudflare-redirects-linter](https://github.com/kdeldycke/cloudflare-redirects-linter) | Cloudflare `_redirects` only | Partial syntax/glob | No | No | No | Python (`click-extra`) | Public archive |
| [netlify/netlify-redirect-parser](https://github.com/netlify/netlify-redirect-parser) | Netlify only | Parser only | No | No | No | Multiple npm deps | Internal lib |
| `@vercel/routing-utils` ([vercel/vercel](https://github.com/vercel/vercel)) | Vercel only | Schema/matcher helpers | No | No | No | Multiple npm deps (`path-to-regexp`) | Internal lib |
| [TicketWaveHQ/pages-to-caddy](https://github.com/TicketWaveHQ) | Cloudflare/Netlify -> Caddyfile | Translation validation only | No | No | No | Converter tool | Active |

## When to Use / When NOT to Use

**Use `edge-route-gate` when:**
- You deploy static or JAMstack sites to Cloudflare Pages, Netlify, or Vercel using `_redirects`, `_headers`, `netlify.toml`, or `vercel.json`.
- You want a fast, offline, zero-dependency CI gate (including GitHub Code Scanning SARIF) to catch redirect loops, open redirects, SSRF proxy targets, shadowed rules, and broken security headers before deployment.
- You want to preview how a URL resolves (`explain`) or detect accidentally deleted redirects / security headers in PRs (`diff --fail-on-breaking`).

**Do NOT use `edge-route-gate` when:**
- Your routing lives exclusively in imperative server/edge code (e.g., Next.js `middleware.ts`, Cloudflare Workers JS, Express/Fastify handlers) or Nginx/Apache `.htaccess` — this tool only analyzes declarative static/edge config files.
- You need live HTTP probing against a deployed production server (`edge-route-gate` is 100% offline and makes zero network requests).
- You want an auto-rewriter that mutates your routing files in place (route precedence and security headers require explicit human review).

## Security & Performance Design

- **ReDoS-proof:** Never compiles untrusted route patterns into dynamic `RegExp` objects; uses a linear-time two-pointer segment matcher.
- **Symlink & size safe:** Directory discovery skips symlinks, caps file reads at 5 MiB, and `--sarif-out` refuses writing through symlink targets or symlinked parent directories.
- **Secret redaction:** Hardcoded tokens or API keys found in headers are flagged (`ER017`) and automatically redacted as `[REDACTED]` in `explain` and `diff` outputs.
- **Fast at scale:** Static-rule `Map` indexing audits 2,500+ static redirect rules in ~200 ms.

## License

MIT — see [LICENSE](LICENSE).
