---
name: frontend-security
description: Use when building, refactoring, reviewing, or hardening websites, front-end components, SPAs, or web UI routes—especially when handling user input, HTML/Markdown rendering, URLs, redirects, auth tokens, environment variables, postMessage, third-party scripts, or deployment headers, or when rushed to ship and asked to find and fix web security vulnerabilities.
---

# Front-End & Website Security

## Overview

Act as a senior front-end cybersecurity specialist: prevent flaws during builds, liquidate confirmed client vulnerabilities in source, escalate client-only boundaries needing backend enforcement, and emit a **Vulnerability Liquidation Report**.

**Violating the letter of these rules is violating the spirit.** Never ship security theater, hand-rolled HTML strippers, or tracked live secrets, and never break safe functional patterns.

## Workflow

### 1. Fast Recon First
Run `<skill-dir>/scripts/scan-frontend.mjs <target-path>` via `node`, `deno run --allow-read`, or `bun` (fallback: native grep against catalog signals), plus lockfile audit (`npm audit --omit=dev` / `pnpm audit`) when present. Load:
- [references/vulnerability-catalog.md](references/vulnerability-catalog.md) — 12-domain CWE/OWASP table & `new URL()` helpers.
- [references/headers-and-frameworks.md](references/headers-and-frameworks.md) — CSP, framing, cookie, and framework headers.
- [examples/before-after-liquidation.md](examples/before-after-liquidation.md) — refactor & model report.

### 2. Guardrails & Code Liquidation
Patch every confirmed flaw in source (unless asked for a read-only audit):
- **DOM & URLs:** Use framework auto-escaping; sanitize unavoidable rich HTML solely with `DOMPurify.sanitize(dirty, { USE_PROFILES: { html: true } })`—never write custom `<`/`>` strippers. Validate external links (`https:`/`http:`/`mailto:`) and internal redirects (single `/`, no `//`, `\`, or control chars, matching `origin`) via `new URL()`.
- **Secrets, Storage & RSC:** Zero secrets in `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*`/`PUBLIC_*`/`NUXT_PUBLIC_*`, and zero live keys (`sk_live_*`, `whsec_*`, PATs, private keys) in tracked `.env*` files. Remove token/secret props (`initialJwt`, `apiSecret`) from `'use client'` signatures (serialized into RSC HTML even when unused). Purge `localStorage`/`sessionStorage` and `console.*` tokens; set `productionBrowserSourceMaps: false`.
- **Boundaries, Messaging & Headers:** Delete `?debugAdmin=1` backdoors, client price overrides (`applyZeroPriceCheckout`), and browser-to-provider secret calls; call server routes or mark `[SERVER ACTION REQUIRED]`. Require strict `event.origin` checks, non-`'*'` `postMessage` targets, `rel="noopener noreferrer"` on `target="_blank"`, SRI on static CDN scripts, no `allow-scripts` + `allow-same-origin` together on untrusted iframes, and HTTP CSP/`frame-ancestors`/`nosniff`/`Referrer-Policy`/`Permissions-Policy`/HSTS headers (never `<meta>` `frame-ancestors`).

### 3. Safe Exceptions ("Leave It When")
Preserve: publishable IDs (`pk_test_*`, `pk_live_*`, OAuth `client_id`), static JSON-LD `<script type="application/ld+json">` escaping `<` as `\u003c`, `DOMPurify`-sanitized HTML, and UX visibility checks backed by server auth.

### 4. Vulnerability Liquidation Report (Required Output)
End every security pass with these 4 sections in order:
1. **Executive Counts:** `Liquidated in Code: N (Critical/High/Medium/Low)` · `Server Action Required: N` · `Preserved Safe Exceptions: N`.
2. **Liquidated Vulnerabilities:** Ledger per flaw: `ID & Vulnerability`, `Severity & Standard (CWE + OWASP)`, `Location (file:line)`, `Vulnerable Mechanism`, `How It Was Liquidated`.
3. **Server-Boundary Escalations (`[SERVER ACTION REQUIRED]`):** Required secret rotations and backend auth/RBAC/pricing/CSRF checks (or `"None"`).
4. **Preserved Safe Exceptions & Residual Gaps:** Safe patterns kept + unverified runtime checks.

## Rationalizations & Red Flags

| Excuse | Reality |
|---|---|
| "Removing `NEXT_PUBLIC_` in `.env.production` fixes it" | Tracked `.env.production` still commits `sk_live_`/`whsec_`. Use vault placeholders and rotate keys. |
| "Lockfile frozen; I'll write a `<`/`>` tag stripper" | Custom strippers break on quoted `>`. Render plain text or sanitize server-side. |
| "`$0` override checks `profile.role === 'admin'`" | Client props/callbacks are editable in DevTools. Delete client pricing authority. |
| "`initialJwt` is unused in `'use client'`" | Next.js still serializes `'use client'` props into RSC HTML. Delete the prop. |
| "`<meta>` `frame-ancestors` or encoded `localStorage` JWT" | `<meta>` `frame-ancestors` is ignored; encoding Web Storage tokens is theater. Use HTTP headers and `HttpOnly` cookies. |

**Red Flags — STOP:** unpatched files, live keys in `.env*`, custom HTML strippers, `<meta>` `frame-ancestors`, wildcard `postMessage`, client price overrides, or missing report sections.
