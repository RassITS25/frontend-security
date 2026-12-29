# frontend-security skill

A reusable agent skill (with a zero-dependency portable static recon scanner) that hunts down, patches ("liquidates"), and reports website and front-end security vulnerabilities across React/Next.js, Vue/Nuxt, SvelteKit, Astro, Vite SPAs, and vanilla HTML/JS—without breaking legitimate public integrations or safe functional patterns.

## Structure

```text
frontend-security/
├── SKILL.md                                  # Trigger rules, recon + guardrails workflow, exceptions, Liquidation Report contract
├── scripts/
│   └── scan-frontend.mjs                     # Zero-dep portable scanner (Node >= 18, Deno >= 2, Bun) + built-in --self-test suite
├── references/
│   ├── vulnerability-catalog.md              # Normalized 12-domain OWASP/CWE detection, liquidation, exception table + URL helpers
│   └── headers-and-frameworks.md             # CSP, clickjacking, cookie, CORS, and framework header recipes
└── examples/
    └── before-after-liquidation.md           # Vulnerable portal + config refactored to secure code + model Liquidation Report
```

## Installation

Copy or symlink `frontend-security/` into your agent's skills directory:
- **Antigravity (project):** `<repo>/.agents/skills/frontend-security`
- **Antigravity (global):** `~/.gemini/config/skills/frontend-security`
- **Cross-runtime (`Codex`, `Gemini CLI`, `Copilot CLI`):** `~/.agents/skills/frontend-security`
- **Claude Code:** `~/.claude/skills/frontend-security`

- Ooor just say "intsall and save this skill: ***link to this repo***"

## Quick Scanner Usage

`scripts/scan-frontend.mjs` uses zero third-party packages and runs identically on Node, Deno, or Bun:

```bash
# Node.js (>= 18)
node frontend-security/scripts/scan-frontend.mjs ./path/to/web-project

# Deno (>= 2)
deno run --allow-read frontend-security/scripts/scan-frontend.mjs ./path/to/web-project
deno run --allow-read --allow-write --allow-env frontend-security/scripts/scan-frontend.mjs --self-test

# Bun
bun frontend-security/scripts/scan-frontend.mjs ./path/to/web-project

# Optional scan flags: --json (machine-readable output), --fail-on-findings (CI exit code 1)
```

## What It Liquidates (12 Front-End Threat Domains)

1. **DOM & Framework Raw HTML XSS** (`CWE-79`) — `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `{@html}`, `[innerHTML]`, custom HTML-stripper traps
2. **Dangerous URL Schemes & Open Redirects** (`CWE-79`, `CWE-601`) — `javascript:`/`data:` links, `//evil.com` & off-origin `returnTo`/`next` redirects
3. **Public Env, RSC Prop & Source-Map Secret Leaks** (`CWE-798`, `CWE-200`) — `NEXT_PUBLIC_*`/`VITE_*` secrets, committed `.env*` live keys, Next.js `'use client'` token prop RSC serialization, production source maps
4. **Insecure Client Token & PII Storage** (`CWE-922`, `CWE-522`) — `localStorage`/`sessionStorage`/URL query JWTs & credentials
5. **Client-Only Trust-Boundary Illusions** (`CWE-602`, `CWE-285`) — client-only admin checks, debug query flags, client price/discount overrides (`[SERVER ACTION REQUIRED]` escalation)
6. **Cross-Origin `postMessage` & Permissive CORS** (`CWE-345`, `CWE-942`) — wildcard `'*'` targets, missing `event.origin` checks, `*` + credentials CORS
7. **CSRF & Unsafe Cross-Site Mutations** (`CWE-352`) — cookie flags (`__Host-`, `HttpOnly`, `Secure`, `SameSite`), `Origin` verification, mutating `GET`s
8. **Missing CSP, Clickjacking & Browser Headers** (`CWE-693`, `CWE-1021`) — HTTP `Content-Security-Policy`, `frame-ancestors` (`<meta>` trap detection), `nosniff`, `Referrer-Policy`, `Permissions-Policy`, HSTS
9. **Dynamic Code Execution & Prototype Pollution** (`CWE-95`, `CWE-1321`) — `eval`, `new Function`, string timers, unguarded deep merges
10. **Third-Party CDN Scripts, Iframe Sandbox Bypass & Reverse Tabnabbing** (`CWE-829`, `CWE-1022`) — missing SRI, `allow-scripts` + `allow-same-origin` sandbox escape, `target="_blank"` without `noopener`
11. **Client File Uploads & Inline SVG Execution** (`CWE-434`, `CWE-79`) — inline user SVGs, client-only MIME checks
12. **Console, Error Boundary & Replay Leaks** (`CWE-532`, `CWE-209`) — token `console.log`, raw stack traces, unmasked sensitive inputs

## Reference Sources

1. OWASP — [OWASP Top 10 Web Application Security Risks](https://owasp.org/www-project-top-ten/)
2. OWASP — [Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
3. OWASP Cheat Sheet Series — [DOM based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html), [Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html), [HTML5 Security](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html), & [Unvalidated Redirects and Forwards](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
4. MDN Web Docs — [Web Security Guidelines](https://developer.mozilla.org/en-US/docs/Web/Security)
5. MITRE — [Common Weakness Enumeration (CWE)](https://cwe.mitre.org/)
