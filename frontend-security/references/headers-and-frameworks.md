# Browser Security Headers, CSP & Framework Hardening Recipes

Use these recipes when liquidating missing or broken header, cookie, CORS, and CSP configurations.

## Critical CSP & Framing Rules

1. **Never put `frame-ancestors`, `report-uri`, or `sandbox` inside `<meta http-equiv="Content-Security-Policy">`:** Browsers silently ignore `frame-ancestors` in `<meta>` tags, leaving the site vulnerable to clickjacking. Deliver security headers via HTTP responses (`next.config.*`, `middleware.ts`, `vercel.json`, `netlify.toml`, `_headers`, SvelteKit `kit.csp`, or Nuxt `routeRules`).
2. **Do not break framework hydration with blind `script-src 'self'`:**
   - **SSR frameworks emitting inline hydration scripts (Next.js, Nuxt, Astro SSR):** Prefer per-request **nonce CSP** in middleware (`script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`). If you can only edit static `next.config.*` headers during a hotfix, include explicit host allowlists (`'self' 'unsafe-inline'` + required providers like `https://js.stripe.com`) alongside strict `object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`, and note the middleware nonce upgrade path.
   - **Pure external-bundle SPAs (Vite React/Vue without inline `<script>`):** Drop `'unsafe-inline'` from `script-src` immediately (`script-src 'self'`).
3. **Never add `'unsafe-eval'` or wildcard `*` to `script-src` in production.**

---

## 1. Next.js (`next.config.mjs` Baseline + Nonce Middleware Path)

### Static Config Baseline (`next.config.mjs`)
Safe for immediate deployment without breaking Next.js hydration; adjust third-party hosts (`https://js.stripe.com`, etc.) to match actual integrations:

```js
/** @type {import('next').NextConfig} */
const cspHeader = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "img-src 'self' blob: data: https:",
  "font-src 'self' data:",
  "style-src 'self' 'unsafe-inline'",
  "script-src 'self' 'unsafe-inline' https://js.stripe.com",
  "connect-src 'self' https://api.stripe.com",
  "frame-src 'self' https://js.stripe.com https://hooks.stripe.com",
  'upgrade-insecure-requests',
].join('; ');

const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'Content-Security-Policy', value: cspHeader },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
          {
            key: 'Strict-Transport-Security',
            value: 'max-age=63072000; includeSubDomains; preload',
          },
        ],
      },
    ];
  },
};

export default nextConfig;
```

### Per-Request Nonce Upgrade (`middleware.ts`)
When full dynamic rendering is enabled, generate `const nonce = Buffer.from(crypto.randomUUID()).toString('base64')` per request in `middleware.ts`, replace `'unsafe-inline'` in `script-src` with `'nonce-${nonce}' 'strict-dynamic'`, and pass `x-nonce` on request headers so Next.js stamps hydration scripts automatically.

---

## 2. Static SPAs — Vite / React / Vue (`vercel.json`, `netlify.toml`, `_headers`)

### `vercel.json`
```json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        {
          "key": "Content-Security-Policy",
          "value": "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data: https:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; upgrade-insecure-requests"
        },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" },
        { "key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload" }
      ]
    }
  ]
}
```

### Cloudflare Pages / Netlify `public/_headers`
```text
/*
  Content-Security-Policy: default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; upgrade-insecure-requests
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
```

Also ensure `vite.config.ts` does **not** set `build: { sourcemap: true }` or `'inline'` for public deployments.

---

## 3. SvelteKit (`svelte.config.js` Built-In Nonce/Hash CSP)

SvelteKit automatically computes SHA-256 hashes for prerendered pages and nonces for SSR pages:

```js
export default {
  kit: {
    csp: {
      mode: 'auto',
      directives: {
        'default-src': ['self'],
        'base-uri': ['self'],
        'object-src': ['none'],
        'frame-ancestors': ['none'],
        'script-src': ['self'],
      },
    },
  },
};
```

Pair with `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy` in `src/hooks.server.ts`.

---

## 4. Vue / Nuxt 3 (`nuxt.config.ts`)

```ts
export default defineNuxtConfig({
  sourcemap: { client: false, server: true },
  routeRules: {
    '/**': {
      headers: {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
        'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
        'Content-Security-Policy':
          "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; upgrade-insecure-requests",
      },
    },
  },
});
```

---

## 5. Session Cookie, CSRF & BFF Endpoint Checklist

- **Session Cookie Attributes:**
  `Set-Cookie: __Host-session=<opaque-id>; Path=/; Secure; HttpOnly; SameSite=Lax`
  (`__Host-` prefix forces `Secure`, `Path=/`, and forbids `Domain=` subdomain cookie tossing.)
- **CSRF Defense on Cookie-Authenticated Mutations (`POST`/`PUT`/`PATCH`/`DELETE`):**
  1. Reject state-mutating `GET` requests.
  2. Require `Content-Type: application/json` (blocks cross-site `<form>` simple requests).
  3. Verify `request.headers.get('origin') === EXPECTED_ORIGIN` (and check `Sec-Fetch-Site` is `'same-origin'` when present).
- **Credentialed CORS Allowlist:**
  Never pair `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`. Check `ALLOWED_ORIGINS.has(origin)`, echo that exact `origin`, and set `Vary: Origin`.
