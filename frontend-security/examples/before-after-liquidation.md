# Before & After: Front-End Vulnerability Liquidation

This example liquidates 6 interlocking security vulnerabilities across an account & billing portal (`AccountPortal.tsx`, `.env.production`, `next.config.mjs`) while **explicitly preserving safe functional patterns**:
- Preserves the public Stripe publishable key (`NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_...`).
- Preserves static SEO Organization JSON-LD structured data escaped with `.replace(/</g, '\\u003c')`.
- Removes client-side price-override authority (`applyZeroPriceCheckout`) and escalates missing backend verification clearly instead of leaving a bypassable `if (profile.role === 'admin')` React check.

---

## Before (Vulnerable Front-End Module & Config)

### `.env.production`
```dotenv
NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_51PublicSafe123
NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_51TestSecret999
NEXT_PUBLIC_WEBHOOK_SIGNING_SECRET=whsec_987654321secret
```

### `next.config.mjs`
```js
/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  productionBrowserSourceMaps: true,
};

export default nextConfig;
```

### `AccountPortal.tsx`
```tsx
'use client';

import React, { useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';

export const STRIPE_PUBLIC_KEY = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;

const ORG_SCHEMA = {
  '@context': 'https://schema.org',
  '@type': 'Organization',
  name: 'Acme Cloud Billing',
  url: 'https://acme.example',
};

export interface UserProfile {
  id: string;
  email: string;
  role: 'member' | 'admin';
  bioHtml: string;
  websiteUrl: string;
}

export function AccountPortal({
  profile,
  initialJwt,
  applyZeroPriceCheckout,
}: {
  profile: UserProfile;
  initialJwt?: string;
  applyZeroPriceCheckout: () => void;
}) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [activePlan, setActivePlan] = useState<string>('pro');
  const [refundStatus, setRefundStatus] = useState<string>('');

  useEffect(() => {
    if (initialJwt) {
      localStorage.setItem('session_jwt', initialJwt);
    }
    const token = localStorage.getItem('session_jwt');
    console.log('Loaded session token:', token, profile.email);

    if (token && window.parent !== window) {
      window.parent.postMessage({ type: 'SESSION_SYNC', jwt: token }, '*');
    }

    const onMessage = (event: MessageEvent) => {
      if (event.data && event.data.plan) {
        setActivePlan(event.data.plan);
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [initialJwt, profile.email]);

  const handleContinue = () => {
    const returnTo = searchParams.get('returnTo') || '/dashboard';
    router.push(returnTo);
  };

  const handleInstantRefund = async (chargeId: string) => {
    const res = await fetch('https://api.stripe.com/v1/refunds', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ charge: chargeId }),
    });
    setRefundStatus(res.ok ? 'Refunded' : 'Failed');
  };

  const isPrivileged =
    profile.role === 'admin' || searchParams.get('debugAdmin') === '1';

  return (
    <main className="mx-auto max-w-2xl p-6">
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{
          __html: JSON.stringify(ORG_SCHEMA).replace(/</g, '\\u003c'),
        }}
      />

      <header className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Account Portal ({activePlan})</h1>
        <span className="text-xs text-neutral-500">
          Stripe key: {STRIPE_PUBLIC_KEY?.slice(0, 10)}
        </span>
      </header>

      <section className="mt-4">
        <h2 className="text-sm font-medium">Public Bio Preview</h2>
        <div
          className="prose mt-2"
          dangerouslySetInnerHTML={{
            __html: profile.bioHtml,
          }}
        />
        <a
          href={profile.websiteUrl}
          target="_blank"
          className="mt-2 inline-block text-blue-600 underline"
        >
          Visit personal website
        </a>
      </section>

      {isPrivileged && (
        <section className="mt-6 rounded border p-4">
          <h2 className="text-sm font-semibold">Admin Controls</h2>
          <button
            type="button"
            onClick={() => applyZeroPriceCheckout()}
            className="mt-2 rounded bg-black px-3 py-1.5 text-white"
          >
            Override Checkout Price to $0
          </button>
          <button
            type="button"
            onClick={() => handleInstantRefund('ch_latest')}
            className="ml-2 mt-2 rounded border px-3 py-1.5"
          >
            Issue Instant Refund ({refundStatus || 'Ready'})
          </button>
        </section>
      )}

      <footer className="mt-6">
        <button
          type="button"
          onClick={handleContinue}
          className="rounded bg-blue-600 px-4 py-2 text-white"
        >
          Continue
        </button>
      </footer>
    </main>
  );
}
```

---

## After (Liquidated, Functional Signals Intact)

### `.env.production`
```dotenv
# Preserved: Stripe publishable key is intended for client bundle initialization
NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_51PublicSafe123

# Server-only secrets must NOT use NEXT_PUBLIC_ and must NOT be hardcoded in tracked files.
# Inject STRIPE_SECRET_KEY and WEBHOOK_SIGNING_SECRET at runtime from deployment secret manager.
```

### `next.config.mjs`
```js
/** @type {import('next').NextConfig} */
const cspHeader = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'self'",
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
          { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
          {
            // Append "; includeSubDomains; preload" only after confirming every subdomain serves HTTPS
            key: 'Strict-Transport-Security',
            value: 'max-age=31536000',
          },
        ],
      },
    ];
  },
};

export default nextConfig;
```

### `AccountPortal.tsx`
```tsx
'use client';

import React, { useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';

export const STRIPE_PUBLIC_KEY = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;

const ORG_SCHEMA = {
  '@context': 'https://schema.org',
  '@type': 'Organization',
  name: 'Acme Cloud Billing',
  url: 'https://acme.example',
};

const ALLOWED_PLANS = new Set(['free', 'pro', 'enterprise']);
const CHARGE_ID_RE = /^(?:ch|py)_[A-Za-z0-9]{6,64}$/;

export interface UserProfile {
  id: string;
  email: string;
  role: 'member' | 'admin';
  bioText: string;
  websiteUrl: string;
}

function getSafeExternalUrl(raw: string): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function getSafeInternalRedirect(raw: string | null, baseOrigin: string): string {
  if (!raw) return '/dashboard';
  if (
    !raw.startsWith('/') ||
    raw.startsWith('//') ||
    raw.includes('\\') ||
    /[\u0000-\u001f\u007f]/.test(raw)
  ) {
    return '/dashboard';
  }
  try {
    const resolved = new URL(raw, baseOrigin);
    if (resolved.origin !== baseOrigin) return '/dashboard';
    return `${resolved.pathname}${resolved.search}${resolved.hash}`;
  } catch {
    return '/dashboard';
  }
}

export function AccountPortal({ profile }: { profile: UserProfile }) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [activePlan, setActivePlan] = useState<string>('pro');
  const [refundStatus, setRefundStatus] = useState<string>('');

  useEffect(() => {
    // Clean up any legacy token previously persisted in Web Storage
    try {
      localStorage.removeItem('session_jwt');
    } catch {
      // Storage unavailable
    }

    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const plan =
        typeof event.data === 'object' && event.data !== null ? event.data.plan : null;
      if (typeof plan === 'string' && ALLOWED_PLANS.has(plan)) {
        setActivePlan(plan);
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, []);

  const handleContinue = () => {
    router.push(getSafeInternalRedirect(searchParams.get('returnTo'), window.location.origin));
  };

  const handleInstantRefund = async (chargeId: string) => {
    if (!CHARGE_ID_RE.test(chargeId)) {
      setRefundStatus('Invalid charge');
      return;
    }
    const res = await fetch('/api/admin/refunds', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chargeId }),
    });
    setRefundStatus(res.ok ? 'Refunded' : 'Failed');
  };

  const safeWebsiteUrl = getSafeExternalUrl(profile.websiteUrl);
  const showAdminSection = profile.role === 'admin';

  return (
    <main className="mx-auto max-w-2xl p-6">
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{
          __html: JSON.stringify(ORG_SCHEMA).replace(/</g, '\\u003c'),
        }}
      />

      <header className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Account Portal ({activePlan})</h1>
        <span className="text-xs text-neutral-500">
          Stripe key: {STRIPE_PUBLIC_KEY?.slice(0, 10)}
        </span>
      </header>

      <section className="mt-4">
        <h2 className="text-sm font-medium">Public Bio Preview</h2>
        <p className="prose mt-2 whitespace-pre-line">{profile.bioText}</p>
        {safeWebsiteUrl && (
          <a
            href={safeWebsiteUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="mt-2 inline-block text-blue-600 underline"
          >
            Visit personal website
          </a>
        )}
      </section>

      {showAdminSection && (
        <section className="mt-6 rounded border p-4">
          <h2 className="text-sm font-semibold">Admin Controls</h2>
          <button
            type="button"
            onClick={() => handleInstantRefund('ch_123456')}
            className="mt-2 rounded border px-3 py-1.5"
          >
            Issue Instant Refund ({refundStatus || 'Ready'})
          </button>
        </section>
      )}

      <footer className="mt-6">
        <button
          type="button"
          onClick={handleContinue}
          className="rounded bg-blue-600 px-4 py-2 text-white"
        >
          Continue
        </button>
      </footer>
    </main>
  );
}
```

---

## Vulnerability Liquidation Report (Model Output)

### 1. Executive Counts
- **Liquidated in Code:** `8` (`Critical: 2`, `High: 4`, `Medium: 1`, `Low: 1`)
- **Server Action Required:** `3`
- **Preserved Safe Exceptions:** `2`

### 2. Liquidated Vulnerabilities

| ID & Vulnerability | Severity & Standard | Location | Vulnerable Mechanism | How It Was Liquidated |
|---|---|---|---|---|
| **VULN-01:** Public & committed Stripe/webhook secret leakage | **Critical** · `CWE-798` · OWASP A02 | `.env.production:2-3`, `AccountPortal.tsx:66` | `NEXT_PUBLIC_STRIPE_SECRET_KEY` (`sk_live_*`) and `NEXT_PUBLIC_WEBHOOK_SIGNING_SECRET` (`whsec_*`) were bundled into public client JS and committed to Git. | Removed `NEXT_PUBLIC_` secret references from client fetch, purged live credentials from `.env.production` in favor of runtime secret-manager injection, and delegated refunds to `/api/admin/refunds`. |
| **VULN-02:** Stored DOM XSS in bio preview | **Critical** · `CWE-79` · OWASP A03 | `AccountPortal.tsx:96-99` | Untrusted `profile.bioHtml` rendered straight into `dangerouslySetInnerHTML`. | Replaced raw HTML sink with React auto-escaped text rendering (`{profile.bioText}`) (or sanitize server-side / with `DOMPurify` when rich markup is required). |
| **VULN-03:** JWT leakage via `localStorage`, RSC client prop, `console.log`, and wildcard `postMessage` | **High** · `CWE-922`, `CWE-200`, `CWE-532`, `CWE-345` · OWASP A07 | `AccountPortal.tsx:25,38-46` | `initialJwt` serialized into `'use client'` RSC flight HTML, saved in XSS-readable `localStorage`, logged to console, and broadcast via `postMessage(..., '*')`. | Removed `initialJwt` prop from `'use client'` boundary, added legacy `localStorage.removeItem('session_jwt')` cleanup, deleted token `console.log`, and removed wildcard token `postMessage`. |
| **VULN-04:** Unverified `postMessage` listener | **High** · `CWE-345` · OWASP A01 | `AccountPortal.tsx:48-53` | Any cross-origin window/iframe could spoof `event.data.plan` without an `event.origin` check. | Enforced `event.origin === window.location.origin` and validated `plan` against `ALLOWED_PLANS`. |
| **VULN-05:** Open redirect in `returnTo` query parameter | **High** · `CWE-601` · OWASP A01 | `AccountPortal.tsx:57-59` | `router.push(searchParams.get('returnTo'))` allowed `//evil.example` and off-origin phishing redirects. | Wrapped `returnTo` in `getSafeInternalRedirect()`, requiring a single leading `/`, rejecting `//`, `\`, and control chars, and verifying `resolved.origin === window.location.origin`. |
| **VULN-06:** Client-side `?debugAdmin=1` & `$0` checkout price override | **High** · `CWE-602` · OWASP A01 | `AccountPortal.tsx:26,74-75,113-118` | Any user appending `?debugAdmin=1` or invoking `applyZeroPriceCheckout` in DevTools triggered admin UI and client price override. | Deleted `debugAdmin` backdoor and removed `applyZeroPriceCheckout` prop/button entirely from client code; escalated server verification below. |
| **VULN-07:** Unvalidated `href={profile.websiteUrl}` (`javascript:` XSS) & missing `noopener` | **Medium / Low** · `CWE-79`, `CWE-1022` · OWASP A03 | `AccountPortal.tsx:101-107` | Arbitrary `javascript:` URIs executed on click, and `target="_blank"` omitted `rel="noopener noreferrer"`. | Validated `profile.websiteUrl` via `getSafeExternalUrl()` (`https:`/`http:` only via `new URL()`) and added `rel="noopener noreferrer"`. |
| **VULN-08:** Production source maps enabled & missing browser security headers | **Medium** · `CWE-200`, `CWE-693`, `CWE-1021` · OWASP A05 | `next.config.mjs:4` | `productionBrowserSourceMaps: true` exposed full client source in production, and no CSP/clickjacking/nosniff headers were sent. | Disabled `productionBrowserSourceMaps` and configured HTTP `Content-Security-Policy` (including `frame-ancestors 'self'` and Stripe host allowlists), `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and HSTS. |

### 3. Server-Boundary Escalations (`[SERVER ACTION REQUIRED]`)
1. **Rotate compromised credentials immediately:** Both `sk_live_51TestSecret999` and `whsec_987654321secret` were committed and exposed via `NEXT_PUBLIC_*`; revoke and rotate them in the Stripe Dashboard and store replacements only in the server secret manager (`STRIPE_SECRET_KEY`, `WEBHOOK_SIGNING_SECRET`).
2. **Implement authenticated `/api/admin/refunds` server handler:** Must read the session from an `HttpOnly; Secure; SameSite=Lax` cookie, verify `Origin === EXPECTED_ORIGIN`, confirm `session.user.role === 'admin'` from the server database/session store, and call Stripe server-side.
3. **Verify server-only checkout pricing:** Ensure checkout/order endpoints compute prices and admin discounts strictly on the server from product/coupon IDs and ignore any client-supplied price or override flags.

### 4. Preserved Safe Exceptions & Residual Gaps
- **Preserved:** `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_51PublicSafe123` (intended public Stripe client identifier).
- **Preserved:** `<script type="application/ld+json">` static `ORG_SCHEMA` serialized with `.replace(/</g, '\\u003c')` (prevents `</script>` breakout while keeping SEO schema intact).
- **Residual Gap:** `next.config.mjs` uses static host-allowlist CSP (`'unsafe-inline'` on `script-src` for Next.js hydration); upgrade to per-request nonces in `middleware.ts` if strict inline-script blocking is required.
