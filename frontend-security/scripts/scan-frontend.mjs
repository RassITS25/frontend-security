#!/usr/bin/env node
// Portable zero-dependency front-end security static recon scanner.
// Runs identically on Node >= 18, Deno >= 2 (`deno run --allow-read`), and Bun.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

export const HELP_TEXT =
  'Usage:\n' +
  '  node scan-frontend.mjs [targetDir] [--json] [--fail-on-findings] [--self-test]\n' +
  '  deno run --allow-read scan-frontend.mjs [targetDir] [--json] [--fail-on-findings]\n' +
  '  deno run --allow-read --allow-write --allow-env scan-frontend.mjs --self-test\n' +
  '  bun scan-frontend.mjs [targetDir] [--json] [--fail-on-findings] [--self-test]';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'dist',
  'build',
  'out',
  'coverage',
  '.turbo',
  '.cache',
  '.vercel',
  '.output',
  'vendor',
]);

const CODE_EXTENSIONS = new Set([
  '.js',
  '.jsx',
  '.ts',
  '.tsx',
  '.mjs',
  '.cjs',
  '.vue',
  '.svelte',
  '.astro',
  '.html',
  '.htm',
]);

const HEADER_CONFIG_PATTERNS = [
  /^next\.config\.(?:js|mjs|cjs|ts)$/i,
  /^vite\.config\.(?:js|mjs|cjs|ts)$/i,
  /^nuxt\.config\.(?:js|mjs|cjs|ts)$/i,
  /^svelte\.config\.(?:js|mjs|cjs|ts)$/i,
  /^astro\.config\.(?:js|mjs|cjs|ts)$/i,
  /^middleware\.(?:js|mjs|ts)$/i,
  /^vercel\.json$/i,
  /^netlify\.toml$/i,
  /^_headers$/i,
];

const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'deno.lock',
]);

const MAX_FILE_BYTES = 2 * 1024 * 1024;

function isEnvFile(base) {
  return base === '.env' || base.startsWith('.env.');
}

function isEnvTemplateFile(base) {
  return /^\.env\.(?:example|sample|template|dist|defaults)$/i.test(base);
}

function isHeaderConfigFile(base) {
  return HEADER_CONFIG_PATTERNS.some((re) => re.test(base));
}

function shouldScanFile(base) {
  if (LOCKFILE_NAMES.has(base)) return false;
  if (base.endsWith('.min.js') || base.endsWith('.min.css') || base.endsWith('.map')) {
    return false;
  }
  if (isEnvFile(base) || isHeaderConfigFile(base)) return true;
  return CODE_EXTENSIONS.has(path.extname(base).toLowerCase());
}

function buildLineOffsets(text) {
  const offsets = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) offsets.push(i + 1);
  }
  return offsets;
}

function lineNumberAt(offsets, index) {
  let lo = 0;
  let hi = offsets.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (offsets[mid] <= index) lo = mid + 1;
    else hi = mid - 1;
  }
  return hi + 1;
}

function compactSnippet(raw) {
  return raw.replace(/\s+/g, ' ').trim().slice(0, 140);
}

function isPlaceholderSecretValue(val) {
  const trimmed = val.trim().replace(/^['"]|['"]$/g, '').trim();
  if (!trimmed) return true;
  if (/^(?:your[_-]|<[^>]+>|changeme|placeholder|todo|xxx+|none|null|false|replace[_-]me)/i.test(trimmed)) {
    return true;
  }
  return false;
}

function collectFiles(rootPath) {
  const rootStat = fs.statSync(rootPath);
  if (rootStat.isFile()) return shouldScanFile(path.basename(rootPath)) ? [rootPath] : [];

  const results = [];
  const stack = [rootPath];
  while (stack.length > 0) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) stack.push(fullPath);
      } else if (entry.isFile() && shouldScanFile(entry.name)) {
        results.push(fullPath);
      }
    }
  }
  return results.sort();
}

const LIVE_SECRET_VALUE_RE =
  /^(?:sk_(?:live|test)_[A-Za-z0-9]{10,}|rk_(?:live|test)_[A-Za-z0-9]{10,}|sk-(?:proj|ant|live)-[A-Za-z0-9_-]{12,}|whsec_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|SG\.[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+)/;

const SAFE_HELPER_IDENT_RE =
  /\b(?:getSafe\w*|isSafe\w*|safe[A-Z_]\w*|sanitize\w*|allowlist\w*|validate\w*|valid[A-Z_]\w*)\b/;

function scanEnvContent(relPath, baseName, content, findings) {
  if (isEnvTemplateFile(baseName)) return;

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;

    const key = trimmed.slice(0, eqIdx).replace(/^export\s+/, '').trim();
    const rawVal = trimmed.slice(eqIdx + 1).trim();
    if (isPlaceholderSecretValue(rawVal)) continue;

    const cleanVal = rawVal.replace(/^['"]|['"]$/g, '');
    if (/^pk_(?:test|live)_/i.test(cleanVal)) continue;

    const isPublicPrefix = /^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_)/.test(key);
    const hasSecretKeyName =
      /(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|PASSWD|WEBHOOK|ADMIN_KEY|DATABASE_URL|DB_URL|SIGNING)/i.test(key) &&
      !/PUBLISHABLE/i.test(key);
    const hasLiveCredentialValue =
      LIVE_SECRET_VALUE_RE.test(cleanVal) || cleanVal.includes('PRIVATE KEY-----');

    if (isPublicPrefix && (hasSecretKeyName || hasLiveCredentialValue)) {
      findings.push({
        severity: 'HIGH',
        ruleId: 'PUBLIC_ENV_SECRET_EXPOSURE',
        cwe: 'CWE-798',
        file: relPath,
        line: lineNo,
        snippet: compactSnippet(`${key}=${cleanVal.slice(0, 12)}...`),
        hint: 'Public-prefixed env variables are inlined into client JS bundles. Move secret to server-only runtime secret store and rotate credential.',
      });
    } else if (hasLiveCredentialValue) {
      findings.push({
        severity: 'HIGH',
        ruleId: 'COMMITTED_LIVE_SECRET',
        cwe: 'CWE-798',
        file: relPath,
        line: lineNo,
        snippet: compactSnippet(`${key}=${cleanVal.slice(0, 12)}...`),
        hint: 'Live secret value stored in env file. Move to untracked deployment secret manager (.env.local / vault) and rotate immediately.',
      });
    }
  }
}

function scanCodeContent(relPath, content, offsets, findings) {
  const lines = content.split(/\r?\n/);
  const seenOnLine = new Set();
  const lineTextAt = (index) => lines[lineNumberAt(offsets, index) - 1] || '';

  const pushMatch = (severity, ruleId, cwe, index, rawSnippet, hint, safeContextHint) => {
    const line = lineNumberAt(offsets, index);
    const dedupeKey = `${ruleId}:${relPath}:${line}`;
    if (seenOnLine.has(dedupeKey)) return;
    seenOnLine.add(dedupeKey);

    const entry = {
      severity,
      ruleId,
      cwe,
      file: relPath,
      line,
      snippet: compactSnippet(rawSnippet || lineTextAt(index)),
      hint,
    };
    if (safeContextHint) entry.safeContextHint = safeContextHint;
    findings.push(entry);
  };

  // 1. DOM & framework raw HTML XSS sinks (supports multi-line JSX)
  const xssPatterns = [
    /dangerouslySetInnerHTML\s*=\s*\{\{[\s\S]{0,260}?\}\}/g,
    /\bv-html\s*=\s*["'][^"']+["']/g,
    /\{@html\s+[^}]+\}/g,
    /\[innerHTML\]\s*=\s*["'][^"']+["']/g,
    /\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\([^)]*\)/g,
    /\.(?:innerHTML|outerHTML)\s*\+?=\s*[^;\n]+/g,
    /\b(?:document\.write|document\.writeln|insertAdjacentHTML)\s*\([^)]*\)/g,
  ];
  for (const re of xssPatterns) {
    let m;
    while ((m = re.exec(content)) !== null) {
      const openTagIdx = content.lastIndexOf('<', m.index);
      const enclosingOpenTag =
        openTagIdx !== -1 && m.index - openTagIdx <= 180
          ? content.slice(openTagIdx, m.index)
          : '';
      let safeHint;
      if (/DOMPurify\.sanitize\s*\(|sanitizeHtml\s*\(/.test(m[0])) {
        safeHint = 'DOMPurify/sanitizer detected nearby — verify strict HTML profile and safe URI allowlist.';
      } else if (/^<script\b[^>]*application\/ld\+json/i.test(enclosingOpenTag) && /\\+u003c/i.test(m[0])) {
        safeHint = 'Escaped JSON-LD structured data detected — safe if static schema escapes "<" as "\\u003c".';
      }
      pushMatch(
        'HIGH',
        'DOM_OR_FRAMEWORK_XSS_SINK',
        'CWE-79',
        m.index,
        m[0],
        'Raw HTML sink bypasses framework auto-escaping. Render plain text children or sanitize with DOMPurify ({ USE_PROFILES: { html: true } }); never hand-roll regex/tag strippers.',
        safeHint
      );
    }
  }

  // 2. Dynamic code execution
  const evalRe = /\b(?:eval\s*\(|new\s+Function\s*\(|(?:setTimeout|setInterval)\s*\(\s*["'`])/g;
  let m;
  while ((m = evalRe.exec(content)) !== null) {
    pushMatch(
      'HIGH',
      'DYNAMIC_CODE_EXECUTION',
      'CWE-95',
      m.index,
      content.slice(m.index, Math.min(content.length, m.index + 80)),
      'Dynamic string code execution enables XSS/code injection. Replace with structured data parsing or static function callbacks.'
    );
  }

  // 3. Literal javascript: URLs and unvalidated dynamic href/src/action
  const literalJsUrlRe = /\b(?:href|src|action)\s*=\s*["'`]\s*javascript:/gi;
  while ((m = literalJsUrlRe.exec(content)) !== null) {
    pushMatch(
      'HIGH',
      'JAVASCRIPT_URI_SINK',
      'CWE-79',
      m.index,
      content.slice(m.index, Math.min(content.length, m.index + 80)),
      'javascript: URI executes script on click. Use a <button type="button"> or validated http(s) URL.'
    );
  }

  const dynUrlRe =
    /<(?:a|iframe|area|form)\b(?:[^>"'{]|"[^"]*"|'[^']*'|\{[^{}]*\})*?\b(?:href|src|action)\s*=\s*\{([^}]+)\}/g;
  while ((m = dynUrlRe.exec(content)) !== null) {
    const expr = m[1].trim();
    if (/^["'`](\/(?!\/)|https?:\/\/|mailto:|#)/.test(expr)) continue;
    let safeHint;
    if (SAFE_HELPER_IDENT_RE.test(expr)) {
      safeHint = 'URL helper name detected — verify it parses with new URL() and restricts protocol to http:/https: (or same-origin path).';
    }
    pushMatch(
      'MEDIUM',
      'UNVALIDATED_DYNAMIC_URL',
      'CWE-79',
      m.index,
      m[0],
      'Dynamic URL attribute can execute javascript:/data: URIs or phish users. Parse with new URL() and allowlist https:/http: protocols.',
      safeHint
    );
  }

  // 4. Open redirect sinks from query/searchParams
  const redirectParamRe =
    /(?:searchParams\.get\s*\(\s*["'`](?:next|returnTo|return_to|redirect|redirect_uri|redirectUrl|callbackUrl|continue|url)["'`]\)|query\.(?:next|returnTo|redirect|redirectUrl|callbackUrl)\b)/g;
  while ((m = redirectParamRe.exec(content)) !== null) {
    const after = content.slice(Math.max(0, m.index - 80), Math.min(content.length, m.index + 320));
    if (/(?:router\.(?:push|replace)|location\.(?:href|assign|replace)|window\.location|\bredirect\s*\()/.test(after)) {
      const lineWindow = content.slice(Math.max(0, m.index - 60), Math.min(content.length, m.index + 160));
      const hasInlineOriginCheck = /new\s+URL\s*\([\s\S]{0,140}?\.origin\s*[!=]==/.test(lineWindow);
      if (!hasInlineOriginCheck) {
        let safeHint;
        if (
          SAFE_HELPER_IDENT_RE.test(lineWindow) &&
          /(?:Redirect|Path|Return|Url)\b/i.test(lineWindow)
        ) {
          safeHint =
            'Safe redirect validator helper detected — verify it enforces single leading "/" (rejecting "//" and "\\\\") and matching new URL(raw, origin).origin.';
        }
        pushMatch(
          'HIGH',
          'OPEN_REDIRECT_SINK',
          'CWE-601',
          m.index,
          lineTextAt(m.index),
          'Unvalidated redirect parameter allows "//evil.com" or external phishing redirects. Require leading single "/" (reject "//" and "\\\\") and verify new URL(raw, origin).origin === origin.',
          safeHint
        );
      }
    }
  }

  // 5. Public env secret references & committed live secrets in code
  const pubEnvCodeRe =
    /\b(?:process\.env|import\.meta\.env)\.(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_)[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|WEBHOOK|ADMIN_KEY|DATABASE_URL|SIGNING)[A-Z0-9_]*/g;
  while ((m = pubEnvCodeRe.exec(content)) !== null) {
    if (/PUBLISHABLE/i.test(m[0])) continue;
    pushMatch(
      'HIGH',
      'PUBLIC_ENV_SECRET_EXPOSURE',
      'CWE-798',
      m.index,
      m[0],
      'Client code references a public-prefixed secret env var. Move API call behind an authenticated server route using non-public server secrets.'
    );
  }

  const hardcodedSecretRe =
    /\b(?:sk_live_[A-Za-z0-9]{10,}|rk_live_[A-Za-z0-9]{10,}|sk-(?:proj|ant|live)-[A-Za-z0-9_-]{12,}|whsec_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g;
  while ((m = hardcodedSecretRe.exec(content)) !== null) {
    pushMatch(
      'HIGH',
      'COMMITTED_LIVE_SECRET',
      'CWE-798',
      m.index,
      `${m[0].slice(0, 14)}...`,
      'Hardcoded live credential in source file. Remove from source, rotate credential, and load on server via secret manager.'
    );
  }

  // 6. Insecure client token storage & RSC client-component token serialization
  const storageRe =
    /\b(?:localStorage|sessionStorage)\.(?:(?:setItem|getItem)\s*\(\s*["'`][^"'`]*(?:jwt|token|secret|api[_-]?key|session|refresh|auth|password)[^"'`]*["'`]|(?:jwt|token|accessToken|refreshToken|authToken)\s*=)/gi;
  while ((m = storageRe.exec(content)) !== null) {
    pushMatch(
      'HIGH',
      'INSECURE_TOKEN_STORAGE',
      'CWE-922',
      m.index,
      m[0],
      'Web Storage is readable by any XSS payload or third-party script. Store session auth in HttpOnly; Secure; SameSite=Lax/Strict cookies.'
    );
  }

  if (/^\s*['"]use client['"]/m.test(content)) {
    const rscPropRe =
      /\b(?:initialJwt|sessionJwt|accessToken|refreshToken|apiSecret|clientSecret|privateKey|passwordHash)\b/g;
    while ((m = rscPropRe.exec(content)) !== null) {
      pushMatch(
        'HIGH',
        'CLIENT_PROP_SECRET_SERIALIZATION',
        'CWE-200',
        m.index,
        lineTextAt(m.index),
        "Passing token/secret props into a 'use client' component serializes them into the HTML RSC flight payload even if unused. Remove the prop and authenticate via HttpOnly cookies."
      );
    }
  }

  // 7. Sensitive data in console output
  const consoleSecretRe =
    /\bconsole\.(?:log|info|debug|warn|dir)\s*\([^;\n]*\b(?:jwt|token|secret|password|passwd|apiKey|authorization|ssn)\b[^;\n]*\)/gi;
  while ((m = consoleSecretRe.exec(content)) !== null) {
    pushMatch(
      'MEDIUM',
      'SENSITIVE_CONSOLE_LOG',
      'CWE-532',
      m.index,
      m[0],
      'Logging tokens or credentials leaks secrets to browser consoles, extensions, and log forwarders. Delete sensitive console output.'
    );
  }

  // 8. Cross-origin postMessage flaws & permissive CORS
  const wildcardPmRe = /\.postMessage\s*\([\s\S]{1,180}?,\s*["'`]\*["'`]\s*\)/g;
  while ((m = wildcardPmRe.exec(content)) !== null) {
    pushMatch(
      'HIGH',
      'POSTMESSAGE_WILDCARD_TARGET',
      'CWE-345',
      m.index,
      m[0],
      'postMessage with "*" targetOrigin broadcasts data to any framing/popup origin. Pass an explicit trusted target origin.'
    );
  }

  const msgListenerOpenRe = /addEventListener\s*\(\s*["'`]message["'`]\s*,/g;
  while ((m = msgListenerOpenRe.exec(content)) !== null) {
    const openParenIdx = content.indexOf('(', m.index);
    let depth = 0;
    let closeParenIdx = Math.min(content.length, m.index + 600);
    for (let k = openParenIdx; k < content.length && k < m.index + 1200; k++) {
      const ch = content[k];
      if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0) {
          closeParenIdx = k;
          break;
        }
      }
    }
    const callBody = content.slice(m.index + m[0].length, closeParenIdx).trim();
    const identMatch = callBody.match(/^([A-Za-z_$][A-Za-z0-9_$]*)/);
    let hasOriginCheck = /\b[A-Za-z_$][A-Za-z0-9_$]*\.origin\b/.test(callBody);
    if (!hasOriginCheck && identMatch && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(callBody.split(',')[0].trim())) {
      const fnName = identMatch[1];
      const defRe = new RegExp(
        `(?:function\\s+${fnName}\\b|(?:const|let|var)\\s+${fnName}\\s*=)[\\s\\S]{0,600}`
      );
      const defMatch = content.match(defRe);
      if (defMatch && /\b[A-Za-z_$][A-Za-z0-9_$]*\.origin\b/.test(defMatch[0])) {
        hasOriginCheck = true;
      }
    }
    if (!hasOriginCheck) {
      pushMatch(
        'HIGH',
        'POSTMESSAGE_NO_ORIGIN_CHECK',
        'CWE-345',
        m.index,
        content.slice(m.index, Math.min(closeParenIdx + 1, m.index + 120)),
        'Message listener lacks strict event.origin allowlist validation. Verify ALLOWED_ORIGINS.has(event.origin) (or event.origin === TRUSTED_ORIGIN) and validate event.data shape.'
      );
    }
  }

  const corsWildcardCredsRe =
    /Access-Control-Allow-Origin['"\s:,]+\*[\s\S]{0,160}?Access-Control-Allow-Credentials['"\s:,]+true|origin\s*:\s*['"]\*['"][\s\S]{0,100}?credentials\s*:\s*true/gi;
  while ((m = corsWildcardCredsRe.exec(content)) !== null) {
    pushMatch(
      'HIGH',
      'PERMISSIVE_CORS_CREDENTIALS',
      'CWE-942',
      m.index,
      m[0],
      'Wildcard CORS with credentials exposes authenticated responses. Use an explicit origin allowlist.'
    );
  }

  // 9. Client-only trust boundary gates
  const clientGateRe =
    /(?:\b(?:user|profile|account|session|member)\??\.role\s*(?:===|!==)\s*['"](?:admin|superadmin|owner)['"]|\b(?:isAdmin|debugAdmin)\b|\bapplyZeroPrice\w*|\bpriceOverride\w*)/g;
  while ((m = clientGateRe.exec(content)) !== null) {
    pushMatch(
      'MEDIUM',
      'CLIENT_TRUST_BOUNDARY_GATE',
      'CWE-602',
      m.index,
      lineTextAt(m.index),
      'Client-side role/debug/price checks provide zero real enforcement. Remove client price/debug backdoors and verify session role & pricing server-side.'
    );
  }

  // 10. Third-party script SRI, iframe sandbox bypass, target=_blank, meta CSP trap, prod source maps
  const blankLinkRe = /<a\b[^>]*?\btarget\s*=\s*["']_blank["'][^>]*>/gi;
  while ((m = blankLinkRe.exec(content)) !== null) {
    if (!/\brel\s*=\s*["'][^"']*noopener/i.test(m[0])) {
      pushMatch(
        'LOW',
        'TARGET_BLANK_NO_NOOPENER',
        'CWE-1022',
        m.index,
        m[0],
        'Add rel="noopener noreferrer" to external target="_blank" links to prevent window.opener reverse tabnabbing and Referer leakage.'
      );
    }
  }

  const iframeSandboxRe = /<iframe\b[^>]*?\bsandbox\s*=\s*["']([^"']+)["'][^>]*>/gi;
  while ((m = iframeSandboxRe.exec(content)) !== null) {
    const tokens = m[1].toLowerCase().split(/\s+/);
    if (tokens.includes('allow-scripts') && tokens.includes('allow-same-origin')) {
      pushMatch(
        'HIGH',
        'IFRAME_SANDBOX_BYPASS',
        'CWE-829',
        m.index,
        m[0],
        'Combining allow-scripts and allow-same-origin lets a same-origin framed document remove its own sandbox attribute. Drop allow-same-origin or host untrusted content on a separate sandbox domain.'
      );
    }
  }

  const extScriptRe = /<script\b[^>]*?\bsrc\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>/gi;
  while ((m = extScriptRe.exec(content)) !== null) {
    if (!/\bintegrity\s*=\s*["']sha(?:256|384|512)-/i.test(m[0])) {
      pushMatch(
        'MEDIUM',
        'EXTERNAL_SCRIPT_NO_SRI',
        'CWE-829',
        m.index,
        m[0],
        'Third-party CDN script lacks Subresource Integrity. Pin version and add integrity="sha384-..." crossorigin="anonymous" (or self-host).'
      );
    }
  }

  const prodMapsRe =
    /\bproductionBrowserSourceMaps\s*:\s*true\b|\bsourcemap\s*:\s*(?:true|['"]inline['"])\b/g;
  while ((m = prodMapsRe.exec(content)) !== null) {
    pushMatch(
      'MEDIUM',
      'PROD_SOURCE_MAPS_ENABLED',
      'CWE-200',
      m.index,
      m[0],
      'Public browser source maps expose internal source code, routes, and comments in production. Set to false (or upload private maps solely to error tracker).'
    );
  }

  const metaTagRe = /<meta\b(?:[^>"']|"[^"]*"|'[^']*')*>/gi;
  while ((m = metaTagRe.exec(content)) !== null) {
    if (
      /\bhttp-?equiv\s*=\s*["']Content-Security-Policy["']/i.test(m[0]) &&
      /\bframe-ancestors\b/i.test(m[0])
    ) {
      pushMatch(
        'MEDIUM',
        'META_CSP_FRAME_ANCESTORS_IGNORED',
        'CWE-693',
        m.index,
        m[0],
        'Browsers ignore frame-ancestors inside <meta> CSP tags. Deliver Content-Security-Policy (with frame-ancestors) via HTTP response headers.'
      );
    }
  }
}

export function scanDirectory(targetDir) {
  const resolvedRoot = path.resolve(targetDir);
  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Target path does not exist: ${resolvedRoot}`);
  }

  const files = collectFiles(resolvedRoot);
  const findings = [];
  const configFilesFound = [];
  let combinedConfigText = '';
  let filesScanned = 0;

  const baseDir = fs.statSync(resolvedRoot).isDirectory()
    ? resolvedRoot
    : path.dirname(resolvedRoot);

  for (const filePath of files) {
    let stat;
    try {
      stat = fs.lstatSync(filePath);
    } catch {
      continue;
    }
    if ((filePath !== resolvedRoot && stat.isSymbolicLink()) || stat.size > MAX_FILE_BYTES) {
      continue;
    }

    let buf;
    try {
      buf = fs.readFileSync(filePath);
    } catch {
      continue;
    }
    if (buf.includes(0)) continue; // Skip binary files with text extensions

    const content = buf.toString('utf8');
    filesScanned++;
    const relPath = path.relative(baseDir, filePath).replace(/\\/g, '/') || path.basename(filePath);
    const baseName = path.basename(filePath);
    const offsets = buildLineOffsets(content);

    if (isHeaderConfigFile(baseName)) {
      configFilesFound.push(relPath);
      combinedConfigText += `\n${content}`;
    }

    if (isEnvFile(baseName)) {
      scanEnvContent(relPath, baseName, content, findings);
    } else {
      scanCodeContent(relPath, content, offsets, findings);
    }
  }

  const missingSignals = [];
  if (!/Content-Security-Policy|\bcsp\s*:/i.test(combinedConfigText)) {
    missingSignals.push('Content-Security-Policy');
  }
  if (!/frame-ancestors|X-Frame-Options/i.test(combinedConfigText)) {
    missingSignals.push('frame-ancestors / X-Frame-Options');
  }
  if (!/X-Content-Type-Options/i.test(combinedConfigText)) {
    missingSignals.push('X-Content-Type-Options');
  }

  const severityRank = { HIGH: 0, MEDIUM: 1, LOW: 2 };
  findings.sort(
    (a, b) =>
      severityRank[a.severity] - severityRank[b.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line
  );

  const summary = {
    filesScanned,
    high: findings.filter((f) => f.severity === 'HIGH').length,
    medium: findings.filter((f) => f.severity === 'MEDIUM').length,
    low: findings.filter((f) => f.severity === 'LOW').length,
  };

  return {
    summary,
    findings,
    headerCheck: {
      configured: configFilesFound.length > 0 && missingSignals.length === 0,
      configFilesFound,
      missingSignals,
    },
  };
}

function formatHumanReport(targetDir, report) {
  const { summary, findings, headerCheck } = report;
  const lines = [
    `Frontend Security Recon — ${path.resolve(targetDir)}`,
    `Files scanned: ${summary.filesScanned} | Findings: ${findings.length} (HIGH: ${summary.high}, MEDIUM: ${summary.medium}, LOW: ${summary.low})`,
    '',
  ];

  if (findings.length === 0) {
    lines.push('No static sink/secret hits detected in scanned files.');
  } else {
    for (const f of findings) {
      lines.push(`[${f.severity}] ${f.ruleId} (${f.cwe}) — ${f.file}:${f.line}`);
      lines.push(`  Code: ${f.snippet}`);
      lines.push(`  Fix:  ${f.hint}`);
      if (f.safeContextHint) {
        lines.push(`  Note: [SAFE CONTEXT HINT] ${f.safeContextHint}`);
      }
    }
  }

  lines.push('');
  lines.push('Header Configuration Check:');
  lines.push(
    `  Config files checked: ${headerCheck.configFilesFound.length ? headerCheck.configFilesFound.join(', ') : '(none detected)'}`
  );
  lines.push(
    `  Missing signals:      ${headerCheck.missingSignals.length ? headerCheck.missingSignals.join(', ') : 'none (all core header signals present)'}`
  );
  return lines.join('\n');
}

export function runSelfTest() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fe-sec-selftest-'));
  try {
    const appDir = path.join(tmpRoot, 'src');
    fs.mkdirSync(appDir, { recursive: true });
    fs.writeFileSync(
      path.join(appDir, 'Portal.tsx'),
      [
        "'use client';",
        'export function Portal({ user, initialJwt }) {',
        '  localStorage.setItem("session_jwt", initialJwt);',
        '  console.log("jwt:", initialJwt);',
        '  window.parent.postMessage({ jwt: initialJwt }, "*");',
        '  window.addEventListener("message", (ev) => { setPlan(ev.data.plan); });',
        '  const nextUrl = searchParams.get("returnTo");',
        '  router.push(nextUrl);',
        '  if (user.role === "admin") { applyZeroPrice(); }',
        '  return (',
        '    <div>',
        '      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(schema).replace(/</g, "\\\\u003c") }} />',
        '      <div',
        '        dangerouslySetInnerHTML={{',
        '          __html: user.bioHtml,',
        '        }}',
        '      />',
        '      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(user.notes) }} />',
        '      <a href={user.websiteUrl} target="_blank">Site</a>',
        '      <iframe src={widgetUrl} sandbox="allow-scripts allow-same-origin" />',
        '    </div>',
        '  );',
        '}',
      ].join('\n'),
      'utf8'
    );

    fs.writeFileSync(
      path.join(appDir, 'Legacy.html'),
      [
        '<!doctype html>',
        '<script src="https://cdn.example.com/sdk.js"></script>',
        '<script>eval(location.hash.slice(1));</script>',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(appDir, 'Card.vue'),
      '<template><div v-html="rawComment"></div></template>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(appDir, 'Note.svelte'),
      '<div>{@html untrustedBody}</div>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(appDir, 'AdminRoleOnly.tsx'),
      'export const Gate = ({ profile }) => (profile.role === "admin" ? <button>Refund</button> : null);\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(appDir, 'SafeRedirect.tsx'),
      'export const Go = ({ router, searchParams }) => router.push(getSafeInternalRedirect(searchParams.get("returnTo"), location.origin));\n',
      'utf8'
    );

    fs.writeFileSync(
      path.join(tmpRoot, '.env.production'),
      [
        'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_51PublicSafe123',
        'NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_51RealSecret999999',
        'STRIPE_SECRET_KEY=sk_live_51CommittedSecret888888',
        'VITE_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.service',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpRoot, '.env.example'),
      [
        'NEXT_PUBLIC_API_SECRET=your_api_secret_here',
        'VITE_WEBHOOK_SECRET=',
        'STRIPE_SECRET_KEY=<insert-secret>',
      ].join('\n'),
      'utf8'
    );

    fs.writeFileSync(
      path.join(tmpRoot, 'next.config.mjs'),
      'export default { productionBrowserSourceMaps: true };\n',
      'utf8'
    );

    fs.writeFileSync(
      path.join(appDir, 'corrupt.js'),
      Buffer.from([0x00, 0xff, 0xfe, 0x00, 0x41])
    );
    fs.mkdirSync(path.join(tmpRoot, 'node_modules', 'pkg'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRoot, 'node_modules', 'pkg', 'index.js'),
      'eval(bad);\n',
      'utf8'
    );

    const report = scanDirectory(tmpRoot);
    assert.ok(report.summary.filesScanned >= 6, 'Should scan all non-ignored text files');

    const byRule = (id) => report.findings.filter((f) => f.ruleId === id);

    const xssHits = byRule('DOM_OR_FRAMEWORK_XSS_SINK');
    assert.ok(xssHits.length >= 5, 'Expected React/Vue/Svelte XSS sinks to be detected');
    assert.ok(
      xssHits.some((f) => f.safeContextHint && f.safeContextHint.includes('DOMPurify')),
      'DOMPurify sink must carry safeContextHint'
    );
    assert.ok(
      xssHits.some((f) => f.safeContextHint && f.safeContextHint.includes('JSON-LD')),
      'Escaped JSON-LD sink must carry safeContextHint'
    );
    const bioXssHit = xssHits.find((f) => f.snippet.includes('user.bioHtml'));
    assert.ok(bioXssHit, 'Must detect multi-line user.bioHtml XSS sink');
    assert.equal(
      bioXssHit.safeContextHint,
      undefined,
      'Adjacent JSON-LD or DOMPurify sinks must NOT bleed safeContextHint onto raw user.bioHtml sink'
    );

    assert.ok(byRule('UNVALIDATED_DYNAMIC_URL').length >= 1, 'Detect unvalidated href={...}');
    assert.ok(byRule('OPEN_REDIRECT_SINK').length >= 2, 'Detect searchParams redirect');
    assert.ok(
      byRule('OPEN_REDIRECT_SINK').some(
        (f) => f.file.endsWith('SafeRedirect.tsx') && f.safeContextHint && f.safeContextHint.includes('redirect validator')
      ),
      'Safe redirect helper wrapper must attach safeContextHint'
    );
    assert.ok(byRule('TARGET_BLANK_NO_NOOPENER').length >= 1, 'Detect target=_blank without rel');
    assert.ok(byRule('IFRAME_SANDBOX_BYPASS').length >= 1, 'Detect allow-scripts + allow-same-origin');
    assert.ok(byRule('EXTERNAL_SCRIPT_NO_SRI').length >= 1, 'Detect CDN script without integrity');
    assert.ok(byRule('DYNAMIC_CODE_EXECUTION').length >= 1, 'Detect eval()');

    const publicEnvSecrets = byRule('PUBLIC_ENV_SECRET_EXPOSURE');
    assert.equal(
      publicEnvSecrets.length,
      2,
      'Only real NEXT_PUBLIC_/VITE_ secrets flagged, not pk_test_ or .env.example'
    );
    assert.ok(
      !report.findings.some((f) => f.snippet.includes('pk_test_51PublicSafe123')),
      'Stripe publishable pk_test_ key must never be flagged'
    );
    assert.ok(
      !report.findings.some((f) => f.file.endsWith('.env.example')),
      '.env.example placeholders must not be flagged'
    );
    assert.ok(
      byRule('COMMITTED_LIVE_SECRET').length >= 1,
      'Committed sk_live_ in .env.production without NEXT_PUBLIC_ must still be flagged'
    );

    assert.ok(byRule('INSECURE_TOKEN_STORAGE').length >= 1, 'Detect localStorage JWT');
    assert.ok(byRule('SENSITIVE_CONSOLE_LOG').length >= 1, 'Detect token console.log');
    assert.ok(byRule('CLIENT_PROP_SECRET_SERIALIZATION').length >= 1, 'Detect initialJwt in use client');
    assert.ok(byRule('POSTMESSAGE_WILDCARD_TARGET').length >= 1, 'Detect postMessage(..., "*")');
    assert.ok(byRule('POSTMESSAGE_NO_ORIGIN_CHECK').length >= 1, 'Detect message listener without origin check');
    assert.ok(byRule('CLIENT_TRUST_BOUNDARY_GATE').length >= 2, 'Detect client-only role check even without applyZeroPrice helper');
    assert.ok(byRule('PROD_SOURCE_MAPS_ENABLED').length >= 1, 'Detect productionBrowserSourceMaps: true');

    assert.ok(
      !report.findings.some((f) => f.file.includes('node_modules') || f.file.endsWith('corrupt.js')),
      'Must skip node_modules and binary NUL-byte files'
    );

    assert.equal(report.headerCheck.configured, false, 'Should report missing security headers');
    assert.ok(report.headerCheck.missingSignals.includes('Content-Security-Policy'));

    const configuredDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fe-sec-hdr-'));
    try {
      fs.writeFileSync(
        path.join(configuredDir, 'vercel.json'),
        JSON.stringify({
          headers: [
            {
              source: '/(.*)',
              headers: [
                {
                  key: 'Content-Security-Policy',
                  value: "default-src 'self'; frame-ancestors 'none'",
                },
                { key: 'X-Content-Type-Options', value: 'nosniff' },
                { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
              ],
            },
          ],
        }),
        'utf8'
      );
      const cleanReport = scanDirectory(configuredDir);
      assert.equal(cleanReport.headerCheck.configured, true);
      assert.equal(cleanReport.headerCheck.missingSignals.length, 0);
    } finally {
      fs.rmSync(configuredDir, { recursive: true, force: true });
    }

    assert.throws(
      () => scanDirectory(path.join(tmpRoot, 'does-not-exist')),
      /Target path does not exist/
    );

    // Final review regression suite (11 assertions):
    const revDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fe-sec-rev-'));
    try {
      // CRLF .env line-number accuracy + modern sk-proj- and postgres:// secrets
      fs.writeFileSync(
        path.join(revDir, '.env.staging'),
        [
          '# line 1 comment',
          'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_safeKey123',
          '# line 3 comment',
          'PUBLIC_APP_NAME=Acme',
          'NEXT_PUBLIC_API_SECRET=sk_live_crlfLineFiveSecret12345',
          'OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop',
          'DATABASE_URL=postgres://appuser:SuperSecretPass99@db.example.com:5432/app',
        ].join('\r\n'),
        'utf8'
      );

      // JSX httpEquiv + reversed meta CSP, arrow prop before href={unsafeUrl},
      // unsafeRedirect substring, postMessage false-neg & ALLOWED_ORIGINS.has false-pos,
      // negated role !== 'admin', multiple RSC token props
      fs.writeFileSync(
        path.join(revDir, 'ReviewCases.tsx'),
        [
          "'use client';",
          'export function ReviewCases({',
          '  profile,',
          '  initialJwt,',
          '  clientSecret,',
          '  router, searchParams, unsafeUrl,',
          '}) {',
          '  if (profile.role !== "admin") { console.info("restricted"); }',
          '  window.addEventListener("message", (e) => { setState(e.data); });',
          '  const check = (u) => new URL(u, location.origin).origin === location.origin;',
          '  router.push(unsafeRedirect(searchParams.get("next")));',
          '  return (',
          '    <>',
          '      <meta content="default-src \'self\'; frame-ancestors \'none\'" httpEquiv="Content-Security-Policy" />',
          '      <a onClick={() => check("/ok")} href={unsafeUrl}>Link</a>',
          '    </>',
          '  );',
          '}',
        ].join('\n'),
        'utf8'
      );

      fs.writeFileSync(
        path.join(revDir, 'SafePostMessage.ts'),
        'window.addEventListener("message", (event) => { if (!ALLOWED_ORIGINS.has(event.origin)) return; apply(event.data); });\n',
        'utf8'
      );

      // >2 MB file skip + child symlink loop handling
      fs.writeFileSync(
        path.join(revDir, 'huge-bundle.js'),
        `${'const x = 1;\n'.repeat(180000)}eval(bad);\n`,
        'utf8'
      );
      let symlinkCreated = false;
      const rootLinkPath = path.join(os.tmpdir(), `fe-sec-rootlink-${process.pid}`);
      try {
        fs.symlinkSync(revDir, path.join(revDir, 'loop-link'), 'junction');
        fs.rmSync(rootLinkPath, { recursive: true, force: true });
        fs.symlinkSync(revDir, rootLinkPath, 'junction');
        symlinkCreated = true;
      } catch {
        // Symlink/junction creation restricted by OS policy
      }

      const revReport = scanDirectory(revDir);
      const revByRule = (id) => revReport.findings.filter((f) => f.ruleId === id);

      const crlfHit = revByRule('PUBLIC_ENV_SECRET_EXPOSURE').find((f) =>
        f.file.endsWith('.env.staging')
      );
      assert.ok(crlfHit, 'Must detect secret in CRLF .env.staging');
      assert.equal(crlfHit.line, 5, 'CRLF .env line number must be exact (line 5)');

      const committedSecrets = revByRule('COMMITTED_LIVE_SECRET').filter((f) =>
        f.file.endsWith('.env.staging')
      );
      assert.equal(
        committedSecrets.length,
        2,
        'Must detect sk-proj- and postgres:// credentials in .env.staging'
      );

      assert.equal(
        revByRule('META_CSP_FRAME_ANCESTORS_IGNORED').length,
        1,
        'Must detect JSX httpEquiv and reversed attribute order on <meta> frame-ancestors'
      );

      const arrowHrefHit = revByRule('UNVALIDATED_DYNAMIC_URL').find((f) =>
        f.file.endsWith('ReviewCases.tsx')
      );
      assert.ok(arrowHrefHit, 'Must detect href={unsafeUrl} even after JSX onClick={() => ...} prop');
      assert.equal(
        arrowHrefHit.safeContextHint,
        undefined,
        'unsafeUrl must NOT trigger safeContextHint substring match'
      );

      const unsafeRedirHit = revByRule('OPEN_REDIRECT_SINK').find((f) =>
        f.file.endsWith('ReviewCases.tsx')
      );
      assert.ok(unsafeRedirHit, 'Must detect unsafeRedirect(searchParams.get("next"))');
      assert.equal(
        unsafeRedirHit.safeContextHint,
        undefined,
        'unsafeRedirect must NOT trigger safeContextHint substring match'
      );

      assert.equal(
        revByRule('POSTMESSAGE_NO_ORIGIN_CHECK').filter((f) => f.file.endsWith('ReviewCases.tsx'))
          .length,
        1,
        'Unrelated .origin === in neighboring function must NOT hide unverified message listener'
      );
      assert.equal(
        revByRule('POSTMESSAGE_NO_ORIGIN_CHECK').filter((f) =>
          f.file.endsWith('SafePostMessage.ts')
        ).length,
        0,
        'ALLOWED_ORIGINS.has(event.origin) must be recognized as a valid origin check'
      );

      assert.equal(
        revByRule('CLIENT_PROP_SECRET_SERIALIZATION').filter((f) =>
          f.file.endsWith('ReviewCases.tsx')
        ).length,
        2,
        'Must report every serialized secret prop on Separate lines or matches (initialJwt + clientSecret)'
      );
      assert.ok(
        revByRule('CLIENT_TRUST_BOUNDARY_GATE').some((f) => f.file.endsWith('ReviewCases.tsx')),
        'Must detect negated profile.role !== "admin" client trust boundary gate'
      );

      assert.ok(
        !revReport.findings.some((f) => f.file.endsWith('huge-bundle.js')),
        'Must skip files > 2 MB'
      );

      if (symlinkCreated) {
        try {
          const viaRootLink = scanDirectory(rootLinkPath);
          assert.ok(
            viaRootLink.summary.filesScanned >= 3,
            'Scanning a symlinked root directory directly must still scan its files'
          );
        } finally {
          fs.rmSync(rootLinkPath, { recursive: true, force: true });
        }
      }

      // Windows drive-letter case entrypoint + help & docs contract checks
      assert.equal(
        isDirectExecution('file:///C:/Repo/scan-frontend.mjs', 'c:\\Repo\\scan-frontend.mjs', 'win32'),
        true,
        'Lowercase Windows drive letter in argv[1] must still match import.meta.url'
      );
      assert.ok(
        HELP_TEXT.includes('--allow-read --allow-write --allow-env'),
        'HELP_TEXT must document Deno flags required for --self-test'
      );

      const thisScriptDir = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
      const repoRootDir = path.resolve(thisScriptDir, '..', '..');
      const readmePath = path.join(repoRootDir, 'README.md');
      if (fs.existsSync(readmePath)) {
        const readmeText = fs.readFileSync(readmePath, 'utf8');
        assert.ok(
          readmeText.includes('--allow-read --allow-write --allow-env'),
          'README.md must document Deno flags for --self-test'
        );
        const headersRef = fs.readFileSync(
          path.join(repoRootDir, 'frontend-security', 'references', 'headers-and-frameworks.md'),
          'utf8'
        );
        assert.ok(
          headersRef.includes('requestHeaders') && headersRef.includes('strict-dynamic'),
          'headers-and-frameworks.md must explain Next.js forwarded requestHeaders CSP and strict-dynamic host-allowlist caveat'
        );
        assert.ok(
          !headersRef.includes("value: 'max-age=63072000; includeSubDomains; preload'"),
          'headers-and-frameworks.md must not hardcode unconditional HSTS preload without subdomain check'
        );
      }
    } finally {
      fs.rmSync(revDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
  console.log('SELF-TEST PASSED (32 assertion groups verified)');
}

export function isDirectExecution(metaUrl, argv1, platform = process.platform) {
  if (!metaUrl || !argv1) return false;
  try {
    let selfPath = path.resolve(fileURLToPath(metaUrl));
    let entryPath = path.resolve(argv1);
    if (fs.existsSync(selfPath) && fs.existsSync(entryPath)) {
      selfPath = fs.realpathSync(selfPath);
      entryPath = fs.realpathSync(entryPath);
    }
    if (platform === 'win32') {
      return selfPath.toLowerCase() === entryPath.toLowerCase();
    }
    return selfPath === entryPath;
  } catch {
    return false;
  }
}

const isMain = isDirectExecution(import.meta.url, process.argv[1]);

if (isMain) {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    console.log(HELP_TEXT);
    process.exit(0);
  }

  if (args.includes('--self-test')) {
    runSelfTest();
    process.exit(0);
  }

  const jsonMode = args.includes('--json');
  const failOnFindings = args.includes('--fail-on-findings');
  const positional = args.filter((a) => !a.startsWith('--'));
  const targetDir = positional[0] || process.cwd();

  try {
    const report = scanDirectory(targetDir);
    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatHumanReport(targetDir, report));
    }
    if (failOnFindings && report.findings.length > 0) {
      process.exit(1);
    }
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
