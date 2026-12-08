#!/usr/bin/env node
// @origamitools/privacy-audit CLI (MIT License)
// Runs a zero-upload & zero-secret-leak Playwright audit against a target URL.

import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createZeroUploadGuard, normalizeTelemetryRules } from './index.mjs';

const __filename = fileURLToPath(import.meta.url);

function isPrivateIpv4Octets(a, b) {
  if (a === 0) return true; // 0.0.0.0/8 (unspecified / this network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Tailscale / Alibaba Cloud metadata)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (RFC2544 benchmark)
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved/broadcast
  return false;
}

function parseIpv4Octets(str) {
  const parts = str.split('.');
  if (parts.length !== 4) return null;
  const nums = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function parseIpv6Groups(rawIp) {
  const noZone = rawIp.split('%')[0].toLowerCase();
  if (!noZone) return null;

  let expanded = noZone;
  const lastColon = expanded.lastIndexOf(':');
  if (lastColon !== -1 && expanded.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4Octets(expanded.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    expanded = `${expanded.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = expanded.split('::');
  if (doubleColonParts.length > 2) return null;

  const parsePart = (segment) => {
    if (!segment) return [];
    const tokens = segment.split(':');
    const out = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(parseInt(tok, 16));
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const groups = parsePart(doubleColonParts[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parsePart(doubleColonParts[0]);
  const right = parsePart(doubleColonParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

export function isPrivateIp(rawIp) {
  if (typeof rawIp !== 'string') return false;
  const cleaned = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0];
  if (!cleaned) return false;

  const ipType = net.isIP(cleaned);
  if (ipType === 4) {
    const octets = parseIpv4Octets(cleaned);
    return octets ? isPrivateIpv4Octets(octets[0], octets[1]) : false;
  }
  if (ipType === 6) {
    const g = parseIpv6Groups(cleaned);
    if (!g) return false;
    const allZero = g.every((v) => v === 0);
    if (allZero) return true; // ::
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) {
      return true; // ::1
    }
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
      // IPv4-mapped IPv6 ::ffff:a.b.c.d
      return isPrivateIpv4Octets(g[6] >> 8, g[6] & 0xff);
    }
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      // IPv4-compatible IPv6 ::a.b.c.d
      return isPrivateIpv4Octets(g[6] >> 8, g[6] & 0xff);
    }
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      return true; // 64:ff9b::/96 (NAT64 well-known prefix)
    }
    if (g[0] === 0x2002) return true; // 2002::/16 (6to4 IPv4-embedding prefix)
    if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA)
    if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
    return false;
  }
  return false;
}

export function isPrivateOrLocalHost(rawHostname) {
  if (typeof rawHostname !== 'string') return true;
  const host = rawHostname
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/g, '')
    .toLowerCase();
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'local' ||
    host.endsWith('.local')
  ) {
    return true;
  }
  return isPrivateIp(host);
}

async function assertHostNotPrivate(hostname, lookupFn) {
  if (isPrivateOrLocalHost(hostname)) {
    throw new Error(`Blocked private or local target host "${hostname}" (--block-private-ips)`);
  }
  const cleanHost = hostname.trim().replace(/^\[|\]$/g, '').replace(/\.+$/g, '');
  if (net.isIP(cleanHost)) return;
  let records;
  try {
    records = await lookupFn(cleanHost);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Blocked target host "${hostname}": DNS resolution failed under --block-private-ips (${msg})`
    );
  }
  const list = Array.isArray(records) ? records : records ? [records] : [];
  for (const entry of list) {
    const addr = typeof entry === 'string' ? entry : entry?.address;
    if (addr && isPrivateIp(addr)) {
      throw new Error(
        `Blocked target host "${hostname}" resolving to private IP ${addr} (--block-private-ips)`
      );
    }
  }
}

const BODY_DROP_HEADERS = new Set([
  'content-length',
  'content-type',
  'content-encoding',
  'content-language',
  'content-location',
]);
const CROSS_ORIGIN_SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
]);

async function readBaseRequestHeaders(req) {
  const sync = typeof req.headers === 'function' ? req.headers() : null;
  let all = null;
  if (typeof req.allHeaders === 'function') {
    try {
      all = await req.allHeaders();
    } catch {
      all = null;
    }
  }
  const merged = {};
  const seenLower = new Set();
  if (all && typeof all === 'object') {
    for (const [k, v] of Object.entries(all)) {
      const lower = k.toLowerCase();
      if (!seenLower.has(lower)) {
        seenLower.add(lower);
        merged[k] = v;
      }
    }
  }
  if (sync && typeof sync === 'object') {
    for (const [k, v] of Object.entries(sync)) {
      const lower = k.toLowerCase();
      if (!seenLower.has(lower)) {
        seenLower.add(lower);
        merged[k] = v;
      }
    }
  }
  return merged;
}

function sanitizeRedirectHeaders(
  rawHeaders,
  { dropBodyHeaders = false, dropAuthAndCookie = false, prevOrigin = '', isProtocolDowngrade = false } = {}
) {
  const sanitized = {};
  if (!rawHeaders || typeof rawHeaders !== 'object') return sanitized;
  for (const [key, value] of Object.entries(rawHeaders)) {
    const lower = key.toLowerCase();
    if (lower === 'host' || lower.startsWith(':')) continue;
    if (dropBodyHeaders && BODY_DROP_HEADERS.has(lower)) continue;
    if (dropAuthAndCookie && CROSS_ORIGIN_SENSITIVE_HEADERS.has(lower)) continue;
    if (lower === 'referer') {
      if (isProtocolDowngrade) continue;
      if (dropAuthAndCookie) {
        // Match browser default strict-origin-when-cross-origin: never disclose path or query across origins.
        if (prevOrigin) {
          sanitized[key] = `${prevOrigin}/`;
        }
        continue;
      }
    }
    sanitized[key] = value;
  }
  return sanitized;
}

export function formatHelp() {
  return `@origamitools/privacy-audit — Zero-upload network & WebSocket privacy auditor

Usage:
  npx @origamitools/privacy-audit --url <url> [options]

Options:
  --url <url>                         Target page URL to load and audit (required)
  --marker <secret>                   Synthetic secret marker to detect in URLs, headers,
                                      bodies, and WebSocket frames (repeatable)
  --allow-telemetry-origin <origin>   Explicitly allowlisted telemetry origin, e.g.
                                      https://origamitools.com (repeatable)
  --allow-telemetry-route <route>     Explicitly allowlisted exact telemetry pathname or
                                      full origin+pathname with optional :field1,field2
                                      allowlist, e.g. /api/events:event,tool or
                                      https://origamitools.com/api/events:event,tool (repeatable)
  --allow-telemetry-fields <csv>      Comma-separated flat JSON keys allowed on telemetry
                                      routes without inline :fields
  --allow-origin <origin>             Additional allowed same-site origin (repeatable)
  --timeout <ms>                      Navigation timeout in milliseconds (default: 15000)
  --wait-ms <ms>                      Post-load observation window in ms (default: 1500)
  --block-private-ips                 Block localhost, .local, and private/link-local IPs
                                      (127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254/16,
                                      ::1, fc00::/7, fe80::/10) including DNS & redirects
  --no-sandbox                        Disable Chromium OS sandbox (root CI containers only;
                                      sandbox is enabled by default)
  --json                              Print machine-readable JSON audit report
  -h, --help                          Show this help text and exit 0

Exit codes:
  0  Audit passed (HTTP 2xx/3xx, complete coverage, 0 privacy violations)
  1  Privacy violation(s), incomplete coverage, or CLI usage error
  2  Navigation failure or non-2xx/3xx HTTP error page (4xx/5xx)

Prerequisites:
  Playwright >=1.55.1 and Chromium browser binaries:
    npm i -D playwright && npx playwright install chromium

Examples:
  npx @origamitools/privacy-audit --url https://origamitools.com/ --marker SECRET_DOC_123
  npx @origamitools/privacy-audit \\
    --url https://origamitools.com/pdf-true-redact-xray/ \\
    --marker SECRET_FILENAME_99 \\
    --allow-telemetry-origin https://origamitools.com \\
    --allow-telemetry-route /api/events:event,tool,locale \\
    --json
`;
}

function parseRouteSpec(spec, telemetryOrigins, defaultFields) {
  const trimmed = spec.trim();
  if (!trimmed) {
    throw new Error('--allow-telemetry-route cannot be empty');
  }

  // Full URL form: https://origin/path[:f1,f2]
  if (/^https?:\/\//i.test(trimmed)) {
    const schemeEnd = trimmed.indexOf('://') + 3;
    const firstSlash = trimmed.indexOf('/', schemeEnd);
    if (firstSlash === -1) {
      throw new Error(`Telemetry route URL must include an exact pathname: "${trimmed}"`);
    }
    const colonAfterPath = trimmed.indexOf(':', firstSlash);
    const urlPart = colonAfterPath === -1 ? trimmed : trimmed.slice(0, colonAfterPath);
    const fieldsPart = colonAfterPath === -1 ? '' : trimmed.slice(colonAfterPath + 1);
    const parsed = new URL(urlPart);
    const allowedFields = fieldsPart
      ? fieldsPart.split(',').map((s) => s.trim()).filter(Boolean)
      : defaultFields;
    return [
      {
        origin: parsed.origin,
        pathname: parsed.pathname,
        ...(allowedFields ? { allowedFields } : {}),
      },
    ];
  }

  // Relative pathname form: /api/events[:f1,f2] — MUST pair with --allow-telemetry-origin
  if (!trimmed.startsWith('/')) {
    throw new Error(
      `--allow-telemetry-route must be an exact pathname starting with "/" or full https:// URL: "${trimmed}"`
    );
  }
  if (telemetryOrigins.length === 0) {
    throw new Error(
      `--allow-telemetry-route "${trimmed}" requires at least one --allow-telemetry-origin (pathname-only allowlisting is forbidden)`
    );
  }

  const colonIdx = trimmed.indexOf(':');
  const pathname = colonIdx === -1 ? trimmed : trimmed.slice(0, colonIdx);
  const fieldsPart = colonIdx === -1 ? '' : trimmed.slice(colonIdx + 1);
  const allowedFields = fieldsPart
    ? fieldsPart.split(',').map((s) => s.trim()).filter(Boolean)
    : defaultFields;

  return telemetryOrigins.map((origin) => ({
    origin,
    pathname,
    ...(allowedFields ? { allowedFields } : {}),
  }));
}

export function parseCliArgs(argv) {
  const opts = {
    url: null,
    markers: [],
    telemetryOrigins: [],
    telemetryRouteSpecs: [],
    defaultTelemetryFields: null,
    allowedOrigins: [],
    timeoutMs: 15_000,
    waitMs: 1_500,
    blockPrivateIps: false,
    noSandbox: false,
    json: false,
    help: false,
  };

  const requireValue = (flag, i) => {
    const val = argv[i];
    if (val == null || val.startsWith('--')) {
      throw new Error(`${flag} requires a value`);
    }
    return val;
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--no-sandbox') {
      opts.noSandbox = true;
    } else if (arg === '--block-private-ips') {
      opts.blockPrivateIps = true;
    } else if (arg === '--url') {
      opts.url = requireValue('--url', ++i);
    } else if (arg === '--marker') {
      opts.markers.push(requireValue('--marker', ++i));
    } else if (arg === '--allow-telemetry-origin') {
      const origin = new URL(requireValue('--allow-telemetry-origin', ++i)).origin;
      opts.telemetryOrigins.push(origin);
    } else if (arg === '--allow-telemetry-route') {
      opts.telemetryRouteSpecs.push(requireValue('--allow-telemetry-route', ++i));
    } else if (arg === '--allow-telemetry-fields') {
      opts.defaultTelemetryFields = requireValue('--allow-telemetry-fields', ++i)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (arg === '--allow-origin') {
      const origin = new URL(requireValue('--allow-origin', ++i)).origin;
      opts.allowedOrigins.push(origin);
    } else if (arg === '--timeout') {
      const n = Number(requireValue('--timeout', ++i));
      if (!Number.isFinite(n) || n <= 0) throw new Error('--timeout must be a positive number');
      opts.timeoutMs = n;
    } else if (arg === '--wait-ms') {
      const n = Number(requireValue('--wait-ms', ++i));
      if (!Number.isFinite(n) || n < 0) throw new Error('--wait-ms must be >= 0');
      opts.waitMs = n;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  if (!opts.help) {
    if (!opts.url) {
      throw new Error('Missing required option: --url <url> (use --help for usage)');
    }
    // Validate URL syntax upfront
    const parsedUrl = new URL(opts.url);
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error(`--url must use http:// or https:// (got "${parsedUrl.protocol}")`);
    }
    if (opts.blockPrivateIps && isPrivateOrLocalHost(parsedUrl.hostname)) {
      throw new Error(
        `Blocked private or local target host "${parsedUrl.hostname}" (--block-private-ips)`
      );
    }
  }

  const allowedTelemetry = [];
  for (const spec of opts.telemetryRouteSpecs) {
    allowedTelemetry.push(
      ...parseRouteSpec(spec, opts.telemetryOrigins, opts.defaultTelemetryFields)
    );
  }

  if (!opts.help && allowedTelemetry.length > 0) {
    // Fail fast on malformed or missing allowedFields telemetry rules before launching Chromium
    normalizeTelemetryRules(allowedTelemetry);
  }

  return {
    ...opts,
    allowedTelemetry,
  };
}

export async function runCli(argv = process.argv.slice(2), deps = {}) {
  const stdout = deps.stdout || process.stdout;
  const stderr = deps.stderr || process.stderr;
  const opts = parseCliArgs(argv);

  if (opts.help) {
    stdout.write(formatHelp());
    return { exitCode: 0, help: true };
  }

  const parsedTarget = new URL(opts.url);
  const targetOrigin = parsedTarget.origin;
  const lookupFn = deps.lookup || ((hostname) => dns.lookup(hostname, { all: true }));

  if (opts.blockPrivateIps) {
    await assertHostNotPrivate(parsedTarget.hostname, lookupFn);
  }

  let playwright = deps.playwright || null;
  if (!playwright) {
    try {
      playwright = await import('playwright');
    } catch {
      try {
        playwright = await import('playwright-core');
      } catch {
        throw new Error(
          'Playwright (>=1.55.1) is required to audit a live --url. Install it with: npm i -D playwright && npx playwright install chromium'
        );
      }
    }
  }

  const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined;
  let browser;
  try {
    browser = await playwright.chromium.launch({
      headless: true,
      chromiumSandbox: !opts.noSandbox,
      ...(executablePath ? { executablePath } : {}),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (!opts.noSandbox) {
      throw new Error(
        `Failed to launch Chromium with sandbox enabled (${msg}). If running inside a root CI container without user namespaces, pass --no-sandbox explicitly.`
      );
    }
    throw err;
  }

  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    const guard = createZeroUploadGuard(page, {
      initialOrigin: targetOrigin,
      allowedOrigins: [targetOrigin, ...opts.allowedOrigins],
      allowedTelemetry: opts.allowedTelemetry,
      markers: opts.markers,
      initialPhase: 'page-load',
    });

    if (opts.blockPrivateIps && typeof context.route === 'function') {
      const MAX_REDIRECT_HOPS = 10;
      const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
      await context.route('**/*', async (route) => {
        const req = route.request();
        const reqUrl = req.url();
        let reqParsed;
        try {
          reqParsed = new URL(reqUrl);
        } catch {
          await route.abort('blockedbyclient');
          return;
        }
        if (reqParsed.protocol !== 'http:' && reqParsed.protocol !== 'https:') {
          await route.continue();
          return;
        }
        try {
          await assertHostNotPrivate(reqParsed.hostname, lookupFn);
        } catch {
          await route.abort('blockedbyclient');
          return;
        }
        // Fail closed if route.fetch/route.fulfill are unavailable: route.continue()
        // lets Chromium follow 3xx redirects without re-invoking context.route().
        if (typeof route.fetch !== 'function' || typeof route.fulfill !== 'function') {
          await route.abort('blockedbyclient');
          return;
        }
        try {
          let currentUrl = reqUrl;
          let currentOrigin = reqParsed.origin;
          let currentMethod = typeof req.method === 'function' ? String(req.method() || 'GET').toUpperCase() : 'GET';
          let currentHeaders = null;
          let bodyDropped = false;
          let res = await route.fetch({ maxRedirects: 0 });
          let hops = 0;
          while (res && typeof res.status === 'function' && REDIRECT_STATUSES.has(res.status())) {
            const headers = typeof res.headers === 'function' ? res.headers() : {};
            const location = headers && typeof headers === 'object'
              ? headers.location || headers.Location || ''
              : '';
            if (!location) break;
            hops += 1;
            if (hops > MAX_REDIRECT_HOPS) {
              await route.abort('blockedbyclient');
              return;
            }
            let nextParsed;
            try {
              nextParsed = new URL(String(location), currentUrl);
            } catch {
              await route.abort('blockedbyclient');
              return;
            }
            if (nextParsed.protocol !== 'http:' && nextParsed.protocol !== 'https:') {
              await route.abort('blockedbyclient');
              return;
            }
            try {
              await assertHostNotPrivate(nextParsed.hostname, lookupFn);
            } catch {
              await route.abort('blockedbyclient');
              return;
            }
            const prevOrigin = currentOrigin;
            const prevProtocol = new URL(currentUrl).protocol;
            const crossOriginHop = nextParsed.origin !== prevOrigin;
            const isProtocolDowngrade = prevProtocol === 'https:' && nextParsed.protocol === 'http:';
            const status = res.status();
            const dropBodyNow = status === 303 || ((status === 301 || status === 302) && currentMethod === 'POST');
            if (dropBodyNow) {
              currentMethod = 'GET';
              bodyDropped = true;
            }
            if (currentHeaders === null) {
              currentHeaders = await readBaseRequestHeaders(req);
            }
            const hopHeaders = sanitizeRedirectHeaders(currentHeaders, {
              dropBodyHeaders: bodyDropped,
              dropAuthAndCookie: crossOriginHop,
              prevOrigin,
              isProtocolDowngrade,
            });
            currentHeaders = hopHeaders;
            currentOrigin = nextParsed.origin;
            currentUrl = nextParsed.toString();
            // Feed internally-followed redirect hops into the privacy guard so third-party origins,
            // marker leaks in Location URLs, and forwarded headers are audited just like browser hops.
            if (typeof guard.inspectRequest === 'function') {
              const hopUrl = currentUrl;
              const hopMethod = currentMethod;
              const hopBodyDropped = bodyDropped;
              const inspectedHopHeaders = { ...hopHeaders };
              guard.inspectRequest({
                url: () => hopUrl,
                method: () => hopMethod,
                headers: () => inspectedHopHeaders,
                allHeaders: async () => inspectedHopHeaders,
                postDataBuffer: () =>
                  hopBodyDropped || typeof req.postDataBuffer !== 'function' ? null : req.postDataBuffer(),
                isNavigationRequest: () => false,
                redirectedFrom: () => req,
              });
            }
            // Note: Playwright route.fetch() ignores `postData: undefined` and reuses the original
            // request body; pass explicit empty string `''` when dropping the body on POST->GET redirects.
            res = await route.fetch({
              url: currentUrl,
              method: currentMethod,
              headers: hopHeaders,
              ...(bodyDropped ? { postData: '' } : {}),
              maxRedirects: 0,
            });
          }
          await route.fulfill({ response: res });
        } catch {
          await route.abort('failed');
        }
      });
    }

    await guard.ready;

    let navRes = null;
    let navigationError = null;
    try {
      navRes = await page.goto(opts.url, { waitUntil: 'networkidle', timeout: opts.timeoutMs });
    } catch (err) {
      navigationError = err instanceof Error ? err.message : String(err);
    }

    const httpStatus = navRes && typeof navRes.status === 'function' ? navRes.status() : null;
    const finalUrl = typeof page.url === 'function' ? page.url() : opts.url;
    const navigationOk =
      !navigationError && httpStatus !== null && httpStatus >= 200 && httpStatus < 400;

    if (navigationOk && opts.waitMs > 0) {
      await page.waitForTimeout(opts.waitMs);
    }

    await guard.flush();
    const guardSummary = guard.getSummary();
    guard.detach();

    const summary = {
      url: opts.url,
      finalUrl,
      httpStatus,
      navigationOk,
      ...(navigationError ? { navigationError } : {}),
      markersChecked: opts.markers.length,
      ...guardSummary,
      ok: navigationOk && guardSummary.ok,
    };

    const exitCode = !navigationOk ? 2 : summary.ok ? 0 : 1;

    if (opts.json) {
      stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else if (!navigationOk) {
      const reason = navigationError
        ? `navigation failed (${navigationError})`
        : `HTTP status ${httpStatus ?? 'unknown'}`;
      stderr.write(`ERROR: Could not audit ${opts.url} — ${reason} (finalUrl: ${finalUrl})\n`);
    } else if (summary.ok) {
      stdout.write(
        `PASS: 0 privacy violations across ${summary.eventCount} observed network event(s) on ${finalUrl} (HTTP ${httpStatus})\n`
      );
    } else {
      stderr.write(
        `FAIL: ${summary.violationCount} privacy violation(s), coverageComplete=${summary.coverageComplete} on ${finalUrl}\n${JSON.stringify(
          { violations: summary.violations, incompleteCoverage: summary.incompleteCoverage },
          null,
          2
        )}\n`
      );
    }

    return { exitCode, summary };
  } finally {
    await browser.close();
  }
}

function isDirectCliInvocation() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(__filename);
  } catch {
    return path.resolve(process.argv[1]) === __filename;
  }
}

if (isDirectCliInvocation()) {
  runCli(process.argv.slice(2))
    .then(({ exitCode }) => {
      process.exit(exitCode);
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    });
}
