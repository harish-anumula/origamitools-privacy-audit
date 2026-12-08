#!/usr/bin/env node
// @origamitools/privacy-audit CLI (MIT License)
// Runs a zero-upload & zero-secret-leak Playwright audit against a target URL.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createZeroUploadGuard } from './index.mjs';

const __filename = fileURLToPath(import.meta.url);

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
  }

  const allowedTelemetry = [];
  for (const spec of opts.telemetryRouteSpecs) {
    allowedTelemetry.push(
      ...parseRouteSpec(spec, opts.telemetryOrigins, opts.defaultTelemetryFields)
    );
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

  const targetOrigin = new URL(opts.url).origin;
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
      allowedOrigins: [targetOrigin, ...opts.allowedOrigins],
      allowedTelemetry: opts.allowedTelemetry,
      markers: opts.markers,
      initialPhase: 'page-load',
    });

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
