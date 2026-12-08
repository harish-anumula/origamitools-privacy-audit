# `@origamitools/privacy-audit`

Standalone MIT-licensed Playwright network and WebSocket guard extracted from [OrigamiTools.com](https://origamitools.com) to continuously verify **`0 B uploaded`** and zero secret-marker leaks across browser-local web tools.

## What it catches

- **All HTTP methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`)** — never skips `GET`/`HEAD` query-string, body, or header exfiltration.
- **Context-wide WebSocket handshakes and outbound frames (`framesent`)** — attaches across every page in the `BrowserContext` (including popups and child tabs), catches unauthorized WebSocket origins plus plain, URL-encoded, base64, and base64url leaks in WebSocket URLs, exposed handshake headers, and frames, and reports `wsHandshakeHeadersChecked` explicitly in the summary.
- **Synthetic secret markers** — inspects URL paths, query strings, request headers (`headers()` + async `allHeaders()`), request bodies, and WebSocket frames for filename, document content, and password markers across **success, error, and cancellation** flows.
- **Fail-closed async header coverage** — records unavailable header reads in `incompleteCoverage` (`coverageComplete: false`) and fails `assertZeroUploads()` / `assertZeroUploadsAsync()` whenever header checks fail or remain unflushed.
- **Strict origin & telemetry allowlisting** — never allows telemetry by pathname alone; requires exact `origin` + exact `pathname` + cookieless headers (no `Cookie` / `Authorization`) + flat JSON primitive schema (`allowedFields`) + explicit `allowedQueryKeys` if query parameters are used + `<= 4 KiB` payload size + query size limits + zero body on read-only methods.
- **Unauthorized third-party origins** — flags any third-party `GET`, `HEAD`, `POST`, or WebSocket call not explicitly allowlisted.

## Installation & Prerequisites

```bash
npm install --save-dev @origamitools/privacy-audit playwright
npx playwright install chromium
```

`@origamitools/privacy-audit` itself has **zero runtime dependencies**. Running the CLI against a live `--url` requires `playwright` (or `playwright-core`) `>= 1.55.1` and an installed Chromium browser binary.

## Programmatic API (Playwright)

```js
import { chromium } from 'playwright';
import { createZeroUploadGuard } from '@origamitools/privacy-audit';

const browser = await chromium.launch({ chromiumSandbox: true });
const page = await browser.newPage();

const guard = createZeroUploadGuard(page, {
  allowedOrigins: ['https://origamitools.com'],
  allowedTelemetry: [
    {
      origin: 'https://origamitools.com',
      pathname: '/api/events',
      methods: ['POST'],
      maxBytes: 4096,
      requireCookieless: true,
      allowedFields: ['event', 'tool', 'locale', 'duration_ms'],
      // allowedQueryKeys: ['v'], // optional: query params on telemetry routes are rejected unless explicitly listed
    },
  ],
  markers: {
    filename: 'CONFIDENTIAL_SALARY_2026.pdf',
    content: 'SECRET_TOKEN_ALPHA_9981',
    password: 'PASS_PHRASE_NEVER_SEND',
  },
});

await guard.withPhase('success', async () => {
  await page.goto('https://origamitools.com/pdf-true-redact-xray/');
  // ...exercise local tool workflow...
});

await guard.withPhase('error', async () => {
  // ...trigger malformed-input error handling...
});

await guard.withPhase('cancel', async () => {
  // ...abort an in-flight job and verify zero leaks on cancellation...
});

await guard.assertZeroUploadsAsync();
guard.detach();
await browser.close();
```

## CLI Usage

```bash
npx @origamitools/privacy-audit --help

npx @origamitools/privacy-audit \
  --url https://origamitools.com/ \
  --marker SECRET_FILENAME_99 \
  --marker SECRET_CONTENT_42 \
  --allow-telemetry-origin https://origamitools.com \
  --allow-telemetry-route /api/events:event,tool,locale \
  --json
```

### CLI Flags

| Flag | Description |
|---|---|
| `--url <url>` | Target HTTP/HTTPS page URL to audit |
| `--marker <secret>` | Synthetic secret marker to scan across URLs, headers, bodies, and WebSockets (repeatable) |
| `--allow-telemetry-origin <origin>` | Explicit origin for cookieless telemetry (repeatable) |
| `--allow-telemetry-route <route>` | Exact telemetry pathname (`/api/events:f1,f2`, requires `--allow-telemetry-origin`) or full `https://origin/path:f1,f2` (repeatable) |
| `--allow-telemetry-fields <csv>` | Default comma-separated flat JSON keys allowed on telemetry routes |
| `--allow-origin <origin>` | Additional allowed same-site origin (repeatable) |
| `--timeout <ms>` | Navigation timeout (default `15000`) |
| `--wait-ms <ms>` | Post-load observation window in ms (default `1500`) |
| `--no-sandbox` | Disable Chromium OS sandbox (for root CI containers only; sandbox is enabled by default) |
| `--json` | Emit machine-readable JSON summary (includes `httpStatus`, `finalUrl`, `coverageComplete`, `wsHandshakeHeadersChecked`) |
| `-h, --help` | Print help and exit `0` |

### CLI Exit Codes

- `0` — Page returned HTTP 2xx/3xx, coverage was complete, and 0 privacy violations occurred.
- `1` — Privacy violation(s), incomplete header coverage, or CLI usage error.
- `2` — Navigation failure or non-2xx/3xx HTTP error page (4xx/5xx).

## Testing

```bash
npm test
```

## License

MIT — Copyright (c) 2026 Harish Anumula.
