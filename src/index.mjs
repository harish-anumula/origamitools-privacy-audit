// @origamitools/privacy-audit (MIT License)
// Reusable zero-upload network & WebSocket auditor for browser-local web apps.
// Inspects ALL HTTP methods (GET, HEAD, POST, PUT, PATCH, DELETE, etc.) and
// WebSocket handshakes/frames for origin violations, secret-marker leaks, and
// telemetry schema drift across success, error, and cancellation flows.

const IGNORED_PROTOCOLS = new Set(['blob:', 'data:', 'about:', 'javascript:']);
const READ_ONLY_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const SENSITIVE_TELEMETRY_HEADERS = new Set(['cookie', 'authorization', 'proxy-authorization']);
const STANDARD_REQUEST_HEADERS = new Set([
  ':authority',
  ':method',
  ':path',
  ':scheme',
  'accept',
  'accept-encoding',
  'accept-language',
  'cache-control',
  'connection',
  'content-length',
  'content-type',
  'cookie',
  'dnt',
  'host',
  'if-modified-since',
  'if-none-match',
  'origin',
  'pragma',
  'priority',
  'range',
  'referer',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
  'sec-fetch-user',
  'sec-websocket-extensions',
  'sec-websocket-key',
  'sec-websocket-protocol',
  'sec-websocket-version',
  'upgrade',
  'upgrade-insecure-requests',
  'user-agent',
]);
const DEFAULT_MAX_TELEMETRY_BYTES = 4096;
const DEFAULT_MAX_FIELD_LENGTH = 256;
const DEFAULT_MAX_GET_QUERY_BYTES = 2048;
const DEFAULT_MAX_SAME_ORIGIN_URL_BYTES = 4096;
const DEFAULT_MAX_SAME_ORIGIN_HEADER_BYTES = 4096;
const MAX_JSON_SCAN_DEPTH = 16;
const MAX_JSON_SCAN_NODES = 2048;
const MAX_JSON_SCAN_CHARS = 131_072;
const MAX_JSON_PARSE_BYTES = 262_144;
let guardInstanceCounter = 0;

function normalizeOrigin(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`Invalid origin: ${String(raw)}`);
  }
  const parsed = new URL(raw.trim());
  if (parsed.protocol === 'ws:') return `http://${parsed.host}`;
  if (parsed.protocol === 'wss:') return `https://${parsed.host}`;
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported origin protocol in "${raw}"`);
  }
  return parsed.origin;
}

function normalizePathname(pathname) {
  if (typeof pathname !== 'string' || !pathname.startsWith('/')) {
    throw new Error(`Telemetry pathname must start with "/": ${String(pathname)}`);
  }
  return pathname;
}

function toBase64(str) {
  return Buffer.from(str, 'utf8').toString('base64');
}

function toBase64Url(str) {
  return Buffer.from(str, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

/**
 * Normalize synthetic secret markers (array of strings or structured
 * { filename, content, password, custom } object) into compiled detectors.
 */
export function normalizeMarkers(markersInput) {
  const rawList = [];
  if (Array.isArray(markersInput)) {
    rawList.push(...markersInput);
  } else if (markersInput && typeof markersInput === 'object') {
    for (const key of ['filename', 'content', 'password']) {
      if (typeof markersInput[key] === 'string') rawList.push(markersInput[key]);
      else if (Array.isArray(markersInput[key])) rawList.push(...markersInput[key]);
    }
    if (Array.isArray(markersInput.custom)) {
      rawList.push(...markersInput.custom);
    }
  } else if (typeof markersInput === 'string') {
    rawList.push(markersInput);
  }

  const seen = new Set();
  const compiled = [];
  for (const item of rawList) {
    if (typeof item !== 'string') continue;
    const value = item.trim();
    if (!value || seen.has(value)) continue;
    seen.add(value);
    const b64 = toBase64(value);
    const b64NoPad = b64.replace(/=+$/g, '');
    const b64Url = toBase64Url(value);
    const urlEncoded = encodeURIComponent(value);
    compiled.push({
      marker: value,
      lower: value.toLowerCase(),
      urlEncodedLower: urlEncoded.toLowerCase(),
      b64,
      b64NoPad,
      b64Url,
    });
  }
  return compiled;
}

const MAX_B64_CANDIDATES = 256;
const MAX_B64_SCAN_CHARS = 65_536;
const BASE64_CANDIDATE_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g;

function resilientDecodePercentEncoded(str) {
  if (typeof str !== 'string' || !str.includes('%')) return str;
  return str.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      const bytes = [];
      for (let i = 0; i < seq.length; i += 3) {
        bytes.push(parseInt(seq.slice(i + 1, i + 3), 16));
      }
      return Buffer.from(bytes).toString('utf8');
    }
  });
}

function decodeBase64Candidate(raw, allowTrimTrailingRemainder = false) {
  if (typeof raw !== 'string') return '';
  let unpadded = raw.replace(/=+$/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (unpadded.length < 8) return '';
  let rem = unpadded.length % 4;
  if (rem === 1) {
    if (!allowTrimTrailingRemainder || unpadded.length < 9) return '';
    unpadded = unpadded.slice(0, -1);
    rem = 0;
  }
  const padded = rem === 0 ? unpadded : unpadded + '='.repeat(4 - rem);
  try {
    return Buffer.from(padded, 'base64').toString('utf8');
  } catch {
    return '';
  }
}

function maybeDecodeBase64Text(str) {
  if (typeof str !== 'string') return '';
  const trimmed = str.trim();
  if (trimmed.length < 8 || trimmed.length > 131_072) return '';
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed)) return '';
  return decodeBase64Candidate(trimmed);
}

function collectDecodedBase64CandidatesLower(sources) {
  const decodedChunks = [];
  const seenCandidates = new Set();
  let candidateCount = 0;
  let scannedChars = 0;
  let truncated = false;
  let truncatedReason = null;

  const markTruncated = (reason) => {
    if (!truncated) {
      truncated = true;
      truncatedReason = reason;
    }
  };

  const tryDecode = (cand, allowTrim = false) => {
    if (cand.length < 12 || seenCandidates.has(cand)) return true;
    if (candidateCount >= MAX_B64_CANDIDATES) {
      markTruncated(
        `base64-scan-limit-exceeded: MAX_B64_CANDIDATES (${MAX_B64_CANDIDATES}) reached`
      );
      return false;
    }
    if (scannedChars >= MAX_B64_SCAN_CHARS) {
      markTruncated(
        `base64-scan-limit-exceeded: MAX_B64_SCAN_CHARS (${MAX_B64_SCAN_CHARS}) reached`
      );
      return false;
    }
    const remaining = MAX_B64_SCAN_CHARS - scannedChars;
    let bounded = cand;
    if (cand.length > remaining) {
      bounded = cand.slice(0, remaining);
      markTruncated(
        `base64-scan-limit-exceeded: MAX_B64_SCAN_CHARS (${MAX_B64_SCAN_CHARS}) reached`
      );
    }
    seenCandidates.add(cand);
    candidateCount += 1;
    scannedChars += bounded.length;
    const decoded = decodeBase64Candidate(bounded, allowTrim);
    if (decoded) {
      decodedChunks.push(decoded.toLowerCase());
    }
    return !truncated;
  };

  for (const src of sources) {
    if (typeof src !== 'string' || src.length < 12) continue;
    if (truncated) break;
    BASE64_CANDIDATE_RE.lastIndex = 0;
    let match;
    while ((match = BASE64_CANDIDATE_RE.exec(src)) !== null) {
      const cand = match[0];
      if (!tryDecode(cand, true)) break;

      // Probe 1..3 character alignment offsets on base64/base64url tokens so
      // prefixes like `ab-U0VDUkVU...`, `ab_U0VDUkVU...`, or `xU0VDUkVU...`
      // cannot shift 4-char quartet alignment to evade detection.
      for (let offset = 1; offset <= 3; offset++) {
        if (cand.length - offset < 12) break;
        if (!tryDecode(cand.slice(offset), true)) break;
      }
      if (truncated) break;

      // URL paths and token IDs commonly use `/`, `-`, and `_` as separators while
      // base64/base64url also include them in their alphabet. Extract delimited
      // sub-tokens in addition to offset probes.
      if (cand.includes('/') || cand.includes('-') || cand.includes('_')) {
        for (const seg of cand.split(/[/_-]+/)) {
          if (seg.length >= 12 && !tryDecode(seg, true)) break;
        }
        if (truncated) break;
      }
    }
  }

  return { decodedChunks, truncated, truncatedReason };
}

/**
 * Recursively collect all object keys and string values from a parsed JSON value,
 * bounded by depth, node count, and total character count.
 */
export function collectParsedJsonStrings(root, limits = {}) {
  const maxDepth =
    typeof limits.maxDepth === 'number' && limits.maxDepth > 0
      ? limits.maxDepth
      : MAX_JSON_SCAN_DEPTH;
  const maxNodes =
    typeof limits.maxNodes === 'number' && limits.maxNodes > 0
      ? limits.maxNodes
      : MAX_JSON_SCAN_NODES;
  const maxChars =
    typeof limits.maxChars === 'number' && limits.maxChars > 0
      ? limits.maxChars
      : MAX_JSON_SCAN_CHARS;

  const strings = [];
  let nodeCount = 0;
  let totalChars = 0;
  let truncated = false;
  let truncatedReason = null;

  const markTruncated = (reason) => {
    if (!truncated) {
      truncated = true;
      truncatedReason = reason;
    }
  };

  const pushString = (str) => {
    if (!str) return true;
    if (totalChars >= maxChars) {
      markTruncated(`json-scan-limit-exceeded: MAX_JSON_SCAN_CHARS (${maxChars}) reached`);
      return false;
    }
    const remaining = maxChars - totalChars;
    if (str.length > remaining) {
      strings.push(str.slice(0, remaining));
      totalChars = maxChars;
      markTruncated(`json-scan-limit-exceeded: MAX_JSON_SCAN_CHARS (${maxChars}) reached`);
      return false;
    }
    strings.push(str);
    totalChars += str.length;
    return true;
  };

  const stack = [{ value: root, depth: 0 }];
  while (stack.length > 0 && !truncated) {
    const { value, depth } = stack.pop();
    if (value == null) continue;
    nodeCount += 1;
    if (nodeCount > maxNodes) {
      markTruncated(`json-scan-limit-exceeded: MAX_JSON_SCAN_NODES (${maxNodes}) reached`);
      break;
    }

    if (typeof value === 'string') {
      pushString(value);
      continue;
    }

    if (typeof value !== 'object') continue;

    if (depth >= maxDepth) {
      markTruncated(`json-scan-limit-exceeded: MAX_JSON_SCAN_DEPTH (${maxDepth}) reached`);
      break;
    }

    if (Array.isArray(value)) {
      for (let i = value.length - 1; i >= 0; i--) {
        stack.push({ value: value[i], depth: depth + 1 });
      }
    } else {
      const entries = Object.entries(value);
      for (let i = entries.length - 1; i >= 0; i--) {
        const [k, v] = entries[i];
        if (!pushString(k)) break;
        stack.push({ value: v, depth: depth + 1 });
      }
    }
  }

  return { strings, truncated, truncatedReason };
}

function tryParseJsonForScan(text, forceJson = false) {
  if (typeof text !== 'string') return null;
  const trimmed = text.trim();
  if (!trimmed) return null;
  const first = trimmed[0];
  const looksLikeJson = first === '{' || first === '[' || first === '"';
  if (!forceJson && !looksLikeJson) return null;
  if (trimmed.length > MAX_JSON_PARSE_BYTES) {
    return {
      ok: false,
      parsed: undefined,
      truncated: true,
      truncatedReason: `json-scan-limit-exceeded: JSON text (${trimmed.length} chars) exceeds MAX_JSON_PARSE_BYTES (${MAX_JSON_PARSE_BYTES})`,
    };
  }
  try {
    return { ok: true, parsed: JSON.parse(trimmed), truncated: false, truncatedReason: null };
  } catch {
    return null;
  }
}

/**
 * Scan a string or Buffer for any synthetic secret markers (raw, case-insensitive,
 * URL-encoded, base64, base64url, decoded base64 substrings, or JSON-unescaped
 * keys/string values such as `\uXXXX` escapes).
 */
export function findMarkerHits(input, compiledMarkers, scanOptions = null) {
  if (!compiledMarkers || compiledMarkers.length === 0 || input == null) return [];

  const text = Buffer.isBuffer(input)
    ? input.toString('utf8')
    : input instanceof Uint8Array
      ? Buffer.from(input).toString('utf8')
      : String(input);

  const latin1Lower =
    Buffer.isBuffer(input)
      ? input.toString('latin1').toLowerCase()
      : input instanceof Uint8Array
        ? Buffer.from(input).toString('latin1').toLowerCase()
        : '';

  if (!text && !latin1Lower) return [];

  const onTruncated =
    scanOptions && typeof scanOptions.onTruncated === 'function' ? scanOptions.onTruncated : null;

  const lower = text.toLowerCase();
  const decodedUriRawOnce = resilientDecodePercentEncoded(text);
  const decodedUriPlusOnce = resilientDecodePercentEncoded(text.replace(/\+/g, ' '));
  const decodedUriRawTwice = resilientDecodePercentEncoded(decodedUriRawOnce);
  const decodedUriPlusTwice = resilientDecodePercentEncoded(decodedUriPlusOnce);
  const decodedUriLower = `${decodedUriRawOnce}\n${decodedUriPlusOnce}\n${decodedUriRawTwice}\n${decodedUriPlusTwice}`.toLowerCase();

  const decodedWholeB64 = maybeDecodeBase64Text(text);
  const decodedWholeB64Lower = decodedWholeB64 ? decodedWholeB64.toLowerCase() : '';
  const b64Sources =
    decodedUriRawOnce !== text ? [text, decodedUriRawOnce] : [text];
  const b64Scan = collectDecodedBase64CandidatesLower(b64Sources);
  if (b64Scan.truncated && onTruncated) {
    onTruncated(b64Scan.truncatedReason);
  }
  const decodedSubB64Chunks = b64Scan.decodedChunks;

  const hits = [];
  const hitMarkerSet = new Set();
  for (const m of compiledMarkers) {
    if (lower.includes(m.lower) || (latin1Lower && latin1Lower.includes(m.lower))) {
      hits.push({ marker: m.marker, encoding: 'plain' });
      hitMarkerSet.add(m.marker);
    } else if (decodedUriLower.includes(m.lower) || lower.includes(m.urlEncodedLower)) {
      hits.push({ marker: m.marker, encoding: 'url-encoded' });
      hitMarkerSet.add(m.marker);
    } else if (text.includes(m.b64) || (m.b64NoPad.length >= 6 && text.includes(m.b64NoPad))) {
      hits.push({ marker: m.marker, encoding: 'base64' });
      hitMarkerSet.add(m.marker);
    } else if (m.b64Url.length >= 6 && text.includes(m.b64Url)) {
      hits.push({ marker: m.marker, encoding: 'base64url' });
      hitMarkerSet.add(m.marker);
    } else if (
      (decodedWholeB64Lower && decodedWholeB64Lower.includes(m.lower)) ||
      decodedSubB64Chunks.some((chunk) => chunk.includes(m.lower))
    ) {
      hits.push({ marker: m.marker, encoding: 'decoded-base64' });
      hitMarkerSet.add(m.marker);
    }
  }

  // Also parse valid JSON text and scan all decoded keys & string values so
  // JSON unicode escapes (e.g. `\u0053\u0045\u0043\u0052\u0045\u0054`) cannot bypass scanning.
  if (!scanOptions?.skipJsonParse) {
    const jsonAttempt = tryParseJsonForScan(text, Boolean(scanOptions?.forceJson));
    if (jsonAttempt) {
      if (jsonAttempt.truncated && onTruncated) {
        onTruncated(jsonAttempt.truncatedReason);
      } else if (jsonAttempt.ok) {
        const collected = collectParsedJsonStrings(jsonAttempt.parsed);
        if (collected.truncated && onTruncated) {
          onTruncated(collected.truncatedReason);
        }
        const remainingMarkers = compiledMarkers.filter((m) => !hitMarkerSet.has(m.marker));
        if (remainingMarkers.length > 0) {
          for (const str of collected.strings) {
            const subHits = findMarkerHits(str, remainingMarkers, {
              skipJsonParse: true,
              onTruncated,
            });
            for (const subHit of subHits) {
              if (!hitMarkerSet.has(subHit.marker)) {
                hitMarkerSet.add(subHit.marker);
                hits.push({
                  marker: subHit.marker,
                  encoding:
                    subHit.encoding === 'plain' ? 'json-decoded' : `json-${subHit.encoding}`,
                });
              }
            }
          }
        }
      }
    }
  }

  return hits;
}

/**
 * Normalize explicit telemetry allowlist rules.
 * Every rule MUST bind an exact origin AND an exact pathname — pathname-only
 * matching across arbitrary origins is never permitted.
 */
export function normalizeTelemetryRules(rulesInput = []) {
  if (!Array.isArray(rulesInput)) {
    throw new Error('allowedTelemetry must be an array of { origin, pathname, allowedFields } rules');
  }
  return rulesInput.map((rule, index) => {
    if (!rule || typeof rule !== 'object') {
      throw new Error(`allowedTelemetry[${index}] must be an object`);
    }
    if (!rule.origin || !rule.pathname) {
      throw new Error(
        `allowedTelemetry[${index}] must explicitly specify both "origin" and "pathname" (pathname-only allowlisting is forbidden)`
      );
    }
    const origin = normalizeOrigin(rule.origin);
    const pathname = normalizePathname(rule.pathname);
    const methods = new Set(
      (Array.isArray(rule.methods) && rule.methods.length > 0 ? rule.methods : ['POST']).map((m) =>
        String(m).toUpperCase()
      )
    );
    const allowedQueryKeys = Array.isArray(rule.allowedQueryKeys)
      ? new Set(rule.allowedQueryKeys.map((k) => String(k).trim()).filter(Boolean))
      : null;

    const isReadOnlyOnly = [...methods].every((m) => READ_ONLY_METHODS.has(m));
    let allowedFields = null;
    if (rule.allowedFields !== undefined) {
      if (!Array.isArray(rule.allowedFields)) {
        throw new Error(
          `allowedTelemetry[${index}].allowedFields must be a non-empty array of field names`
        );
      }
      const cleanedFields = rule.allowedFields.map((k) => String(k).trim()).filter(Boolean);
      if (cleanedFields.length === 0) {
        throw new Error(
          `allowedTelemetry[${index}].allowedFields must be non-empty (omitting or leaving allowedFields empty is forbidden)`
        );
      }
      allowedFields = new Set(cleanedFields);
    } else if (!isReadOnlyOnly) {
      throw new Error(
        `allowedTelemetry[${index}] must explicitly specify a non-empty "allowedFields" array (omitting allowedFields is forbidden)`
      );
    } else if (!allowedQueryKeys || allowedQueryKeys.size === 0) {
      throw new Error(
        `allowedTelemetry[${index}] must explicitly specify a non-empty "allowedFields" array (or "allowedQueryKeys" for read-only methods)`
      );
    }
    const maxBytes =
      typeof rule.maxBytes === 'number' && rule.maxBytes > 0
        ? rule.maxBytes
        : DEFAULT_MAX_TELEMETRY_BYTES;
    const maxFieldLength =
      typeof rule.maxFieldLength === 'number' && rule.maxFieldLength > 0
        ? rule.maxFieldLength
        : DEFAULT_MAX_FIELD_LENGTH;
    const requireCookieless = rule.requireCookieless !== false;
    const allowEmptyBody = rule.allowEmptyBody === true;

    return {
      origin,
      pathname,
      methods,
      allowedFields,
      allowedQueryKeys,
      maxBytes,
      maxFieldLength,
      requireCookieless,
      allowEmptyBody,
    };
  });
}

/**
 * Validate a telemetry payload against a flat-schema rule, and optionally scan
 * all JSON-decoded keys and string values against compiled secret markers.
 */
export function validateTelemetryPayload(
  bodyBuffer,
  rule,
  compiledMarkers = null,
  scanOptions = null
) {
  if (!rule || !rule.allowedFields || rule.allowedFields.size === 0) {
    return {
      ok: false,
      code: 'telemetry-schema-violation',
      reason: 'Telemetry rule must explicitly specify non-empty allowedFields',
    };
  }

  const bodyBytes = bodyBuffer ? bodyBuffer.byteLength : 0;
  if (bodyBytes > rule.maxBytes) {
    return {
      ok: false,
      code: 'telemetry-oversized',
      reason: `Payload ${bodyBytes} B exceeds telemetry limit ${rule.maxBytes} B`,
    };
  }

  if (bodyBytes === 0) {
    if (rule.allowEmptyBody) return { ok: true };
    return {
      ok: false,
      code: 'telemetry-schema-violation',
      reason: 'Telemetry body is empty (expected flat JSON object)',
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(bodyBuffer.toString('utf8'));
  } catch {
    return {
      ok: false,
      code: 'telemetry-schema-violation',
      reason: 'Telemetry body is not valid JSON',
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      code: 'telemetry-schema-violation',
      reason: 'Telemetry payload must be a flat JSON object',
    };
  }

  for (const [key, value] of Object.entries(parsed)) {
    if (!rule.allowedFields.has(key)) {
      return {
        ok: false,
        code: 'telemetry-schema-violation',
        reason: `Disallowed telemetry field "${key}"`,
      };
    }
    const t = typeof value;
    if (value !== null && t !== 'string' && t !== 'number' && t !== 'boolean') {
      return {
        ok: false,
        code: 'telemetry-schema-violation',
        reason: `Telemetry field "${key}" must be a primitive (nested objects/arrays are disallowed)`,
      };
    }
    if (t === 'string' && value.length > rule.maxFieldLength) {
      return {
        ok: false,
        code: 'telemetry-schema-violation',
        reason: `Telemetry field "${key}" exceeds max string length (${value.length} > ${rule.maxFieldLength})`,
      };
    }
  }

  if (Array.isArray(compiledMarkers) && compiledMarkers.length > 0) {
    const onTruncated =
      scanOptions && typeof scanOptions.onTruncated === 'function'
        ? scanOptions.onTruncated
        : null;
    const collected = collectParsedJsonStrings(parsed);
    if (collected.truncated && onTruncated) {
      onTruncated(collected.truncatedReason);
    }
    for (const str of collected.strings) {
      const hits = findMarkerHits(str, compiledMarkers, {
        skipJsonParse: true,
        onTruncated,
      });
      if (hits.length > 0) {
        const hit = hits[0];
        return {
          ok: false,
          code: 'secret-marker-leak',
          marker: hit.marker,
          encoding: hit.encoding === 'plain' ? 'json-decoded' : `json-${hit.encoding}`,
          reason: `Telemetry JSON payload leaked secret marker "${hit.marker}"`,
        };
      }
    }
  }

  return { ok: true };
}

function readSyncRequestHeaders(req) {
  if (typeof req.headers === 'function') {
    try {
      const h = req.headers();
      if (h && typeof h === 'object') return { ok: true, present: true, headers: h };
      return { ok: false, present: true, headers: {}, error: 'headers() returned non-object' };
    } catch (err) {
      return {
        ok: false,
        present: true,
        headers: {},
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
  if (req.headers != null && typeof req.headers === 'object') {
    return { ok: true, present: true, headers: req.headers };
  }
  return { ok: true, present: false, headers: {} };
}

function normalizeWsLookupUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const proto =
      parsed.protocol === 'wss:'
        ? 'https:'
        : parsed.protocol === 'ws:'
          ? 'http:'
          : parsed.protocol;
    return `${proto}//${parsed.host}${parsed.pathname}${parsed.search}`;
  } catch {
    return String(rawUrl || '');
  }
}

function isWebSocketUpgradeHeaders(headersObj) {
  if (!headersObj || typeof headersObj !== 'object') return false;
  for (const [k, v] of Object.entries(headersObj)) {
    const lower = k.toLowerCase();
    if (lower === 'sec-websocket-key') return true;
    if (lower === 'upgrade' && String(v || '').toLowerCase().includes('websocket')) return true;
  }
  return false;
}

function safeRequestBodyBuffer(req) {
  try {
    if (typeof req.postDataBuffer === 'function') {
      const buf = req.postDataBuffer();
      if (buf) return Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
    }
    if (typeof req.postData === 'function') {
      const text = req.postData();
      if (typeof text === 'string' && text.length > 0) {
        return Buffer.from(text, 'utf8');
      }
    }
  } catch {
    // ignore inaccessible body
  }
  return null;
}

function getLivePageOrigin(page) {
  try {
    const currentUrl = typeof page?.url === 'function' ? page.url() : '';
    if (!currentUrl) return null;
    const parsed = new URL(currentUrl);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.origin;
    }
  } catch {
    // ignore about:blank or invalid page URL
  }
  return null;
}

function getHeaderValueCaseInsensitive(headersObj, targetLowerName) {
  if (!headersObj || typeof headersObj !== 'object') return '';
  for (const [k, v] of Object.entries(headersObj)) {
    if (k.toLowerCase() === targetLowerName) {
      return String(v ?? '');
    }
  }
  return '';
}

function webrtcInitScript({ callbackName, storeKey }) {
  const g = globalThis;
  const installedKey = `${storeKey}__installed`;
  if (!Array.isArray(g[storeKey])) {
    try {
      Object.defineProperty(g, storeKey, {
        value: [],
        writable: true,
        configurable: true,
        enumerable: false,
      });
    } catch {
      g[storeKey] = [];
    }
  }
  const docId = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  let seq = 0;
  const record = (api, args) => {
    let iceServers = [];
    try {
      const cfg = args && args[0];
      if (cfg && typeof cfg === 'object' && Array.isArray(cfg.iceServers)) {
        iceServers = cfg.iceServers.map((s) => ({
          urls: s && s.urls !== undefined ? s.urls : undefined,
          username: s && typeof s.username === 'string' ? s.username : undefined,
        }));
      }
    } catch {
      // ignore malformed RTCConfiguration
    }
    const entry = {
      docId,
      seq: ++seq,
      api,
      iceServers,
      pageUrl: typeof g.location?.href === 'string' ? g.location.href : '',
      timestamp: new Date().toISOString(),
    };
    if (Array.isArray(g[storeKey])) {
      g[storeKey].push(entry);
    }
    try {
      if (callbackName && typeof g[callbackName] === 'function') {
        g[callbackName](entry);
      }
    } catch {
      // ignore callback transport errors; flush() also drains g[storeKey]
    }
  };
  let hookOk = true;
  for (const api of ['RTCPeerConnection', 'webkitRTCPeerConnection']) {
    const Orig = g[api];
    if (typeof Orig !== 'function') continue;
    if (Orig.__privacyAuditWrapped) continue;
    const Wrapped = new Proxy(Orig, {
      get(target, prop, receiver) {
        if (prop === '__privacyAuditWrapped') return true;
        return Reflect.get(target, prop, receiver);
      },
      construct(target, argArray, newTarget) {
        record(api, argArray);
        return Reflect.construct(target, argArray, newTarget);
      },
      apply(target, thisArg, argArray) {
        record(api, argArray);
        return Reflect.apply(target, thisArg, argArray);
      },
    });
    try {
      g[api] = Wrapped;
    } catch {
      // fall through to Object.defineProperty attempt below
    }
    if (g[api] !== Wrapped) {
      try {
        Object.defineProperty(g, api, {
          value: Wrapped,
          writable: true,
          configurable: true,
        });
      } catch {
        // non-configurable & non-writable global cannot be wrapped
      }
    }
    if (g[api] !== Wrapped) {
      hookOk = false;
    }
  }
  try {
    Object.defineProperty(g, installedKey, {
      value: hookOk,
      writable: true,
      configurable: true,
      enumerable: false,
    });
  } catch {
    try {
      g[installedKey] = hookOk;
    } catch {
      // ignore
    }
  }
  return hookOk;
}

/**
 * Create a Playwright zero-upload & zero-secret-leak guard attached to `page`.
 *
 * Inspects:
 * - ALL HTTP methods (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, etc.)
 * - WebSocket handshakes and every outbound `framesent` payload
 * - Destination origins (snapshotted initial origin + explicitly allowlisted origins/telemetry rules)
 * - Exact `(origin, pathname, allowedFields)` flat-schema cookieless telemetry rules
 * - Synthetic secret markers across URL path/query, headers, bodies (including JSON `\uXXXX` escapes),
 *   and WS frames across success, error, and cancellation phases.
 * - Page-document WebRTC (`RTCPeerConnection` / `webkitRTCPeerConnection`) instantiation via `addInitScript`.
 */
export function createZeroUploadGuard(page, options = {}) {
  if (!page || typeof page.on !== 'function') {
    throw new Error('createZeroUploadGuard requires a Playwright Page (or EventEmitter-compatible object)');
  }

  const instanceId = ++guardInstanceCounter;
  const webrtcStoreKey = `__privacyAuditWebRtcEvents_${instanceId}`;
  const webrtcCallbackName = `__privacyAuditReportWebRtc_${instanceId}`;

  const explicitSameOrigins = new Set(
    (Array.isArray(options.allowedOrigins) ? options.allowedOrigins : []).map(normalizeOrigin)
  );
  if (typeof options.origin === 'string' && options.origin.trim()) {
    explicitSameOrigins.add(normalizeOrigin(options.origin));
  }
  const allowPageOrigin = options.allowPageOrigin !== false;
  const allowWebRtc = options.allowWebRtc === true;

  // Snapshot the trusted initial page origin ONCE when the auditor attaches (or from explicit
  // `initialOrigin`). Never dynamically trust later cross-origin redirect destinations (`page.url()`).
  let snapshottedPageOrigin = null;
  if (typeof options.initialOrigin === 'string' && options.initialOrigin.trim()) {
    snapshottedPageOrigin = normalizeOrigin(options.initialOrigin);
  } else if (allowPageOrigin) {
    snapshottedPageOrigin = getLivePageOrigin(page);
  }

  const telemetryRules = normalizeTelemetryRules(options.allowedTelemetry || []);
  const allowedWebSocketOrigins = new Set(
    (Array.isArray(options.allowedWebSocketOrigins) ? options.allowedWebSocketOrigins : []).map(
      normalizeOrigin
    )
  );
  const compiledMarkers = normalizeMarkers(options.markers || []);
  const maxGetQueryBytes =
    typeof options.maxGetQueryBytes === 'number' && options.maxGetQueryBytes > 0
      ? options.maxGetQueryBytes
      : DEFAULT_MAX_GET_QUERY_BYTES;
  const maxSameOriginUrlBytes =
    typeof options.maxSameOriginUrlBytes === 'number' && options.maxSameOriginUrlBytes > 0
      ? options.maxSameOriginUrlBytes
      : DEFAULT_MAX_SAME_ORIGIN_URL_BYTES;
  const maxSameOriginHeaderBytes =
    typeof options.maxSameOriginHeaderBytes === 'number' && options.maxSameOriginHeaderBytes > 0
      ? options.maxSameOriginHeaderBytes
      : DEFAULT_MAX_SAME_ORIGIN_HEADER_BYTES;

  const violations = [];
  const events = [];
  const incompleteCoverage = [];
  const seenIncompleteReasons = new Set();
  const wsCleanupFns = [];
  const wsPageCleanupFns = [];
  const pendingHeaderChecks = new Set();
  const pendingSetupChecks = new Set();
  const seenRequests = new WeakSet();
  const seenFailedRequests = new WeakSet();
  const seenWebSockets = new WeakSet();
  const attachedWsPages = new WeakSet();
  const seenWebRtcEventKeys = new Set();
  const wsHandshakeQueueByUrl = new Map();
  const cdpWsUrlByRequestId = new Map();
  const unobservedWsQueueByUrl = new Map();
  let observedWsCount = 0;
  let inspectedWsHandshakeCount = 0;
  let webrtcMonitored = false;
  let detached = false;
  let resetGeneration = 0;
  let currentPhase = typeof options.initialPhase === 'string' ? options.initialPhase : 'default';

  const recordIncompleteCoverage = (generation, reason) => {
    if (generation !== resetGeneration) return;
    if (seenIncompleteReasons.has(reason)) return;
    seenIncompleteReasons.add(reason);
    incompleteCoverage.push(reason);
  };

  const makeScanOptions = (generation, surface, url, extra = {}) => ({
    ...extra,
    onTruncated: (reason) => {
      recordIncompleteCoverage(generation, `${reason} (${surface} on ${url})`);
    },
  });

  const getAllIncompleteCoverage = () => {
    const unobservedEntries = [];
    for (const queue of unobservedWsQueueByUrl.values()) {
      for (const entry of queue) {
        if (entry.generation === resetGeneration) {
          unobservedEntries.push(
            `WebSocket handshake headers were not observable for ${entry.wsUrl}`
          );
        }
      }
    }
    if (
      observedWsCount > 0 &&
      inspectedWsHandshakeCount < observedWsCount &&
      unobservedEntries.length === 0
    ) {
      unobservedEntries.push(
        `WebSocket handshake headers inspected for only ${inspectedWsHandshakeCount}/${observedWsCount} connection(s)`
      );
    }
    return [...incompleteCoverage, ...unobservedEntries];
  };

  const maybeLockInitialPageOrigin = (req, parsedOrigin) => {
    // Only lock lazily when the page was `about:blank` at attach time AND no explicit
    // allowedOrigins/origin/initialOrigin were supplied. Lock ONCE on the first non-redirected
    // document navigation (or first non-about:blank page URL), never on later redirects.
    if (!allowPageOrigin || snapshottedPageOrigin || explicitSameOrigins.size > 0) {
      return;
    }
    const isInitialDocNav =
      typeof req?.isNavigationRequest === 'function'
        ? req.isNavigationRequest() &&
          !(typeof req.redirectedFrom === 'function' && req.redirectedFrom())
        : false;
    if (isInitialDocNav && parsedOrigin) {
      snapshottedPageOrigin = parsedOrigin;
      return;
    }
    const liveOrigin = getLivePageOrigin(page);
    if (liveOrigin) {
      snapshottedPageOrigin = liveOrigin;
    }
  };

  const getEffectiveSameOrigins = () => {
    const origins = new Set(explicitSameOrigins);
    if (snapshottedPageOrigin) {
      origins.add(snapshottedPageOrigin);
    }
    return origins;
  };

  const findTelemetryRule = (origin, pathname) => {
    for (const rule of telemetryRules) {
      if (rule.origin === origin && rule.pathname === pathname) {
        return rule;
      }
    }
    return null;
  };

  const recordViolation = (violation) => {
    violations.push({
      phase: currentPhase,
      timestamp: new Date().toISOString(),
      ...violation,
    });
  };

  const recordWebRtcEvent = (evt) => {
    if (!evt || typeof evt !== 'object') return;
    const api = typeof evt.api === 'string' ? evt.api : 'RTCPeerConnection';
    const seqKey = `${evt.docId ?? ''}:${evt.seq ?? ''}:${api}:${evt.timestamp ?? ''}`;
    if (seenWebRtcEventKeys.has(seqKey)) return;
    seenWebRtcEventKeys.add(seqKey);

    const iceServers = Array.isArray(evt.iceServers) ? evt.iceServers : [];
    const pageUrl = typeof evt.pageUrl === 'string' ? evt.pageUrl : '';
    events.push({
      kind: 'webrtc',
      phase: currentPhase,
      api,
      url: pageUrl,
      iceServers,
    });

    if (!allowWebRtc) {
      recordViolation({
        phase: currentPhase,
        type: 'unauthorized-webrtc',
        api,
        url: pageUrl,
        iceServers,
        reason: `Disallowed ${api} instantiation detected (pass allowWebRtc: true to opt in)`,
      });
    }

    if (compiledMarkers.length > 0 && iceServers.length > 0) {
      const iceHits = findMarkerHits(
        JSON.stringify(iceServers),
        compiledMarkers,
        makeScanOptions(resetGeneration, 'webrtc-ice-servers', pageUrl || api)
      );
      for (const hit of iceHits) {
        recordViolation({
          phase: currentPhase,
          type: 'webrtc-marker-leak',
          surface: 'webrtc-ice-servers',
          api,
          url: pageUrl,
          marker: hit.marker,
          encoding: hit.encoding,
        });
      }
    }
  };

  const inspectHeadersForViolations = (headersObj, ctx) => {
    if (ctx.generation !== resetGeneration || !headersObj || typeof headersObj !== 'object') {
      return;
    }

    let customHeaderBytes = 0;
    const singleStandardHeaderLimit = Math.max(
      maxSameOriginHeaderBytes,
      DEFAULT_MAX_SAME_ORIGIN_HEADER_BYTES
    );

    for (const [headerName, headerValue] of Object.entries(headersObj)) {
      const lowerName = headerName.toLowerCase();
      const valStr = String(headerValue ?? '');

      if (compiledMarkers.length > 0) {
        const scanOpts = makeScanOptions(ctx.generation, `header:${lowerName}`, ctx.url);
        const headerHits = findMarkerHits(`${headerName}: ${valStr}`, compiledMarkers, scanOpts);
        const trimmedVal = valStr.trim();
        if (
          trimmedVal &&
          (trimmedVal[0] === '{' || trimmedVal[0] === '[' || trimmedVal[0] === '"')
        ) {
          const valHits = findMarkerHits(trimmedVal, compiledMarkers, scanOpts);
          for (const vh of valHits) {
            if (!headerHits.some((h) => h.marker === vh.marker)) {
              headerHits.push(vh);
            }
          }
        }
        for (const hit of headerHits) {
          const dedupeKey = `${lowerName}:${hit.marker}:${hit.encoding}`;
          if (!ctx.seenMarkerKeys.has(dedupeKey)) {
            ctx.seenMarkerKeys.add(dedupeKey);
            recordViolation({
              phase: ctx.phase,
              type: 'secret-marker-leak',
              surface: `header:${lowerName}`,
              method: ctx.method,
              url: ctx.url,
              origin: ctx.origin,
              pathname: ctx.pathname,
              marker: hit.marker,
              encoding: hit.encoding,
              bodyBytes: ctx.bodyBytes,
            });
          }
        }
      }

      if (ctx.checkCookielessTelemetry && SENSITIVE_TELEMETRY_HEADERS.has(lowerName)) {
        if (!ctx.seenSensitiveHeaders.has(lowerName)) {
          ctx.seenSensitiveHeaders.add(lowerName);
          recordViolation({
            phase: ctx.phase,
            type: 'telemetry-cookie-leak',
            method: ctx.method,
            url: ctx.url,
            origin: ctx.origin,
            pathname: ctx.pathname,
            header: lowerName,
            bodyBytes: ctx.bodyBytes,
            reason: `Cookieless telemetry route sent forbidden header "${lowerName}"`,
          });
        }
      }

      if (ctx.checkSameOriginHeaderSize) {
        const entryBytes = Buffer.byteLength(`${headerName}: ${valStr}`, 'utf8');
        if (!STANDARD_REQUEST_HEADERS.has(lowerName)) {
          customHeaderBytes += entryBytes;
        } else if (
          lowerName !== 'cookie' &&
          Buffer.byteLength(valStr, 'utf8') > singleStandardHeaderLimit &&
          !ctx.reportedOversizedHeaders
        ) {
          ctx.reportedOversizedHeaders = true;
          recordViolation({
            phase: ctx.phase,
            type: 'oversized-headers',
            method: ctx.method,
            url: ctx.url,
            origin: ctx.origin,
            pathname: ctx.pathname,
            header: lowerName,
            headerBytes: Buffer.byteLength(valStr, 'utf8'),
            bodyBytes: ctx.bodyBytes,
            reason: `Header "${lowerName}" (${Buffer.byteLength(valStr, 'utf8')} B) exceeds maxSameOriginHeaderBytes (${singleStandardHeaderLimit} B)`,
          });
        }
      }
    }

    if (
      ctx.checkSameOriginHeaderSize &&
      customHeaderBytes > maxSameOriginHeaderBytes &&
      !ctx.reportedOversizedHeaders
    ) {
      ctx.reportedOversizedHeaders = true;
      recordViolation({
        phase: ctx.phase,
        type: 'oversized-headers',
        method: ctx.method,
        url: ctx.url,
        origin: ctx.origin,
        pathname: ctx.pathname,
        headerBytes: customHeaderBytes,
        bodyBytes: ctx.bodyBytes,
        reason: `Custom request headers (${customHeaderBytes} B) exceed maxSameOriginHeaderBytes (${maxSameOriginHeaderBytes} B)`,
      });
    }
  };

  const drainWebRtcEventsFromPages = async () => {
    if (!webrtcMonitored) return;
    const pagesToDrain = new Set([page]);
    if (browserContext && typeof browserContext.pages === 'function') {
      try {
        for (const p of browserContext.pages()) {
          if (p) pagesToDrain.add(p);
        }
      } catch {
        // ignore
      }
    }
    for (const p of pagesToDrain) {
      if (typeof p.evaluate !== 'function') continue;
      if (typeof p.isClosed === 'function') {
        try {
          if (p.isClosed()) continue;
        } catch {
          // ignore
        }
      }
      try {
        const drained = await p.evaluate((key) => {
          const installed = Boolean(globalThis[`${key}__installed`]);
          const list = globalThis[key];
          const events = !Array.isArray(list) || list.length === 0 ? [] : list.splice(0, list.length);
          return { installed, events };
        }, webrtcStoreKey);
        if (Array.isArray(drained)) {
          for (const evt of drained) {
            recordWebRtcEvent(evt);
          }
        } else if (drained && typeof drained === 'object') {
          if (Array.isArray(drained.events)) {
            for (const evt of drained.events) {
              recordWebRtcEvent(evt);
            }
          }
          if (drained.installed === false && getLivePageOrigin(p) !== null) {
            webrtcMonitored = false;
          }
        }
      } catch {
        // Page may have navigated or closed before flush; real-time binding captures pre-close events
      }
    }
  };

  const waitForSetup = async () => {
    while (pendingSetupChecks.size > 0) {
      await Promise.allSettled([...pendingSetupChecks]);
    }
  };

  const flush = async () => {
    await waitForSetup();
    await drainWebRtcEventsFromPages();
    while (pendingHeaderChecks.size > 0) {
      await Promise.allSettled([...pendingHeaderChecks]);
    }
  };

  const onRequest = (req) => {
    if (req && typeof req === 'object') {
      if (seenRequests.has(req)) return;
      seenRequests.add(req);
    }
    const method = String(req.method?.() || 'GET').toUpperCase();
    const url = String(req.url?.() || '');
    if (!url) return;

    const requestPhase = currentPhase;
    const requestGeneration = resetGeneration;

    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      recordViolation({
        phase: requestPhase,
        type: 'invalid-url',
        method,
        url,
        reason: 'Could not parse outbound request URL',
      });
      return;
    }

    if (IGNORED_PROTOCOLS.has(parsed.protocol)) return;

    const syncHeadersRes = readSyncRequestHeaders(req);
    const syncHeaders = syncHeadersRes.headers;
    const hasAsyncHeaders = typeof req.allHeaders === 'function';
    if (!syncHeadersRes.present && !hasAsyncHeaders) {
      recordIncompleteCoverage(
        requestGeneration,
        `request-allHeaders-unavailable: neither headers() nor allHeaders() exposed for ${method} ${url}`
      );
    } else {
      if (!syncHeadersRes.ok) {
        recordIncompleteCoverage(
          requestGeneration,
          `headers() unavailable for ${method} ${url}: ${syncHeadersRes.error}`
        );
      }
      if (!hasAsyncHeaders) {
        recordIncompleteCoverage(
          requestGeneration,
          `request-allHeaders-unavailable: sync headers() only (allHeaders() missing) for ${method} ${url}`
        );
      }
    }
    const bodyBuffer = safeRequestBodyBuffer(req);
    const bodyBytes = bodyBuffer ? bodyBuffer.byteLength : 0;

    events.push({
      kind: 'http',
      phase: requestPhase,
      method,
      url,
      origin: parsed.origin,
      pathname: parsed.pathname,
      bodyBytes,
    });

    maybeLockInitialPageOrigin(req, parsed.origin);
    const sameOrigins = getEffectiveSameOrigins();
    const isSameOrigin = sameOrigins.has(parsed.origin);
    const matchedTelemetry = findTelemetryRule(parsed.origin, parsed.pathname);
    const checkCookielessTelemetry = Boolean(
      matchedTelemetry && matchedTelemetry.methods.has(method) && matchedTelemetry.requireCookieless
    );
    const checkSameOriginHeaderSize = Boolean(isSameOrigin || matchedTelemetry);

    const headerCtx = {
      phase: requestPhase,
      generation: requestGeneration,
      method,
      url,
      origin: parsed.origin,
      pathname: parsed.pathname,
      bodyBytes,
      checkCookielessTelemetry,
      checkSameOriginHeaderSize,
      reportedOversizedHeaders: false,
      seenMarkerKeys: new Set(),
      seenSensitiveHeaders: new Set(),
    };

    // 1. Scan ALL outbound surfaces on EVERY method (including GET and HEAD) for synthetic markers
    if (compiledMarkers.length > 0) {
      const urlHits = findMarkerHits(
        url,
        compiledMarkers,
        makeScanOptions(requestGeneration, parsed.search ? 'url-query' : 'url-path', url)
      );
      for (const hit of urlHits) {
        recordViolation({
          phase: requestPhase,
          type: 'secret-marker-leak',
          surface: parsed.search ? 'url-query' : 'url-path',
          method,
          url,
          origin: parsed.origin,
          pathname: parsed.pathname,
          marker: hit.marker,
          encoding: hit.encoding,
          bodyBytes,
        });
      }
    }

    // Inspect synchronous headers immediately, AND asynchronously inspect Playwright `req.allHeaders()`
    // (which includes Cookie & Authorization headers omitted from `req.headers()`).
    // Never silently swallow `allHeaders()` failures — record in `incompleteCoverage` so audit fails closed.
    inspectHeadersForViolations(syncHeaders, headerCtx);
    if (typeof req.allHeaders === 'function') {
      let headersPromise;
      try {
        headersPromise = Promise.resolve(req.allHeaders());
      } catch (err) {
        headersPromise = Promise.reject(err);
      }
      const pending = headersPromise
        .then((allHeaders) => {
          if (allHeaders && typeof allHeaders === 'object') {
            inspectHeadersForViolations(allHeaders, headerCtx);
            if (isWebSocketUpgradeHeaders(allHeaders)) {
              enqueueWsHandshake(normalizeWsLookupUrl(url), allHeaders, 'http-upgrade', requestGeneration);
            }
          } else {
            recordIncompleteCoverage(
              requestGeneration,
              `allHeaders() returned non-object for ${method} ${url}`
            );
          }
        })
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          recordIncompleteCoverage(
            requestGeneration,
            `allHeaders() unavailable for ${method} ${url}: ${msg}`
          );
        })
        .finally(() => {
          pendingHeaderChecks.delete(pending);
        });
      pendingHeaderChecks.add(pending);
    }

    const seenBodyMarkers = new Set();
    if (compiledMarkers.length > 0 && bodyBuffer && bodyBytes > 0) {
      const contentType = getHeaderValueCaseInsensitive(syncHeaders, 'content-type').toLowerCase();
      const forceJson = contentType.includes('json');
      const bodyHits = findMarkerHits(
        bodyBuffer,
        compiledMarkers,
        makeScanOptions(requestGeneration, 'request-body', url, { forceJson })
      );
      for (const hit of bodyHits) {
        seenBodyMarkers.add(hit.marker);
        recordViolation({
          phase: requestPhase,
          type: 'secret-marker-leak',
          surface: 'request-body',
          method,
          url,
          origin: parsed.origin,
          pathname: parsed.pathname,
          marker: hit.marker,
          encoding: hit.encoding,
          bodyBytes,
        });
      }
    }

    // Enforce query-string size cap BEFORE any telemetry allowlist early return
    const queryBytes = Buffer.byteLength(parsed.search || '', 'utf8');
    if (queryBytes > maxGetQueryBytes) {
      recordViolation({
        phase: requestPhase,
        type: 'oversized-query',
        method,
        url,
        origin: parsed.origin,
        pathname: parsed.pathname,
        queryBytes,
        bodyBytes,
        reason: `Query string (${queryBytes} B) exceeds maxGetQueryBytes (${maxGetQueryBytes} B)`,
      });
    }

    // Enforce URL path+query byte cap on allowed same-origin and telemetry requests
    if (isSameOrigin || matchedTelemetry) {
      const urlPathQueryBytes = Buffer.byteLength(
        `${parsed.pathname || ''}${parsed.search || ''}`,
        'utf8'
      );
      if (urlPathQueryBytes > maxSameOriginUrlBytes) {
        recordViolation({
          phase: requestPhase,
          type: 'oversized-url',
          method,
          url,
          origin: parsed.origin,
          pathname: parsed.pathname,
          urlBytes: urlPathQueryBytes,
          bodyBytes,
          reason: `URL path+query (${urlPathQueryBytes} B) exceeds maxSameOriginUrlBytes (${maxSameOriginUrlBytes} B)`,
        });
      }
    }

    // 2. Enforce destination origin + exact (origin, pathname, flat-schema) telemetry rules
    if (!isSameOrigin && !matchedTelemetry) {
      recordViolation({
        phase: requestPhase,
        type: 'unauthorized-origin',
        method,
        url,
        origin: parsed.origin,
        pathname: parsed.pathname,
        bodyBytes,
        reason: `Origin "${parsed.origin}" is neither same-origin nor an explicitly allowlisted telemetry origin+route`,
      });
      return;
    }

    if (matchedTelemetry) {
      if (!matchedTelemetry.methods.has(method)) {
        recordViolation({
          phase: requestPhase,
          type: 'telemetry-method-violation',
          method,
          url,
          origin: parsed.origin,
          pathname: parsed.pathname,
          bodyBytes,
          reason: `Method ${method} is not allowlisted for telemetry route ${matchedTelemetry.origin}${matchedTelemetry.pathname}`,
        });
        return;
      }

      // Require explicit allowlisted query keys whenever query parameters are present on telemetry URLs
      if (parsed.search && parsed.search.length > 1) {
        if (!matchedTelemetry.allowedQueryKeys || matchedTelemetry.allowedQueryKeys.size === 0) {
          recordViolation({
            phase: requestPhase,
            type: 'telemetry-query-violation',
            method,
            url,
            origin: parsed.origin,
            pathname: parsed.pathname,
            queryBytes,
            bodyBytes,
            reason: `Query parameters are disallowed on telemetry route ${matchedTelemetry.origin}${matchedTelemetry.pathname} without explicit allowedQueryKeys`,
          });
        } else {
          for (const [qKey, qVal] of parsed.searchParams.entries()) {
            if (!matchedTelemetry.allowedQueryKeys.has(qKey)) {
              recordViolation({
                phase: requestPhase,
                type: 'telemetry-query-violation',
                method,
                url,
                origin: parsed.origin,
                pathname: parsed.pathname,
                queryBytes,
                bodyBytes,
                reason: `Disallowed telemetry query key "${qKey}"`,
              });
              break;
            }
            if (qVal.length > matchedTelemetry.maxFieldLength) {
              recordViolation({
                phase: requestPhase,
                type: 'telemetry-query-violation',
                method,
                url,
                origin: parsed.origin,
                pathname: parsed.pathname,
                queryBytes,
                bodyBytes,
                reason: `Telemetry query parameter "${qKey}" exceeds max length (${qVal.length} > ${matchedTelemetry.maxFieldLength})`,
              });
              break;
            }
          }
        }
      }

      if (READ_ONLY_METHODS.has(method)) {
        if (bodyBytes > 0) {
          recordViolation({
            phase: requestPhase,
            type: 'unauthorized-upload',
            method,
            url,
            origin: parsed.origin,
            pathname: parsed.pathname,
            bodyBytes,
            reason: `${method} telemetry request unexpectedly carried a ${bodyBytes} B body`,
          });
        }
      } else {
        const check = validateTelemetryPayload(
          bodyBuffer,
          matchedTelemetry,
          compiledMarkers,
          makeScanOptions(requestGeneration, 'telemetry-json', url)
        );
        if (!check.ok) {
          if (check.code === 'secret-marker-leak' && seenBodyMarkers.has(check.marker)) {
            return;
          }
          recordViolation({
            phase: requestPhase,
            type: check.code,
            ...(check.code === 'secret-marker-leak'
              ? {
                  surface: 'request-body',
                  marker: check.marker,
                  encoding: check.encoding,
                }
              : {}),
            method,
            url,
            origin: parsed.origin,
            pathname: parsed.pathname,
            bodyBytes,
            reason: check.reason,
          });
        }
      }
      return;
    }

    // Same-origin non-telemetry request
    if (READ_ONLY_METHODS.has(method)) {
      if (bodyBytes > 0) {
        recordViolation({
          phase: requestPhase,
          type: 'unauthorized-upload',
          method,
          url,
          origin: parsed.origin,
          pathname: parsed.pathname,
          bodyBytes,
          reason: `${method} request unexpectedly carried a ${bodyBytes} B body`,
        });
      }
      return;
    }

    // Any non-GET/HEAD/OPTIONS request without an explicit telemetry rule is an unauthorized upload
    recordViolation({
      type: 'unauthorized-upload',
      method,
      url,
      origin: parsed.origin,
      pathname: parsed.pathname,
      bodyBytes,
      reason: `Disallowed ${method} request to ${parsed.origin}${parsed.pathname}`,
    });
  };

  const onRequestFailed = (req) => {
    if (req && typeof req === 'object') {
      if (seenFailedRequests.has(req)) return;
      seenFailedRequests.add(req);
    }
    const method = String(req.method?.() || 'GET').toUpperCase();
    const url = String(req.url?.() || '');
    const failureText = req.failure?.()?.errorText || 'failed';
    events.push({
      kind: 'http-failed',
      phase: currentPhase,
      method,
      url,
      failureText,
    });
  };

  const inspectWsHandshakeHeaders = (headersObj, wsCtx) => {
    if (wsCtx.generation !== resetGeneration || !headersObj || typeof headersObj !== 'object') {
      return;
    }
    if (compiledMarkers.length === 0) return;
    for (const [headerName, headerValue] of Object.entries(headersObj)) {
      const lowerName = headerName.toLowerCase();
      const valStr = String(headerValue ?? '');
      const scanOpts = makeScanOptions(
        wsCtx.generation,
        `websocket-handshake-header:${lowerName}`,
        wsCtx.wsUrl
      );
      const hits = findMarkerHits(`${headerName}: ${valStr}`, compiledMarkers, scanOpts);
      const trimmedVal = valStr.trim();
      if (
        trimmedVal &&
        (trimmedVal[0] === '{' || trimmedVal[0] === '[' || trimmedVal[0] === '"')
      ) {
        const valHits = findMarkerHits(trimmedVal, compiledMarkers, scanOpts);
        for (const vh of valHits) {
          if (!hits.some((h) => h.marker === vh.marker)) {
            hits.push(vh);
          }
        }
      }
      for (const hit of hits) {
        const dedupeKey = `${lowerName}:${hit.marker}:${hit.encoding}`;
        if (!wsCtx.seenMarkerKeys.has(dedupeKey)) {
          wsCtx.seenMarkerKeys.add(dedupeKey);
          recordViolation({
            phase: wsCtx.phase,
            type: 'websocket-marker-leak',
            surface: `websocket-handshake-header:${lowerName}`,
            url: wsCtx.wsUrl,
            origin: wsCtx.wsOrigin,
            pathname: wsCtx.wsPathname,
            marker: hit.marker,
            encoding: hit.encoding,
          });
        }
      }
    }
  };

  const enqueueWsHandshake = (lookupKey, headers, source, generation) => {
    if (!lookupKey || generation !== resetGeneration) return;
    const waitingQueue = unobservedWsQueueByUrl.get(lookupKey);
    while (waitingQueue && waitingQueue.length > 0) {
      const conn = waitingQueue.shift();
      if (waitingQueue.length === 0) unobservedWsQueueByUrl.delete(lookupKey);
      if (conn.generation === resetGeneration) {
        if (source !== 'cdp') {
          inspectWsHandshakeHeaders(headers, conn);
        }
        inspectedWsHandshakeCount += 1;
        return;
      }
    }
    let queue = wsHandshakeQueueByUrl.get(lookupKey);
    if (!queue) {
      queue = [];
      wsHandshakeQueueByUrl.set(lookupKey, queue);
    }
    queue.push({ headers, source, generation });
  };

  const consumeWsHandshake = (lookupKey, generation) => {
    const queue = wsHandshakeQueueByUrl.get(lookupKey);
    if (!queue) return null;
    while (queue.length > 0) {
      const record = queue.shift();
      if (queue.length === 0) wsHandshakeQueueByUrl.delete(lookupKey);
      if (record.generation === generation) {
        return record;
      }
    }
    return null;
  };

  const onWebSocket = (ws) => {
    if (ws && typeof ws === 'object') {
      if (seenWebSockets.has(ws)) return;
      seenWebSockets.add(ws);
    }

    const wsPhase = currentPhase;
    const wsGeneration = resetGeneration;
    const wsUrl = String(ws.url?.() || '');
    let wsOrigin = '';
    let wsPathname = '';
    try {
      const parsed = new URL(wsUrl);
      wsOrigin = normalizeOrigin(parsed.origin);
      wsPathname = parsed.pathname;
    } catch {
      recordViolation({
        phase: wsPhase,
        type: 'invalid-websocket-url',
        url: wsUrl,
        reason: 'Could not parse WebSocket URL',
      });
      return;
    }

    observedWsCount += 1;

    events.push({
      kind: 'websocket-open',
      phase: wsPhase,
      url: wsUrl,
      origin: wsOrigin,
      pathname: wsPathname,
    });

    const isAllowedWsOrigin = allowedWebSocketOrigins.has(wsOrigin);
    if (!isAllowedWsOrigin) {
      recordViolation({
        phase: wsPhase,
        type: 'unauthorized-websocket-origin',
        url: wsUrl,
        origin: wsOrigin,
        pathname: wsPathname,
        reason: `WebSocket origin "${wsOrigin}" is not in allowedWebSocketOrigins`,
      });
    }

    if (compiledMarkers.length > 0) {
      const urlHits = findMarkerHits(
        wsUrl,
        compiledMarkers,
        makeScanOptions(wsGeneration, 'websocket-url', wsUrl)
      );
      for (const hit of urlHits) {
        recordViolation({
          phase: wsPhase,
          type: 'websocket-marker-leak',
          surface: 'websocket-url',
          url: wsUrl,
          origin: wsOrigin,
          pathname: wsPathname,
          marker: hit.marker,
          encoding: hit.encoding,
        });
      }
    }

    // Inspect WebSocket handshake headers per connection using either direct ws/request headers
    // or a single fresh FIFO handshake record from HTTP Upgrade / CDP.
    // Never reuse a cached URL handshake across reconnects or concurrent sockets.
    const wsLookupKey = normalizeWsLookupUrl(wsUrl);
    const wsReq = typeof ws.request === 'function' ? ws.request() : null;
    const headerSource = wsReq && typeof wsReq === 'object' ? wsReq : ws;
    const hasSyncWsHeaders =
      typeof headerSource.headers === 'function' ||
      (headerSource.headers && typeof headerSource.headers === 'object');
    const hasAsyncWsHeaders = typeof headerSource.allHeaders === 'function';
    const wsCtx = {
      phase: wsPhase,
      generation: wsGeneration,
      wsUrl,
      wsOrigin,
      wsPathname,
      seenMarkerKeys: new Set(),
    };

    if (hasSyncWsHeaders || hasAsyncWsHeaders) {
      // Consume one matching queued CDP/HTTP upgrade handshake record for this connection
      // so a subsequent reconnect to the same URL can never inherit this socket's record.
      consumeWsHandshake(wsLookupKey, wsGeneration);
      let observedCleanly = true;

      if (hasSyncWsHeaders) {
        const syncRes = readSyncRequestHeaders(headerSource);
        if (syncRes.ok) {
          inspectWsHandshakeHeaders(syncRes.headers, wsCtx);
        } else {
          observedCleanly = false;
          recordIncompleteCoverage(
            wsGeneration,
            `WebSocket handshake headers() unavailable for ${wsUrl}: ${syncRes.error}`
          );
        }
      }

      if (hasAsyncWsHeaders) {
        let wsHeadersPromise;
        try {
          wsHeadersPromise = Promise.resolve(headerSource.allHeaders());
        } catch (err) {
          wsHeadersPromise = Promise.reject(err);
        }
        const pending = wsHeadersPromise
          .then((allHeaders) => {
            if (allHeaders && typeof allHeaders === 'object') {
              inspectWsHandshakeHeaders(allHeaders, wsCtx);
              if (wsGeneration === resetGeneration) {
                inspectedWsHandshakeCount += 1;
              }
            } else {
              recordIncompleteCoverage(
                wsGeneration,
                `WebSocket handshake allHeaders() returned non-object for ${wsUrl}`
              );
            }
          })
          .catch((err) => {
            const msg = err instanceof Error ? err.message : String(err);
            recordIncompleteCoverage(
              wsGeneration,
              `WebSocket handshake allHeaders() unavailable for ${wsUrl}: ${msg}`
            );
          })
          .finally(() => {
            pendingHeaderChecks.delete(pending);
          });
        pendingHeaderChecks.add(pending);
      } else if (observedCleanly) {
        inspectedWsHandshakeCount += 1;
      }
    } else {
      const freshHandshake = consumeWsHandshake(wsLookupKey, wsGeneration);
      if (freshHandshake) {
        // CDP handshakes were already scanned on arrival; scan HTTP Upgrade or un-scanned records cleanly.
        if (freshHandshake.source !== 'cdp') {
          inspectWsHandshakeHeaders(freshHandshake.headers, wsCtx);
        }
        inspectedWsHandshakeCount += 1;
      } else {
        let waitingQueue = unobservedWsQueueByUrl.get(wsLookupKey);
        if (!waitingQueue) {
          waitingQueue = [];
          unobservedWsQueueByUrl.set(wsLookupKey, waitingQueue);
        }
        waitingQueue.push(wsCtx);
      }
    }

    const onFrameSent = (frame) => {
      const payload = frame && typeof frame === 'object' ? frame.payload : frame;
      const payloadBytes = Buffer.isBuffer(payload)
        ? payload.byteLength
        : typeof payload === 'string'
          ? Buffer.byteLength(payload, 'utf8')
          : 0;

      events.push({
        kind: 'websocket-framesent',
        phase: currentPhase,
        url: wsUrl,
        origin: wsOrigin,
        payloadBytes,
      });

      if (compiledMarkers.length > 0 && payload != null) {
        const frameHits = findMarkerHits(
          payload,
          compiledMarkers,
          makeScanOptions(resetGeneration, 'websocket-framesent', wsUrl)
        );
        for (const hit of frameHits) {
          recordViolation({
            type: 'websocket-marker-leak',
            surface: 'websocket-framesent',
            url: wsUrl,
            origin: wsOrigin,
            pathname: wsPathname,
            marker: hit.marker,
            encoding: hit.encoding,
            payloadBytes,
          });
        }
      }

      if (!isAllowedWsOrigin) {
        recordViolation({
          type: 'unauthorized-websocket-frame',
          url: wsUrl,
          origin: wsOrigin,
          pathname: wsPathname,
          payloadBytes,
          reason: `Sent ${payloadBytes} B WebSocket frame to unapproved origin "${wsOrigin}"`,
        });
      }
    };

    if (typeof ws.on === 'function') {
      ws.on('framesent', onFrameSent);
      wsCleanupFns.push(() => {
        if (typeof ws.off === 'function') ws.off('framesent', onFrameSent);
        else if (typeof ws.removeListener === 'function') ws.removeListener('framesent', onFrameSent);
      });
    }
  };

  const attachPageWebSocket = (targetPage) => {
    if (!targetPage || typeof targetPage.on !== 'function' || attachedWsPages.has(targetPage)) {
      return;
    }
    attachedWsPages.add(targetPage);
    targetPage.on('websocket', onWebSocket);
    wsPageCleanupFns.push(() => {
      const targetOff =
        typeof targetPage.off === 'function'
          ? targetPage.off.bind(targetPage)
          : targetPage.removeListener?.bind(targetPage);
      if (targetOff) {
        targetOff('websocket', onWebSocket);
      }
    });

    // Best-effort CDP WebSocket handshake hook when BrowserContext supports Chromium CDP sessions
    if (browserContext && typeof browserContext.newCDPSession === 'function') {
      const cdpPromise = Promise.resolve()
        .then(() => browserContext.newCDPSession(targetPage))
        .then(async (cdp) => {
          if (!cdp || typeof cdp.send !== 'function' || typeof cdp.on !== 'function') return;
          if (detached) {
            if (typeof cdp.detach === 'function') {
              Promise.resolve(cdp.detach()).catch(() => {});
            }
            return;
          }
          await cdp.send('Network.enable');
          if (detached) {
            if (typeof cdp.detach === 'function') {
              Promise.resolve(cdp.detach()).catch(() => {});
            }
            return;
          }
          const onWsCreated = (params) => {
            if (params?.requestId && typeof params.url === 'string') {
              cdpWsUrlByRequestId.set(params.requestId, params.url);
            }
          };
          const onWsHandshake = (params) => {
            const reqId = params?.requestId;
            const headers = params?.request?.headers;
            const wsUrl = (reqId && cdpWsUrlByRequestId.get(reqId)) || params?.request?.url || '';
            if (!headers || typeof headers !== 'object') return;
            const lookupKey = wsUrl ? normalizeWsLookupUrl(wsUrl) : '';
            const cdpGeneration = resetGeneration;
            let wsOrigin = '';
            let wsPathname = '';
            try {
              if (wsUrl) {
                const p = new URL(wsUrl);
                wsOrigin = normalizeOrigin(p.origin);
                wsPathname = p.pathname;
              }
            } catch {
              // ignore unparseable URL in CDP event
            }
            inspectWsHandshakeHeaders(headers, {
              phase: currentPhase,
              generation: cdpGeneration,
              wsUrl,
              wsOrigin,
              wsPathname,
              seenMarkerKeys: new Set(),
            });
            if (lookupKey) {
              enqueueWsHandshake(lookupKey, headers, 'cdp', cdpGeneration);
            }
          };
          cdp.on('Network.webSocketCreated', onWsCreated);
          cdp.on('Network.webSocketWillSendHandshakeRequest', onWsHandshake);
          wsPageCleanupFns.push(() => {
            try {
              const cdpOff =
                typeof cdp.off === 'function' ? cdp.off.bind(cdp) : cdp.removeListener?.bind(cdp);
              if (cdpOff) {
                cdpOff('Network.webSocketCreated', onWsCreated);
                cdpOff('Network.webSocketWillSendHandshakeRequest', onWsHandshake);
              }
              if (typeof cdp.detach === 'function') {
                Promise.resolve(cdp.detach()).catch(() => {});
              }
            } catch {
              // ignore cleanup errors
            }
          });
        })
        .catch(() => {
          // Non-fatal on non-Chromium browsers or mocks without CDP support
        })
        .finally(() => {
          pendingSetupChecks.delete(cdpPromise);
        });
      pendingSetupChecks.add(cdpPromise);
    }
  };

  const onContextPage = (childPage) => {
    attachPageWebSocket(childPage);
  };

  let browserContext = null;
  if (typeof page.context === 'function') {
    try {
      const ctx = page.context();
      if (ctx && typeof ctx.on === 'function') {
        browserContext = ctx;
      }
    } catch {
      // ignore if page has no active BrowserContext
    }
  }

  page.on('request', onRequest);
  page.on('requestfailed', onRequestFailed);
  attachPageWebSocket(page);
  if (browserContext) {
    browserContext.on('request', onRequest);
    browserContext.on('requestfailed', onRequestFailed);
    browserContext.on('page', onContextPage);
    if (typeof browserContext.pages === 'function') {
      try {
        for (const existingPage of browserContext.pages()) {
          attachPageWebSocket(existingPage);
        }
      } catch {
        // ignore if context.pages() is unavailable
      }
    }
  }

  // Inject lightweight WebRTC constructor hook when addInitScript is available
  // AND immediately patch already-loaded documents (addInitScript only runs on future navigations).
  const initScriptTarget =
    browserContext && typeof browserContext.addInitScript === 'function'
      ? browserContext
      : typeof page.addInitScript === 'function'
        ? page
        : null;
  if (initScriptTarget) {
    webrtcMonitored = true;
    const initGeneration = resetGeneration;
    let exposePromise = Promise.resolve();
    if (typeof initScriptTarget.exposeFunction === 'function') {
      exposePromise = Promise.resolve()
        .then(() =>
          initScriptTarget.exposeFunction(webrtcCallbackName, (evt) => {
            recordWebRtcEvent(evt);
          })
        )
        .catch(() => {
          // Non-fatal: flush() still drains globalThis[webrtcStoreKey] via page.evaluate()
        })
        .finally(() => {
          pendingSetupChecks.delete(exposePromise);
        });
      pendingSetupChecks.add(exposePromise);
    }
    const initPromise = Promise.resolve()
      .then(() =>
        initScriptTarget.addInitScript(webrtcInitScript, {
          callbackName: webrtcCallbackName,
          storeKey: webrtcStoreKey,
        })
      )
      .catch((err) => {
        webrtcMonitored = false;
        const msg = err instanceof Error ? err.message : String(err);
        recordIncompleteCoverage(initGeneration, `webrtc-init-script-failed: ${msg}`);
      })
      .finally(() => {
        pendingSetupChecks.delete(initPromise);
      });
    pendingSetupChecks.add(initPromise);

    // Patch any already-loaded non-about:blank pages immediately; if an already-loaded document
    // cannot be instrumented via evaluate(), report webrtcMonitored honestly as false.
    const existingPages = new Set([page]);
    if (browserContext && typeof browserContext.pages === 'function') {
      try {
        for (const existingPage of browserContext.pages()) {
          if (existingPage) existingPages.add(existingPage);
        }
      } catch {
        // ignore
      }
    }
    for (const existingPage of existingPages) {
      if (getLivePageOrigin(existingPage) === null) continue;
      if (typeof existingPage.evaluate !== 'function') {
        webrtcMonitored = false;
        continue;
      }
      const liveInjectPromise = exposePromise
        .then(() =>
          existingPage.evaluate(webrtcInitScript, {
            callbackName: webrtcCallbackName,
            storeKey: webrtcStoreKey,
          })
        )
        .then((installed) => {
          if (installed === false) {
            webrtcMonitored = false;
          }
        })
        .catch(() => {
          webrtcMonitored = false;
        })
        .finally(() => {
          pendingSetupChecks.delete(liveInjectPromise);
        });
      pendingSetupChecks.add(liveInjectPromise);
    }
  }

  const detach = () => {
    detached = true;
    const off = typeof page.off === 'function' ? page.off.bind(page) : page.removeListener?.bind(page);
    if (off) {
      off('request', onRequest);
      off('requestfailed', onRequestFailed);
    }
    if (browserContext) {
      const ctxOff =
        typeof browserContext.off === 'function'
          ? browserContext.off.bind(browserContext)
          : browserContext.removeListener?.bind(browserContext);
      if (ctxOff) {
        ctxOff('request', onRequest);
        ctxOff('requestfailed', onRequestFailed);
        ctxOff('page', onContextPage);
      }
    }
    while (wsPageCleanupFns.length > 0) {
      const fn = wsPageCleanupFns.pop();
      try {
        fn();
      } catch {
        // ignore
      }
    }
    while (wsCleanupFns.length > 0) {
      const fn = wsCleanupFns.pop();
      try {
        fn();
      } catch {
        // ignore
      }
    }
  };

  const assertZeroUploads = () => {
    if (violations.length > 0) {
      throw new Error(`Zero-upload privacy violation(s): ${JSON.stringify(violations, null, 2)}`);
    }
    if (pendingHeaderChecks.size > 0) {
      throw new Error(
        `Zero-upload privacy audit inconclusive: ${pendingHeaderChecks.size} pending async header check(s) have not been flushed. Call await guard.flush() or await guard.assertZeroUploadsAsync() first.`
      );
    }
    const allIncomplete = getAllIncompleteCoverage();
    if (allIncomplete.length > 0) {
      throw new Error(
        `Zero-upload privacy audit inconclusive (incomplete coverage): ${JSON.stringify(allIncomplete, null, 2)}`
      );
    }
  };

  return {
    setPhase: (phase) => {
      currentPhase = String(phase || 'default');
    },
    getPhase: () => currentPhase,
    withPhase: async (phase, fn) => {
      const prev = currentPhase;
      currentPhase = String(phase || 'default');
      try {
        const result = await fn();
        await flush();
        return result;
      } finally {
        currentPhase = prev;
      }
    },
    get ready() {
      return waitForSetup();
    },
    flush,
    inspectRequest: onRequest,
    getViolations: () => [...violations],
    getIncompleteCoverage: () => getAllIncompleteCoverage(),
    getEvents: () => [...events],
    getSummary: () => {
      const allIncomplete = getAllIncompleteCoverage();
      const allWsInspected = observedWsCount === 0 || inspectedWsHandshakeCount >= observedWsCount;
      const coverageComplete =
        allIncomplete.length === 0 && pendingHeaderChecks.size === 0 && allWsInspected;
      const wsHandshakeHeadersChecked =
        observedWsCount > 0 && inspectedWsHandshakeCount === observedWsCount;
      const coverageLimitations = [
        'WebSocket connections initiated inside Dedicated/Shared/Service Workers are not emitted by Playwright page.on("websocket") (workerWebSocketsMonitored: false).',
      ];
      if (webrtcMonitored) {
        coverageLimitations.push(
          'WebRTC monitoring intercepts RTCPeerConnection / webkitRTCPeerConnection constructors in page documents via addInitScript, but does not inspect raw DTLS/SCTP media or data-channel packets.'
        );
      } else {
        coverageLimitations.push(
          'WebRTC (RTCPeerConnection / webkitRTCPeerConnection) monitoring requires page.addInitScript support (webrtcMonitored: false).'
        );
      }
      return {
        ok: violations.length === 0 && coverageComplete,
        coverageComplete,
        pendingChecks: pendingHeaderChecks.size,
        incompleteCoverage: allIncomplete,
        wsHandshakeHeadersChecked,
        observedWsCount,
        inspectedWsHandshakeCount,
        webrtcMonitored,
        workerWebSocketsMonitored: false,
        coverageLimitations,
        violationCount: violations.length,
        eventCount: events.length,
        phasesObserved: [...new Set(events.map((e) => e.phase))],
        violations: [...violations],
      };
    },
    reset: () => {
      resetGeneration += 1;
      violations.length = 0;
      incompleteCoverage.length = 0;
      seenIncompleteReasons.clear();
      seenWebRtcEventKeys.clear();
      unobservedWsQueueByUrl.clear();
      wsHandshakeQueueByUrl.clear();
      cdpWsUrlByRequestId.clear();
      events.length = 0;
      observedWsCount = 0;
      inspectedWsHandshakeCount = 0;
    },
    detach,
    assertZeroUploads,
    assertZeroUploadsAsync: async () => {
      await flush();
      assertZeroUploads();
    },
  };
}
