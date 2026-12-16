/**
 * KRYPTRION — Server-Side External RAG API Client
 *
 * Communicates strictly server-to-server with the deployed Render RAG backend:
 *   POST ${RAG_API_BASE_URL}/api/v1/chat
 *
 * Security Invariants:
 * 1. Reads configuration exclusively from server-side `RAG_API_BASE_URL` (never `VITE_*`).
 * 2. Enforces HTTPS in production and rejects embedded credentials, query strings,
 *    hash fragments, and unsafe loopback/private/link-local targets in production.
 * 3. Sends strictly `{"question": "<prompt>"}` with zero client-supplied roles,
 *    context types, entity IDs, user IDs, or application records.
 * 4. Forwards only the server-verified caller JWT via `Authorization: Bearer <token>`
 *    with `redirect: 'error'` so tokens can never be forwarded to a redirect target.
 * 5. Enforces bounded AbortController timeout (default 28s) with guaranteed cleanup,
 *    zero automatic retries, and zero silent fallback to Gemini.
 * 6. Strictly validates upstream response schema and strips arbitrary extra fields.
 * 7. Maps upstream failures to sanitized, typed errors without leaking tokens, keys,
 *    credentials, stack traces, or raw upstream error bodies.
 */

import type {
  ExternalRagRequest,
  ExternalRagResponse,
  ExternalRagSource,
} from './types';

import {
  ClientDisconnectedError,
  isProviderThrottling403,
  isQuotaExhaustionText,
  parseRetryAfterHeader,
} from './copilotResilience';

export const RAG_CHAT_PATH = '/api/v1/chat' as const;
export const RAG_READY_PATH = '/health/ready' as const;
export const DEFAULT_RAG_TIMEOUT_MS = 28_000;
export const DEFAULT_RAG_WARMUP_BUDGET_MS = 90_000;
export const DEFAULT_RAG_READY_PROBE_TIMEOUT_MS = 8_000;
export const DEFAULT_RAG_READY_QUICK_PROBE_TIMEOUT_MS = 2_500;
export const DEFAULT_RAG_READY_POLL_INTERVAL_MS = 3_000;
export const MAX_RAG_RESPONSE_BYTES = 1_048_576; // 1 MB maximum upstream response payload
const MAX_RAG_READY_RESPONSE_BYTES = 16_384; // 16 KB bounded readiness payload
const MAX_RAG_ERROR_SNIPPET_BYTES = 4_096; // Bounded error inspection snippet (never echoed to callers)
export const RAG_MODEL_IDENTIFIER = 'kryptrion-rag' as const;

const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 30_000;
const MIN_WARMUP_BUDGET_MS = 100;
const MAX_WARMUP_BUDGET_MS = 180_000;
const MIN_READY_PROBE_TIMEOUT_MS = 50;
const MAX_READY_PROBE_TIMEOUT_MS = 15_000;
const MIN_READY_POLL_INTERVAL_MS = 10;
const MAX_READY_POLL_INTERVAL_MS = 15_000;

// ============================================================================
// Typed, Sanitized Error Hierarchy
// ============================================================================

export type RagErrorCode =
  | 'RAG_AUTH_FAILED'
  | 'RAG_ACCESS_DENIED'
  | 'RAG_RESOURCE_NOT_FOUND'
  | 'RATE_LIMIT_EXCEEDED'
  | 'QUOTA_EXHAUSTED'
  | 'RAG_MALFORMED_RESPONSE'
  | 'RAG_UNAVAILABLE'
  | 'RAG_WARMING_UP'
  | 'RAG_TIMEOUT';

export class RagClientError extends Error {
  public readonly status: number;
  public readonly code: RagErrorCode;
  public readonly retryAfterSeconds?: number;
  public readonly retryable?: boolean;

  constructor(
    message: string,
    status: number,
    code: RagErrorCode,
    retryAfterSeconds?: number,
    retryable?: boolean
  ) {
    super(message);
    this.name = 'RagClientError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
    this.retryable = retryable;
  }
}

export class RagAuthError extends RagClientError {
  constructor(
    message = 'Knowledge service authentication failed: Your session token was not accepted by the RAG service.'
  ) {
    super(message, 401, 'RAG_AUTH_FAILED', undefined, false);
    this.name = 'RagAuthError';
  }
}

export class RagPermissionError extends RagClientError {
  constructor(
    message = 'Access denied: Your account or role is not authorized to query this knowledge service.'
  ) {
    super(message, 403, 'RAG_ACCESS_DENIED', undefined, false);
    this.name = 'RagPermissionError';
  }
}

export class RagNotFoundError extends RagClientError {
  constructor(
    message = 'Knowledge service endpoint or requested resource was not found.'
  ) {
    super(message, 404, 'RAG_RESOURCE_NOT_FOUND', undefined, false);
    this.name = 'RagNotFoundError';
  }
}

export class RagRateLimitError extends RagClientError {
  constructor(
    message = 'Knowledge service rate limit exceeded. Please wait a moment before sending another query.',
    retryAfterSeconds?: number,
    code: 'RATE_LIMIT_EXCEEDED' | 'QUOTA_EXHAUSTED' = 'RATE_LIMIT_EXCEEDED',
    retryable = true
  ) {
    super(message, 429, code, retryAfterSeconds, retryable);
    this.name = 'RagRateLimitError';
  }
}

export class RagMalformedResponseError extends RagClientError {
  constructor(
    message = 'Knowledge service returned an invalid or unexpected response format. Please retry your query.'
  ) {
    super(message, 502, 'RAG_MALFORMED_RESPONSE', undefined, true);
    this.name = 'RagMalformedResponseError';
  }
}

export class RagUnavailableError extends RagClientError {
  constructor(
    message = 'Knowledge service is temporarily unavailable. Please retry shortly.'
  ) {
    super(message, 503, 'RAG_UNAVAILABLE', undefined, true);
    this.name = 'RagUnavailableError';
  }
}

export class RagWarmingUpError extends RagClientError {
  constructor(
    message = 'The knowledge service is still waking up after an idle period. Please wait a few seconds and retry your question.',
    retryAfterSeconds = 15
  ) {
    super(message, 503, 'RAG_WARMING_UP', retryAfterSeconds, false);
    this.name = 'RagWarmingUpError';
  }
}

export class RagTimeoutError extends RagClientError {
  constructor(
    message = 'Knowledge service request timed out before returning a response. Please retry shortly.'
  ) {
    super(message, 504, 'RAG_TIMEOUT', undefined, false);
    this.name = 'RagTimeoutError';
  }
}

// ============================================================================
// Secret Redaction & URL Validation Helpers
// ============================================================================

/**
 * Redacts accidental reflections of secrets, Bearer tokens, JWTs, API keys, or DB URLs.
 */
export function redactRagSensitiveData(text: string): string {
  if (!text) return '';

  return text
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(
      /eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g,
      '[REDACTED_JWT_TOKEN]'
    )
    .replace(/sb_publishable_[a-zA-Z0-9_-]{20,}/g, '[REDACTED_SUPABASE_KEY]')
    .replace(/sb_secret_[a-zA-Z0-9_-]{20,}/g, '[REDACTED_SUPABASE_KEY]')
    .replace(/AIza[0-9A-Za-z-_]{35}/g, '[REDACTED_API_KEY]')
    .replace(/([?&]key=)[^&\s"']+/gi, '$1[REDACTED]')
    .replace(/(?<![A-Za-z0-9_])key=[^&\s"']+/gi, 'key=[REDACTED]')
    .replace(
      /postgres(?:ql)?:\/\/[^:]+:[^@]+@/g,
      'postgresql://[REDACTED_CREDENTIALS]@'
    );
}

export interface RagBaseUrlResolution {
  ok: boolean;
  baseUrl?: string;
  endpointUrl?: string;
  readyEndpointUrl?: string;
  reason?: 'missing' | 'invalid';
  error?: string;
}

function isDisallowedIpv4Octets(octets: number[]): boolean {
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    return true;
  }
  const [a, b] = octets;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

function extractMappedIpv4Octets(ipv6Host: string): number[] | null {
  // Matches WHATWG-canonicalized IPv4-mapped IPv6 forms:
  //   ::ffff:7f00:1, ::ffff:a9fe:a9fe, 0:0:0:0:0:ffff:7f00:1
  const hexMapped = ipv6Host.match(
    /^(?:::ffff:|(?:0{1,4}:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i
  );
  if (hexMapped) {
    const hi = Number.parseInt(hexMapped[1], 16);
    const lo = Number.parseInt(hexMapped[2], 16);
    if (!Number.isFinite(hi) || !Number.isFinite(lo)) {
      return null;
    }
    return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
  }

  // Matches dotted-quad IPv4-mapped IPv6 forms (e.g., ::ffff:127.0.0.1)
  const dottedMapped = ipv6Host.match(
    /^(?:::ffff:|(?:0{1,4}:){5}ffff:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i
  );
  if (dottedMapped) {
    return dottedMapped.slice(1).map((n) => Number(n));
  }

  return null;
}

function isDisallowedProductionHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'local' ||
    host.endsWith('.local') ||
    host === 'internal' ||
    host.endsWith('.internal') ||
    host === '0.0.0.0'
  ) {
    return true;
  }

  // Apply IPv6 literal checks exclusively when the hostname is an IPv6 literal
  if (host.includes(':')) {
    if (host === '::1' || host === '::' || /^0(?::0){0,7}:0?1$/.test(host) || /^0(?::0){1,7}$/.test(host)) {
      return true;
    }

    // IPv6 Unique Local Addresses (fc00::/7) and Link-Local Addresses (fe80::/10)
    if (/^f[cd][0-9a-f]{0,2}:/.test(host) || /^fe[89ab][0-9a-f]{0,2}:/.test(host)) {
      return true;
    }

    // IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 / ::ffff:7f00:1 / ::ffff:a9fe:a9fe)
    const mappedOctets = extractMappedIpv4Octets(host);
    if (mappedOctets !== null) {
      return isDisallowedIpv4Octets(mappedOctets);
    }

    // Also conservatively reject any malformed ::ffff: prefix in production
    if (host.startsWith('::ffff:') || /^(?:0{1,4}:){5}ffff:/.test(host)) {
      return true;
    }

    return false;
  }

  // IPv4 loopback, private RFC1918, unspecified, and link-local / cloud metadata (169.254.0.0/16)
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((n) => Number(n));
    return isDisallowedIpv4Octets(octets);
  }

  return false;
}

/**
 * Validates and normalizes `RAG_API_BASE_URL` strictly from server-side configuration.
 * - Rejects missing/empty/placeholder URLs.
 * - Requires `https:` in production (allows `http:` only outside production for local tests).
 * - Rejects embedded credentials, query strings, and hash fragments.
 * - Rejects loopback/private/link-local hosts in production.
 * - Safely constructs `${normalizedBaseUrl}/api/v1/chat`.
 */
export function resolveRagApiBaseUrl(options?: {
  baseUrl?: string;
  env?: Record<string, string | undefined>;
  nodeEnv?: string;
}): RagBaseUrlResolution {
  const env = options?.env ?? process.env;
  const nodeEnv = options?.nodeEnv ?? env.NODE_ENV ?? process.env.NODE_ENV;
  const isProd = nodeEnv === 'production';

  const rawUrl =
    options?.baseUrl !== undefined
      ? options.baseUrl.trim()
      : (env.RAG_API_BASE_URL ?? '').trim();

  if (!rawUrl) {
    return {
      ok: false,
      reason: 'missing',
      error: 'RAG_API_BASE_URL is not configured.',
    };
  }

  if (
    rawUrl.toLowerCase().includes('your-rag-api') ||
    rawUrl.toLowerCase().includes('example.com')
  ) {
    return {
      ok: false,
      reason: 'invalid',
      error: 'Configured RAG_API_BASE_URL contains a placeholder host.',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      ok: false,
      reason: 'invalid',
      error: 'Configured RAG_API_BASE_URL is not a valid URL.',
    };
  }

  if (isProd) {
    if (parsed.protocol !== 'https:') {
      return {
        ok: false,
        reason: 'invalid',
        error: 'Configured RAG_API_BASE_URL must use HTTPS in production.',
      };
    }
  } else if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return {
      ok: false,
      reason: 'invalid',
      error: 'Configured RAG_API_BASE_URL must use HTTP or HTTPS.',
    };
  }

  if (!parsed.hostname || parsed.username || parsed.password || parsed.search || parsed.hash) {
    return {
      ok: false,
      reason: 'invalid',
      error:
        'Configured RAG_API_BASE_URL must not contain credentials, query parameters, or fragments.',
    };
  }

  if (isProd && isDisallowedProductionHost(parsed.hostname)) {
    return {
      ok: false,
      reason: 'invalid',
      error: 'Configured RAG_API_BASE_URL points to a disallowed private or loopback host.',
    };
  }

  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  const baseUrl = `${parsed.origin}${normalizedPath}`;
  const endpointUrl = `${baseUrl}${RAG_CHAT_PATH}`;
  const readyEndpointUrl = `${baseUrl}${RAG_READY_PATH}`;

  return {
    ok: true,
    baseUrl,
    endpointUrl,
    readyEndpointUrl,
  };
}

export function isRagApiConfigured(options?: {
  baseUrl?: string;
  env?: Record<string, string | undefined>;
  nodeEnv?: string;
}): boolean {
  return resolveRagApiBaseUrl(options).ok;
}

// ============================================================================
// Upstream Header & Payload Validation Helpers
// ============================================================================

/**
 * Safely parses an HTTP Retry-After header (delta-seconds or HTTP-date) into bounded seconds.
 */
export function parseRetryAfterSeconds(
  rawHeader: string | null | undefined,
  nowMs: number = Date.now()
): number | undefined {
  return parseRetryAfterHeader(rawHeader, nowMs);
}

function validateAndSanitizeSource(raw: unknown): ExternalRagSource | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }

  const candidate = raw as Record<string, unknown>;
  if (typeof candidate.source !== 'string') {
    return null;
  }

  const cleanSource = redactRagSensitiveData(candidate.source.trim());
  if (!cleanSource) {
    return null;
  }

  const rawPage = candidate.page;
  let validPage: number | string;
  if (typeof rawPage === 'number') {
    if (!Number.isFinite(rawPage) || !Number.isInteger(rawPage) || rawPage < 0) {
      return null;
    }
    validPage = rawPage;
  } else if (typeof rawPage === 'string') {
    const cleanPage = redactRagSensitiveData(rawPage.trim());
    if (!cleanPage) {
      return null;
    }
    validPage = cleanPage;
  } else {
    return null;
  }

  return {
    source: cleanSource,
    page: validPage,
  };
}

/**
 * Strictly validates and extracts the expected ExternalRagResponse shape,
 * rejecting malformed payloads and dropping arbitrary unexpected upstream fields.
 */
export function validateExternalRagResponse(rawPayload: unknown): ExternalRagResponse {
  if (!rawPayload || typeof rawPayload !== 'object' || Array.isArray(rawPayload)) {
    throw new RagMalformedResponseError();
  }

  const record = rawPayload as Record<string, unknown>;

  if (typeof record.answer !== 'string') {
    throw new RagMalformedResponseError();
  }

  if (
    typeof record.retrieved_chunks !== 'number' ||
    !Number.isFinite(record.retrieved_chunks) ||
    !Number.isInteger(record.retrieved_chunks) ||
    record.retrieved_chunks < 0
  ) {
    throw new RagMalformedResponseError();
  }

  if (!Array.isArray(record.sources)) {
    throw new RagMalformedResponseError();
  }

  const validatedSources: ExternalRagSource[] = [];
  for (const item of record.sources) {
    const valid = validateAndSanitizeSource(item);
    if (!valid) {
      throw new RagMalformedResponseError();
    }
    validatedSources.push(valid);
  }

  const redactedAnswer = redactRagSensitiveData(record.answer);
  if (record.retrieved_chunks > 0 && redactedAnswer.trim().length === 0) {
    throw new RagMalformedResponseError(
      'Knowledge service returned an empty answer for a positive retrieval count. Please retry your query.'
    );
  }

  return {
    answer: redactedAnswer,
    sources: validatedSources,
    retrieved_chunks: record.retrieved_chunks,
  };
}

// ============================================================================
// Client Interfaces & Implementation
// ============================================================================

export type RagFetchImpl = (
  input: string | URL,
  init?: RequestInit
) => Promise<Response>;

export interface RagClientOptions {
  baseUrl?: string;
  timeoutMs?: number;
  warmupBudgetMs?: number;
  readyProbeTimeoutMs?: number;
  readyPollIntervalMs?: number;
  fetchImpl?: RagFetchImpl;
  sleepFn?: (ms: number) => Promise<void>;
  nowFn?: () => number;
  env?: Record<string, string | undefined>;
  nodeEnv?: string;
}

export interface QueryExternalRagParams {
  question: string;
  accessToken: string;
  signal?: AbortSignal;
}

export interface RagReadinessOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface IRagClient {
  isConfigured(): boolean;
  getBaseUrl(): string | undefined;
  getEndpointUrl(): string | undefined;
  getReadyEndpointUrl?(): string | undefined;
  getModelName(): string;
  probeReadyOnce?(options?: RagReadinessOptions): Promise<boolean>;
  checkQuickReady?(options?: RagReadinessOptions): Promise<boolean>;
  ensureReady?(options?: { signal?: AbortSignal }): Promise<void>;
  query(params: QueryExternalRagParams): Promise<ExternalRagResponse>;
}

function resolveTimeoutMs(rawTimeoutMs?: number): number {
  if (typeof rawTimeoutMs !== 'number' || !Number.isFinite(rawTimeoutMs)) {
    return DEFAULT_RAG_TIMEOUT_MS;
  }
  return Math.min(Math.max(Math.floor(rawTimeoutMs), MIN_TIMEOUT_MS), MAX_TIMEOUT_MS);
}

function resolveBoundedDurationMs(
  rawMs: number | undefined,
  envValue: string | undefined,
  defaultMs: number,
  minMs: number,
  maxMs: number
): number {
  if (typeof rawMs === 'number' && Number.isFinite(rawMs)) {
    return Math.min(Math.max(Math.floor(rawMs), minMs), maxMs);
  }
  if (typeof envValue === 'string' && /^\d+$/.test(envValue.trim())) {
    const parsed = Number.parseInt(envValue.trim(), 10);
    if (Number.isFinite(parsed)) {
      return Math.min(Math.max(parsed, minMs), maxMs);
    }
  }
  return defaultMs;
}

export const REQUIRED_RAG_READINESS_CHECKS = [
  'auth_config',
  'llm_config',
  'jwks',
  'database',
  'embedding',
] as const;

/**
 * Strictly validates that an HTTP 200 /health/ready response matches the Python RAG backend
 * readiness schema:
 *   {
 *     "status": "ready",
 *     "checks": { "auth_config": "ok", "llm_config": "ok", "jwks": "ok", "database": "ok", "embedding": "ok" },
 *     "knowledge_base": "ready"
 *   }
 * Rejects missing/invalid Content-Type, malformed JSON, HTML, empty/arbitrary objects,
 * missing or failed required checks, failed extra checks, and non-"ready" status values.
 */
export function isValidReadinessPayload(
  rawText: string,
  contentTypeHeader: string | null
): boolean {
  if (typeof contentTypeHeader !== 'string' || !/^application\/json(?:\s*;|$)/i.test(contentTypeHeader.trim())) {
    return false;
  }

  const trimmed = rawText.trim();
  if (!trimmed || trimmed.startsWith('<')) {
    return false;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return false;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return false;
  }

  const record = parsed as Record<string, unknown>;
  if (record.status !== 'ready') {
    return false;
  }

  if (record.knowledge_base !== 'ready') {
    return false;
  }

  const rawChecks = record.checks;
  if (!rawChecks || typeof rawChecks !== 'object' || Array.isArray(rawChecks)) {
    return false;
  }

  const checks = rawChecks as Record<string, unknown>;
  for (const requiredKey of REQUIRED_RAG_READINESS_CHECKS) {
    if (!Object.prototype.hasOwnProperty.call(checks, requiredKey)) {
      return false;
    }
    if (checks[requiredKey] !== 'ok') {
      return false;
    }
  }

  // Also reject any additional check reported by the backend if its value is not strictly "ok"
  for (const key of Object.keys(checks)) {
    if (checks[key] !== 'ok') {
      return false;
    }
  }

  return true;
}

async function sleepAbortable(
  ms: number,
  customSleepFn: ((delayMs: number) => Promise<void>) | undefined,
  signal?: AbortSignal
): Promise<void> {
  if (signal?.aborted) {
    throw new ClientDisconnectedError();
  }

  const boundedMs = Math.max(0, Math.floor(ms));

  // Default timer path: clears underlying setTimeout immediately on abort (zero dangling timers)
  if (!customSleepFn) {
    await new Promise<void>((resolve, reject) => {
      let timerId: ReturnType<typeof setTimeout> | null = null;
      const cleanup = () => {
        if (timerId !== null) {
          clearTimeout(timerId);
          timerId = null;
        }
        if (signal && onAbort) {
          signal.removeEventListener('abort', onAbort);
        }
      };
      const onAbort = () => {
        cleanup();
        reject(new ClientDisconnectedError());
      };

      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }

      timerId = setTimeout(() => {
        cleanup();
        resolve();
      }, boundedMs);
    });
    return;
  }

  // Custom injected sleepFn path (used in deterministic virtual-clock unit tests)
  if (!signal) {
    await customSleepFn(boundedMs);
    return;
  }

  let onAbort: (() => void) | null = null;
  const abortPromise = new Promise<never>((_, reject) => {
    onAbort = () => reject(new ClientDisconnectedError());
    signal.addEventListener('abort', onAbort, { once: true });
  });
  abortPromise.catch(() => {});
  try {
    await Promise.race([customSleepFn(boundedMs), abortPromise]);
  } finally {
    if (onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
  }
}

interface InFlightReadinessSession {
  controller: AbortController;
  waitersCount: number;
  promise: Promise<void>;
}

interface InFlightQuickProbeSession {
  controller: AbortController;
  waitersCount: number;
  promise: Promise<boolean>;
}

function validateBearerTokenForForwarding(accessToken: string): string {
  if (typeof accessToken !== 'string' || accessToken.length === 0) {
    throw new RagAuthError('Authentication token is required to query the knowledge service.');
  }
  // Validate the raw token directly without trimming: reject CR/LF, whitespace,
  // ASCII control characters (0x00-0x1f, 0x7f), and any non-ASCII characters.
  if (/[\x00-\x1f\x7f\s]|[^\x21-\x7e]/.test(accessToken)) {
    throw new RagAuthError('Authentication token is invalid for knowledge service forwarding.');
  }
  return accessToken;
}

/**
 * Reads an upstream response body with strict byte-size bounding and AbortSignal enforcement
 * to prevent unbounded memory buffering and guarantee timeout cancellation during body reads.
 */
async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
  signal: AbortSignal,
  isTimedOut: () => boolean
): Promise<string> {
  const rawContentLength = response.headers?.get('Content-Length');
  if (rawContentLength !== null && rawContentLength !== undefined) {
    const trimmedLength = rawContentLength.trim();
    if (/^\d+$/.test(trimmedLength)) {
      const declaredBytes = Number.parseInt(trimmedLength, 10);
      if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
        if (response.body && typeof response.body.cancel === 'function') {
          await response.body.cancel().catch(() => {});
        }
        throw new RagMalformedResponseError(
          'Knowledge service response exceeded the maximum allowed size.'
        );
      }
    }
  }

  if (signal.aborted || isTimedOut()) {
    throw new RagTimeoutError();
  }

  // Streamed read path (standard Node/Fetch Response.body) — bounds memory incrementally
  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let totalBytes = 0;
    const textChunks: string[] = [];

    let onAbort: (() => void) | null = null;
    const abortPromise = new Promise<never>((_, reject) => {
      onAbort = () => {
        reject(new RagTimeoutError());
        reader.cancel().catch(() => {});
      };
      if (signal.aborted) {
        onAbort();
      } else {
        signal.addEventListener('abort', onAbort, { once: true });
      }
    });
    // Suppress unhandled rejection if abort fires right as read completes
    abortPromise.catch(() => {});

    try {
      while (true) {
        let readResult: { done: boolean; value?: Uint8Array };
        try {
          readResult = await Promise.race([abortPromise, reader.read()]);
        } catch (err: unknown) {
          if (err instanceof RagTimeoutError || isTimedOut() || signal.aborted) {
            throw new RagTimeoutError();
          }
          throw new RagMalformedResponseError();
        }

        if (isTimedOut() || signal.aborted) {
          throw new RagTimeoutError();
        }

        if (readResult.done) {
          break;
        }

        const chunk = readResult.value;
        if (chunk && chunk.byteLength > 0) {
          totalBytes += chunk.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new RagMalformedResponseError(
              'Knowledge service response exceeded the maximum allowed size.'
            );
          }
          textChunks.push(decoder.decode(chunk, { stream: true }));
        }
      }

      textChunks.push(decoder.decode());
      return textChunks.join('');
    } finally {
      if (onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
      try {
        reader.releaseLock();
      } catch {
        // Reader lock may already be released after cancel
      }
    }
  }

  // Fallback path for lightweight mock Response objects without a ReadableStream body
  let onAbort: (() => void) | null = null;
  const abortPromise = new Promise<never>((_, reject) => {
    onAbort = () => reject(new RagTimeoutError());
    if (signal.aborted) {
      onAbort();
    } else {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
  abortPromise.catch(() => {});

  try {
    const rawText = await Promise.race([response.text(), abortPromise]);
    const byteLength = new TextEncoder().encode(rawText).byteLength;
    if (byteLength > maxBytes) {
      throw new RagMalformedResponseError(
        'Knowledge service response exceeded the maximum allowed size.'
      );
    }
    return rawText;
  } catch (err: unknown) {
    if (err instanceof RagClientError) {
      throw err;
    }
    if (isTimedOut() || signal.aborted) {
      throw new RagTimeoutError();
    }
    throw new RagMalformedResponseError();
  } finally {
    if (onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
  }
}

/**
 * Reusable server-side client for querying the deployed Render RAG backend.
 */
export class ExternalRagClient implements IRagClient {
  private readonly urlResolution: RagBaseUrlResolution;
  private readonly timeoutMs: number;
  private readonly warmupBudgetMs: number;
  private readonly readyProbeTimeoutMs: number;
  private readonly readyPollIntervalMs: number;
  private readonly fetchImpl: RagFetchImpl | undefined;
  private readonly customSleepFn: ((ms: number) => Promise<void>) | undefined;
  private readonly nowFn: () => number;
  private inFlightReadiness: InFlightReadinessSession | null = null;
  private inFlightQuickProbe: InFlightQuickProbeSession | null = null;

  constructor(options: RagClientOptions = {}) {
    const env = options.env ?? process.env;
    this.urlResolution = resolveRagApiBaseUrl({
      baseUrl: options.baseUrl,
      env,
      nodeEnv: options.nodeEnv,
    });
    this.timeoutMs = resolveTimeoutMs(options.timeoutMs);
    this.warmupBudgetMs = resolveBoundedDurationMs(
      options.warmupBudgetMs,
      env.RAG_WARMUP_BUDGET_MS,
      DEFAULT_RAG_WARMUP_BUDGET_MS,
      MIN_WARMUP_BUDGET_MS,
      MAX_WARMUP_BUDGET_MS
    );
    this.readyProbeTimeoutMs = resolveBoundedDurationMs(
      options.readyProbeTimeoutMs,
      env.RAG_READY_PROBE_TIMEOUT_MS,
      DEFAULT_RAG_READY_PROBE_TIMEOUT_MS,
      MIN_READY_PROBE_TIMEOUT_MS,
      MAX_READY_PROBE_TIMEOUT_MS
    );
    this.readyPollIntervalMs = resolveBoundedDurationMs(
      options.readyPollIntervalMs,
      env.RAG_READY_POLL_INTERVAL_MS,
      DEFAULT_RAG_READY_POLL_INTERVAL_MS,
      MIN_READY_POLL_INTERVAL_MS,
      MAX_READY_POLL_INTERVAL_MS
    );
    this.fetchImpl =
      options.fetchImpl ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch : undefined);
    this.customSleepFn = options.sleepFn;
    this.nowFn = options.nowFn ?? (() => Date.now());
  }

  public isConfigured(): boolean {
    return this.urlResolution.ok && Boolean(this.urlResolution.endpointUrl);
  }

  public getBaseUrl(): string | undefined {
    return this.urlResolution.baseUrl;
  }

  public getEndpointUrl(): string | undefined {
    return this.urlResolution.endpointUrl;
  }

  public getReadyEndpointUrl(): string | undefined {
    return this.urlResolution.readyEndpointUrl;
  }

  public getModelName(): string {
    return RAG_MODEL_IDENTIFIER;
  }

  /**
   * Performs a single bounded, unauthenticated GET /health/ready probe.
   * Never forwards user JWTs or Authorization headers.
   * Returns `true` only on HTTP 200 with a valid JSON readiness payload matching the backend schema.
   * Throws `ClientDisconnectedError` if the caller signal aborts.
   */
  public async probeReadyOnce(options: RagReadinessOptions = {}): Promise<boolean> {
    if (!this.isConfigured() || !this.urlResolution.readyEndpointUrl || !this.fetchImpl) {
      return false;
    }

    if (options.signal?.aborted) {
      throw new ClientDisconnectedError();
    }

    // Preserve tight remaining warmup budgets down to 1ms so the final probe cannot overshoot budget
    const probeTimeoutMs =
      typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs)
        ? Math.min(Math.max(Math.floor(options.timeoutMs), 1), MAX_READY_PROBE_TIMEOUT_MS)
        : this.readyProbeTimeoutMs;

    const abortController = new AbortController();
    let probeTimedOut = false;
    let timeoutId: ReturnType<typeof setTimeout> | null = null;

    const handleCallerAbort = () => {
      abortController.abort();
    };

    if (options.signal) {
      options.signal.addEventListener('abort', handleCallerAbort, { once: true });
    }

    timeoutId = setTimeout(() => {
      probeTimedOut = true;
      abortController.abort();
    }, probeTimeoutMs);

    try {
      let response: Response;
      try {
        response = await this.fetchImpl(this.urlResolution.readyEndpointUrl, {
          method: 'GET',
          headers: {
            Accept: 'application/json',
          },
          redirect: 'error',
          signal: abortController.signal,
        });
      } catch {
        if (options.signal?.aborted && !probeTimedOut) {
          throw new ClientDisconnectedError();
        }
        // Temporary network error, DNS/TLS error, redirect rejection, or probe timeout during startup
        return false;
      }

      if (response.status !== 200) {
        if (response.body && typeof response.body.cancel === 'function') {
          await response.body.cancel().catch(() => {});
        }
        return false;
      }

      let rawText: string;
      try {
        rawText = await readBoundedResponseText(
          response,
          MAX_RAG_READY_RESPONSE_BYTES,
          abortController.signal,
          () => probeTimedOut
        );
      } catch {
        if (options.signal?.aborted && !probeTimedOut) {
          throw new ClientDisconnectedError();
        }
        return false;
      }

      return isValidReadinessPayload(rawText, response.headers?.get('Content-Type') ?? null);
    } finally {
      if (timeoutId !== null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      if (options.signal) {
        options.signal.removeEventListener('abort', handleCallerAbort);
      }
    }
  }

  /**
   * Coalesced quick readiness check for GET /api/copilot/rag-ready (non-wait mode):
   * - If a cold-start readiness loop is already active, returns `false` immediately without sending an extra probe.
   * - Otherwise shares a single in-flight quick probe across simultaneous callers and aborts it if all waiters cancel.
   */
  public async checkQuickReady(options: RagReadinessOptions = {}): Promise<boolean> {
    if (!this.isConfigured() || !this.urlResolution.readyEndpointUrl || !this.fetchImpl) {
      return false;
    }

    if (options.signal?.aborted) {
      throw new ClientDisconnectedError();
    }

    // If a cold-start polling session is already running, the service is known to be warming up
    if (this.inFlightReadiness && !this.inFlightReadiness.controller.signal.aborted) {
      return false;
    }

    let session = this.inFlightQuickProbe;
    if (!session || session.controller.signal.aborted) {
      const controller = new AbortController();
      const createdSession: InFlightQuickProbeSession = {
        controller,
        waitersCount: 0,
        promise: Promise.resolve(false),
      };
      createdSession.promise = this.probeReadyOnce({
        signal: controller.signal,
        timeoutMs: options.timeoutMs ?? DEFAULT_RAG_READY_QUICK_PROBE_TIMEOUT_MS,
      }).finally(() => {
        if (this.inFlightQuickProbe === createdSession) {
          this.inFlightQuickProbe = null;
        }
      });
      createdSession.promise.catch(() => {});
      this.inFlightQuickProbe = createdSession;
      session = createdSession;
    }

    session.waitersCount += 1;
    let released = false;
    const releaseWaiter = (shouldAbortIfLast: boolean) => {
      if (released) return;
      released = true;
      session.waitersCount = Math.max(0, session.waitersCount - 1);
      if (shouldAbortIfLast && session.waitersCount === 0) {
        if (this.inFlightQuickProbe === session) {
          this.inFlightQuickProbe = null;
        }
        session.controller.abort();
      }
    };

    const callerSignal = options.signal;
    if (!callerSignal) {
      try {
        return await session.promise;
      } finally {
        releaseWaiter(false);
      }
    }

    let onCallerAbort: (() => void) | null = null;
    const callerAbortPromise = new Promise<never>((_, reject) => {
      onCallerAbort = () => {
        releaseWaiter(true);
        reject(new ClientDisconnectedError());
      };
      if (callerSignal.aborted) {
        onCallerAbort();
      } else {
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      }
    });
    callerAbortPromise.catch(() => {});

    try {
      return await Promise.race([session.promise, callerAbortPromise]);
    } finally {
      if (onCallerAbort) {
        callerSignal.removeEventListener('abort', onCallerAbort);
      }
      releaseWaiter(false);
    }
  }

  /**
   * Ensures the Render RAG service is ready before submitting POST /api/v1/chat.
   * Uses a single-flight coalesced polling loop shared across concurrent requests:
   * - Warm service: first GET /health/ready succeeds immediately with zero wait.
   * - Cold service: polls bounded by `warmupBudgetMs` (default 90s), separate from chat timeout (28s).
   * - Caller cancellation: rejects only the cancelled waiter and aborts the shared loop when 0 waiters remain,
   *   synchronously clearing `inFlightReadiness` so subsequent callers never join an aborted session.
   * - Never sends POST /api/v1/chat and never forwards user JWTs to /health/ready.
   */
  public async ensureReady(options: { signal?: AbortSignal } = {}): Promise<void> {
    if (!this.isConfigured() || !this.urlResolution.readyEndpointUrl) {
      throw new RagUnavailableError(
        'Knowledge service is not configured or has an invalid server URL.'
      );
    }

    if (!this.fetchImpl) {
      throw new RagUnavailableError(
        'Knowledge service HTTP transport is unavailable in this server runtime.'
      );
    }

    if (options.signal?.aborted) {
      throw new ClientDisconnectedError();
    }

    let session = this.inFlightReadiness;
    if (!session || session.controller.signal.aborted) {
      const controller = new AbortController();
      const createdSession: InFlightReadinessSession = {
        controller,
        waitersCount: 0,
        promise: Promise.resolve(),
      };
      createdSession.promise = this.runReadinessPollingLoop(controller.signal).finally(() => {
        if (this.inFlightReadiness === createdSession) {
          this.inFlightReadiness = null;
        }
      });
      // Prevent unhandled rejection if shared loop rejects after the last waiter already cancelled
      createdSession.promise.catch(() => {});
      this.inFlightReadiness = createdSession;
      session = createdSession;
    }

    session.waitersCount += 1;
    let released = false;
    const releaseWaiter = (shouldAbortIfLast: boolean) => {
      if (released) return;
      released = true;
      session.waitersCount = Math.max(0, session.waitersCount - 1);
      if (shouldAbortIfLast && session.waitersCount === 0) {
        if (this.inFlightReadiness === session) {
          this.inFlightReadiness = null;
        }
        session.controller.abort();
      }
    };

    const callerSignal = options.signal;
    if (!callerSignal) {
      try {
        await session.promise;
      } finally {
        releaseWaiter(false);
      }
      return;
    }

    let onCallerAbort: (() => void) | null = null;
    const callerAbortPromise = new Promise<never>((_, reject) => {
      onCallerAbort = () => {
        releaseWaiter(true);
        reject(new ClientDisconnectedError());
      };
      if (callerSignal.aborted) {
        onCallerAbort();
      } else {
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      }
    });
    callerAbortPromise.catch(() => {});

    try {
      await Promise.race([session.promise, callerAbortPromise]);
    } finally {
      if (onCallerAbort) {
        callerSignal.removeEventListener('abort', onCallerAbort);
      }
      releaseWaiter(false);
    }
  }

  private async runReadinessPollingLoop(sharedSignal: AbortSignal): Promise<void> {
    const deadlineMs = this.nowFn() + this.warmupBudgetMs;

    while (true) {
      if (sharedSignal.aborted) {
        throw new ClientDisconnectedError();
      }

      const remainingBeforeProbe = deadlineMs - this.nowFn();
      if (remainingBeforeProbe <= 0) {
        throw new RagWarmingUpError();
      }

      const probeTimeoutMs = Math.min(this.readyProbeTimeoutMs, remainingBeforeProbe);
      const isReady = await this.probeReadyOnce({
        signal: sharedSignal,
        timeoutMs: probeTimeoutMs,
      });

      if (isReady) {
        return;
      }

      if (sharedSignal.aborted) {
        throw new ClientDisconnectedError();
      }

      const remainingAfterProbe = deadlineMs - this.nowFn();
      if (remainingAfterProbe <= 0) {
        throw new RagWarmingUpError();
      }

      const delayMs = Math.min(this.readyPollIntervalMs, remainingAfterProbe);
      await sleepAbortable(delayMs, this.customSleepFn, sharedSignal);
    }
  }

  /**
   * Executes a single authenticated POST /api/v1/chat call with strictly `{"question": ...}`.
   * Never retries automatically, never follows redirects, and never falls back to Gemini.
   */
  public async query(params: QueryExternalRagParams): Promise<ExternalRagResponse> {
    if (!this.isConfigured() || !this.urlResolution.endpointUrl) {
      throw new RagUnavailableError(
        'Knowledge service is not configured or has an invalid server URL.'
      );
    }

    if (!this.fetchImpl) {
      throw new RagUnavailableError(
        'Knowledge service HTTP transport is unavailable in this server runtime.'
      );
    }

    const cleanQuestion = typeof params.question === 'string' ? params.question.trim() : '';
    if (!cleanQuestion) {
      throw new RagMalformedResponseError('Question must be a non-empty string.');
    }

    const cleanToken = validateBearerTokenForForwarding(params.accessToken);

    if (params.signal?.aborted) {
      throw new ClientDisconnectedError('Knowledge service request was aborted before dispatch.');
    }

    const requestBody: ExternalRagRequest = {
      question: cleanQuestion,
    };

    const abortController = new AbortController();
    let timedOut = false;
    let timeoutId: ReturnType<typeof setTimeout> | null = null;

    const handleCallerAbort = () => {
      abortController.abort();
    };

    if (params.signal) {
      params.signal.addEventListener('abort', handleCallerAbort, { once: true });
    }

    timeoutId = setTimeout(() => {
      timedOut = true;
      abortController.abort();
    }, this.timeoutMs);

    try {
      let response: Response;
      try {
        response = await this.fetchImpl(this.urlResolution.endpointUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            Authorization: `Bearer ${cleanToken}`,
          },
          body: JSON.stringify(requestBody),
          redirect: 'error',
          signal: abortController.signal,
        });
      } catch {
        if (params.signal?.aborted && !timedOut) {
          throw new ClientDisconnectedError();
        }
        if (timedOut || abortController.signal.aborted) {
          throw new RagTimeoutError();
        }
        // Network error, DNS failure, TLS error, or rejected HTTP redirect (`redirect: 'error'`)
        throw new RagUnavailableError();
      }

      // Explicitly treat 3xx responses as unavailable/rejected if a mock fetch returns one manually
      if (response.status >= 300 && response.status < 400) {
        throw new RagUnavailableError(
          'Knowledge service request was rejected due to an unexpected redirect response.'
        );
      }

      if (response.status === 401) {
        throw new RagAuthError();
      }

      if (response.status === 403) {
        const retryAfterHeader = response.headers?.get('Retry-After');
        let errorSnippet = '';
        try {
          errorSnippet = await readBoundedResponseText(
            response,
            MAX_RAG_ERROR_SNIPPET_BYTES,
            abortController.signal,
            () => timedOut
          );
        } catch {
          errorSnippet = '';
        }

        if (isProviderThrottling403(errorSnippet, retryAfterHeader)) {
          const retryAfter = parseRetryAfterSeconds(retryAfterHeader);
          if (isQuotaExhaustionText(errorSnippet)) {
            throw new RagRateLimitError(
              'Knowledge service upstream quota has been exhausted. Please try again later.',
              retryAfter,
              'QUOTA_EXHAUSTED',
              false
            );
          }
          throw new RagRateLimitError(
            'Knowledge service is temporarily throttling requests. Please wait a moment before retrying.',
            retryAfter,
            'RATE_LIMIT_EXCEEDED',
            true
          );
        }

        throw new RagPermissionError();
      }

      if (response.status === 404) {
        throw new RagNotFoundError();
      }

      if (response.status === 429) {
        const retryAfterHeader = response.headers?.get('Retry-After');
        const retryAfter = parseRetryAfterSeconds(retryAfterHeader);
        let errorSnippet = '';
        try {
          errorSnippet = await readBoundedResponseText(
            response,
            MAX_RAG_ERROR_SNIPPET_BYTES,
            abortController.signal,
            () => timedOut
          );
        } catch {
          errorSnippet = '';
        }

        if (isQuotaExhaustionText(errorSnippet)) {
          throw new RagRateLimitError(
            'Knowledge service upstream quota has been exhausted. Please try again later.',
            retryAfter,
            'QUOTA_EXHAUSTED',
            false
          );
        }

        throw new RagRateLimitError(undefined, retryAfter, 'RATE_LIMIT_EXCEEDED', true);
      }

      if (response.status === 504) {
        throw new RagTimeoutError();
      }

      if (response.status === 502 || response.status === 503 || response.status >= 500) {
        // Render cold starts, restarts, and upstream gateway failures map to transient unavailability (503)
        throw new RagUnavailableError();
      }

      if (!response.ok) {
        // Other 4xx responses (e.g., 400/422) fail safely as invalid upstream contract without echoing raw body
        throw new RagMalformedResponseError();
      }

      const rawText = await readBoundedResponseText(
        response,
        MAX_RAG_RESPONSE_BYTES,
        abortController.signal,
        () => timedOut
      );

      if (!rawText || !rawText.trim()) {
        throw new RagMalformedResponseError();
      }

      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(rawText);
      } catch {
        throw new RagMalformedResponseError();
      }

      return validateExternalRagResponse(parsedJson);
    } finally {
      if (timeoutId !== null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      if (params.signal) {
        params.signal.removeEventListener('abort', handleCallerAbort);
      }
    }
  }
}

/**
 * Convenience typed function for Stage 2 integration.
 */
export async function queryExternalRag(
  params: QueryExternalRagParams,
  options?: RagClientOptions
): Promise<ExternalRagResponse> {
  const client = new ExternalRagClient(options);
  return client.query(params);
}
