/**
 * KRYPTRION — Copilot Resilience, Error Classification, Retry, Circuit-Breaker & Diagnostics
 *
 * Single centralized resilience layer invoked exclusively by the Express Copilot router
 * to avoid nested retry loops across frontend, Express, Gemini SDK, and Render RAG client.
 *
 * Design Invariants:
 * 1. Retry ONLY safe, repeatable read-only operations on confirmed transient failures
 *    (transient 429 rate limit, 502 transient bad gateway/empty response, 503 overload/unavailable,
 *    504 timeout within budget, or transient network transport errors).
 * 2. NEVER retry 400/422 invalid requests, 401 auth failures, genuine 403 authorization denials,
 *    404 missing resources, or non-retryable billing/daily quota exhaustion.
 * 3. Respect Retry-After headers (both delta-seconds and HTTP-date formats). If Retry-After exceeds
 *    the remaining total retry duration budget, fail fast and propagate Retry-After to the caller.
 * 4. Bound retries with strict maxRetries (default 2) and maxTotalRetryDurationMs (default 6000ms),
 *    using exponential backoff with randomized jitter.
 * 5. Track independent per-provider circuit breakers ('gemini' and 'rag') that count ONE logical
 *    failure per exhausted request and ONLY on transient upstream/infrastructure failures.
 * 6. Emit privacy-safe structured diagnostics with correlation IDs — NEVER logging prompts,
 *    response bodies, API keys, JWTs, cookies, or raw stack traces.
 */

import crypto from 'node:crypto';
import type { UserRole } from '../../types/auth';

export const MAX_RETRY_AFTER_SECONDS = 3600;

export type CopilotErrorCategory =
  | 'rate_limit'
  | 'quota_exhausted'
  | 'bad_gateway'
  | 'service_unavailable'
  | 'timeout'
  | 'network'
  | 'authentication'
  | 'authorization'
  | 'not_found'
  | 'validation'
  | 'internal';

export type CopilotProviderName = 'gemini' | 'rag' | 'router';

export type CircuitBreakerState = 'closed' | 'open' | 'half_open';

export interface ClassifiedUpstreamError {
  status: number;
  code: string;
  errorCategory: CopilotErrorCategory;
  message: string;
  retryable: boolean;
  countsTowardCircuitBreaker: boolean;
  retryAfterSeconds?: number;
  requiredPermission?: string;
}

export interface RetryPolicyConfig {
  /** Maximum retry attempts after the initial call (default: 2 => up to 3 total attempts). */
  maxRetries: number;
  /** Base backoff delay in ms for attempt 0 when Retry-After is absent (default: 400ms). */
  baseDelayMs: number;
  /** Maximum single backoff delay cap in ms (default: 3000ms). */
  maxDelayMs: number;
  /** Hard ceiling on cumulative sleep/wait across all retries in ms (default: 6000ms). */
  maxTotalRetryDurationMs: number;
}

export const DEFAULT_RETRY_POLICY: RetryPolicyConfig = {
  maxRetries: 2,
  baseDelayMs: 400,
  maxDelayMs: 3_000,
  maxTotalRetryDurationMs: 6_000,
};

export interface CircuitBreakerConfig {
  /** Consecutive transient upstream failures required to open the circuit (default: 5). */
  failureThreshold: number;
  /** Cooldown window in ms before allowing a single half-open probe request (default: 30000ms). */
  cooldownMs: number;
}

export const DEFAULT_CIRCUIT_BREAKER_CONFIG: CircuitBreakerConfig = {
  failureThreshold: 5,
  cooldownMs: 30_000,
};

export type CopilotDiagnosticSeverity = 'INFO' | 'WARN' | 'ERROR';

export interface CopilotDiagnosticRecord {
  component?: string;
  event: 'copilot_request';
  timestamp: string;
  requestId: string;
  role: UserRole | 'anonymous';
  provider: CopilotProviderName;
  status: number;
  errorCategory: CopilotErrorCategory | 'none';
  code: string;
  latencyMs: number;
  retryCount: number;
  circuitState: CircuitBreakerState;
  outcome: 'success' | 'error';
  severity?: CopilotDiagnosticSeverity;
}

export type CopilotDiagnosticLogger = (record: CopilotDiagnosticRecord) => void;

export class CircuitOpenError extends Error {
  public readonly status = 503;
  public readonly code = 'CIRCUIT_OPEN';
  public readonly errorCategory: CopilotErrorCategory = 'service_unavailable';
  public readonly provider: CopilotProviderName;
  public readonly retryAfterSeconds: number;

  constructor(provider: CopilotProviderName, retryAfterSeconds: number) {
    const providerLabel = provider === 'rag' ? 'knowledge base (RAG)' : 'AI advisory';
    super(
      `The ${providerLabel} service is temporarily paused after repeated upstream failures. Please retry in ${retryAfterSeconds} seconds.`
    );
    this.name = 'CircuitOpenError';
    this.provider = provider;
    this.retryAfterSeconds = Math.max(1, retryAfterSeconds);
  }
}

export class ClientDisconnectedError extends Error {
  public readonly status = 499;
  public readonly code = 'CLIENT_DISCONNECTED';
  public readonly errorCategory: CopilotErrorCategory = 'network';

  constructor(message = 'Client disconnected before the Copilot request completed.') {
    super(message);
    this.name = 'ClientDisconnectedError';
  }
}

/**
 * Parses an HTTP `Retry-After` header supporting both integer delta-seconds and HTTP-date
 * formats (RFC 7231 / IMF-fixdate), returning a bounded positive integer in seconds.
 */
export function parseRetryAfterHeader(
  rawHeader: string | null | undefined,
  nowMs: number = Date.now()
): number | undefined {
  if (!rawHeader || typeof rawHeader !== 'string') {
    return undefined;
  }

  const trimmed = rawHeader.trim();
  if (!trimmed) {
    return undefined;
  }

  if (/^\d+$/.test(trimmed)) {
    const seconds = Number.parseInt(trimmed, 10);
    if (Number.isFinite(seconds) && seconds > 0) {
      return Math.min(seconds, MAX_RETRY_AFTER_SECONDS);
    }
    return undefined;
  }

  const parsedDateMs = Date.parse(trimmed);
  if (Number.isFinite(parsedDateMs)) {
    const deltaSeconds = Math.ceil((parsedDateMs - nowMs) / 1000);
    if (deltaSeconds > 0) {
      return Math.min(deltaSeconds, MAX_RETRY_AFTER_SECONDS);
    }
  }

  return undefined;
}

/**
 * Detects whether a 429/quota provider message indicates non-retryable billing or daily quota
 * exhaustion (as opposed to transient per-minute/concurrency rate throttling).
 */
export function isQuotaExhaustionText(text: string): boolean {
  if (!text) return false;
  return /\b(billing|insufficient_quota|quota\s+exhausted|daily\s+(?:limit|quota)|exceeded\s+your\s+current\s+quota|free_tier_requests|spending\s+limit|payment\s+required|plan\s+limit\s+reached|hard\s+quota)\b/i.test(
    text
  );
}

/**
 * Inspects upstream HTTP 403 details and headers to determine whether the 403 is a
 * provider-specific throttling/rate-limit response (e.g., Google `rateLimitExceeded` /
 * `userRateLimitExceeded` or gateway 403 with `Retry-After`) versus a genuine permission denial.
 */
export function isProviderThrottling403(
  bodyOrMessage: string,
  retryAfterHeader?: string | null
): boolean {
  if (parseRetryAfterHeader(retryAfterHeader) !== undefined) {
    return true;
  }
  if (!bodyOrMessage) return false;
  return /\b(rateLimitExceeded|userRateLimitExceeded|dailyLimitExceededUnreg|rate\s*limit\s*exceeded|too\s+many\s+requests|request\s+throttl(?:ed|ing)|quota\s+exceeded)\b/i.test(
    bodyOrMessage
  );
}

/**
 * Detects transient network / transport failure messages from Node/Fetch/SDK errors.
 */
export function isTransientNetworkError(err: unknown): boolean {
  if (!err) return false;
  const message = err instanceof Error ? err.message : String(err);
  const code = String((err as any)?.code || (err as any)?.cause?.code || '');
  const combined = `${code} ${message}`;
  return /\b(ECONNRESET|ECONNREFUSED|EPIPE|EAI_AGAIN|ENOTFOUND|ETIMEDOUT|UND_ERR_CONNECT_TIMEOUT|UND_ERR_HEADERS_TIMEOUT|UND_ERR_SOCKET|fetch failed|network error|socket hang up)\b/i.test(
    combined
  );
}

/**
 * Computes bounded backoff delay in milliseconds using Retry-After (if supplied) or
 * exponential backoff with randomized equal jitter (`[0.5 * cap, 1.0 * cap]`).
 * Returns `null` if the required wait exceeds the remaining retry duration budget.
 */
export function computeRetryDelayMs(params: {
  attemptIndex: number;
  policy: RetryPolicyConfig;
  retryAfterSeconds?: number;
  remainingBudgetMs: number;
  randomFn?: () => number;
}): number | null {
  const { attemptIndex, policy, retryAfterSeconds, remainingBudgetMs } = params;
  const randomFn = params.randomFn ?? Math.random;

  if (remainingBudgetMs <= 0) {
    return null;
  }

  if (typeof retryAfterSeconds === 'number' && Number.isFinite(retryAfterSeconds) && retryAfterSeconds > 0) {
    const requestedMs = retryAfterSeconds * 1000;
    if (requestedMs > remainingBudgetMs) {
      // Do not wait longer than our bounded retry budget; caller receives Retry-After directly.
      return null;
    }
    return requestedMs;
  }

  const exponentialMs = Math.min(
    policy.maxDelayMs,
    policy.baseDelayMs * Math.pow(2, Math.max(0, attemptIndex))
  );
  const clampedRandom = Math.min(1, Math.max(0, randomFn()));
  // Equal jitter in [0.5 * exponentialMs, 1.0 * exponentialMs]
  const jitteredMs = Math.round(exponentialMs * (0.5 + 0.5 * clampedRandom));

  if (jitteredMs > remainingBudgetMs) {
    return null;
  }
  return Math.max(1, jitteredMs);
}

/**
 * Per-provider circuit breaker protecting upstream AI services from retry storms and cascading failures.
 */
export class ProviderCircuitBreaker {
  private state: CircuitBreakerState = 'closed';
  private consecutiveFailures = 0;
  private openedAtMs: number | null = null;
  private halfOpenProbeInFlight = false;
  private readonly config: CircuitBreakerConfig;
  private readonly nowFn: () => number;

  constructor(
    config: Partial<CircuitBreakerConfig> = {},
    nowFn: () => number = () => Date.now()
  ) {
    this.config = { ...DEFAULT_CIRCUIT_BREAKER_CONFIG, ...config };
    this.nowFn = nowFn;
  }

  public getState(): CircuitBreakerState {
    if (this.state === 'open' && this.openedAtMs !== null) {
      if (this.nowFn() - this.openedAtMs >= this.config.cooldownMs) {
        return 'half_open';
      }
    }
    return this.state;
  }

  public getConsecutiveFailures(): number {
    return this.consecutiveFailures;
  }

  public getRemainingCooldownSeconds(): number {
    if (this.state !== 'open' || this.openedAtMs === null) {
      return 0;
    }
    const elapsed = this.nowFn() - this.openedAtMs;
    const remainingMs = Math.max(0, this.config.cooldownMs - elapsed);
    return Math.max(1, Math.ceil(remainingMs / 1000));
  }

  /**
   * Non-mutating check indicating whether the breaker would currently reject a call
   * (either open within cooldown or half-open with an active probe already in flight).
   */
  public getOpenBlockStatus(): { blocked: boolean; retryAfterSeconds?: number } {
    if (this.state === 'open') {
      const now = this.nowFn();
      if (this.openedAtMs !== null && now - this.openedAtMs >= this.config.cooldownMs) {
        return { blocked: false };
      }
      return {
        blocked: true,
        retryAfterSeconds: this.getRemainingCooldownSeconds(),
      };
    }

    if (this.state === 'half_open' && this.halfOpenProbeInFlight) {
      return {
        blocked: true,
        retryAfterSeconds: Math.max(1, Math.ceil(this.config.cooldownMs / 1000 / 4)),
      };
    }

    return { blocked: false };
  }

  /**
   * Attempts to permit an upstream call. Transitions open -> half_open after cooldown
   * and allows a single probe call while half_open.
   */
  public tryAcquire(): { allowed: boolean; state: CircuitBreakerState; retryAfterSeconds?: number } {
    if (this.state === 'closed') {
      return { allowed: true, state: 'closed' };
    }

    if (this.state === 'open') {
      const now = this.nowFn();
      if (this.openedAtMs !== null && now - this.openedAtMs >= this.config.cooldownMs) {
        this.state = 'half_open';
        this.halfOpenProbeInFlight = true;
        return { allowed: true, state: 'half_open' };
      }
      return {
        allowed: false,
        state: 'open',
        retryAfterSeconds: this.getRemainingCooldownSeconds(),
      };
    }

    // half_open: allow only one active probe request at a time
    if (this.halfOpenProbeInFlight) {
      return {
        allowed: false,
        state: 'half_open',
        retryAfterSeconds: Math.max(1, Math.ceil(this.config.cooldownMs / 1000 / 4)),
      };
    }

    this.halfOpenProbeInFlight = true;
    return { allowed: true, state: 'half_open' };
  }

  /**
   * Resets the breaker to closed after a successful upstream response.
   */
  public recordSuccess(): void {
    this.state = 'closed';
    this.consecutiveFailures = 0;
    this.openedAtMs = null;
    this.halfOpenProbeInFlight = false;
  }

  /**
   * Releases a half-open probe without tripping the breaker (e.g., non-transient 401/403/404 caller error).
   */
  public recordNeutralCompletion(): void {
    if (this.state === 'half_open') {
      this.halfOpenProbeInFlight = false;
      this.state = 'closed';
      this.consecutiveFailures = 0;
      this.openedAtMs = null;
    }
  }

  /**
   * Records ONE logical transient upstream failure (after any bounded retries are exhausted).
   */
  public recordTransientFailure(): CircuitBreakerState {
    if (this.state === 'half_open') {
      this.state = 'open';
      this.openedAtMs = this.nowFn();
      this.halfOpenProbeInFlight = false;
      this.consecutiveFailures = this.config.failureThreshold;
      return this.state;
    }

    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.config.failureThreshold) {
      this.state = 'open';
      this.openedAtMs = this.nowFn();
    }
    return this.state;
  }
}

export interface ResilienceExecutionResult<T> {
  value: T;
  retryCount: number;
  circuitState: CircuitBreakerState;
}

export interface ExecuteWithResilienceParams<T> {
  provider: CopilotProviderName;
  circuitBreaker: ProviderCircuitBreaker;
  retryPolicy?: Partial<RetryPolicyConfig>;
  operation: (attemptNumber: number) => Promise<T>;
  classifyError: (err: unknown) => ClassifiedUpstreamError;
  signal?: AbortSignal;
  sleepFn?: (ms: number) => Promise<void>;
  nowFn?: () => number;
  randomFn?: () => number;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function sleepWithAbort(
  ms: number,
  sleepFn: (delayMs: number) => Promise<void>,
  signal?: AbortSignal
): Promise<void> {
  if (!signal) {
    await sleepFn(ms);
    return;
  }
  if (signal.aborted) {
    throw new ClientDisconnectedError();
  }
  let onAbort: (() => void) | null = null;
  const abortPromise = new Promise<never>((_, reject) => {
    onAbort = () => reject(new ClientDisconnectedError());
    signal.addEventListener('abort', onAbort, { once: true });
  });
  try {
    await Promise.race([sleepFn(ms), abortPromise]);
  } finally {
    if (onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
  }
}

/**
 * Executes a repeatable read-only upstream call guarded by a single-layer bounded retry loop
 * and per-provider circuit breaker.
 */
export async function executeWithResilience<T>(
  params: ExecuteWithResilienceParams<T>
): Promise<ResilienceExecutionResult<T>> {
  const policy: RetryPolicyConfig = { ...DEFAULT_RETRY_POLICY, ...(params.retryPolicy || {}) };
  const sleepFn = params.sleepFn ?? defaultSleep;
  const nowFn = params.nowFn ?? (() => Date.now());
  const randomFn = params.randomFn ?? Math.random;

  if (params.signal?.aborted) {
    throw new ClientDisconnectedError();
  }

  const gate = params.circuitBreaker.tryAcquire();
  if (!gate.allowed) {
    throw new CircuitOpenError(params.provider, gate.retryAfterSeconds ?? 15);
  }

  const startedAt = nowFn();
  let retryCount = 0;

  while (true) {
    if (params.signal?.aborted) {
      params.circuitBreaker.recordNeutralCompletion();
      const disconnectErr = new ClientDisconnectedError();
      (disconnectErr as any).__copilotRetryCount = retryCount;
      throw disconnectErr;
    }

    try {
      const value = await params.operation(retryCount);
      params.circuitBreaker.recordSuccess();
      return {
        value,
        retryCount,
        circuitState: params.circuitBreaker.getState(),
      };
    } catch (err: unknown) {
      // Client disconnects abort immediately without retrying or tripping provider circuit breakers
      if (err instanceof ClientDisconnectedError || params.signal?.aborted) {
        params.circuitBreaker.recordNeutralCompletion();
        const disconnectErr =
          err instanceof ClientDisconnectedError ? err : new ClientDisconnectedError();
        (disconnectErr as any).__copilotRetryCount = retryCount;
        throw disconnectErr;
      }

      const classified = params.classifyError(err);

      const canRetryMore = classified.retryable && retryCount < policy.maxRetries;
      if (canRetryMore) {
        // Measure total wall-clock duration since initial attempt dispatch (actual request execution
        // time + any prior retry backoff delays) so slow failed attempts cannot stack retries past budget.
        const elapsedMs = Math.max(0, nowFn() - startedAt);
        const remainingBudgetMs = policy.maxTotalRetryDurationMs - elapsedMs;
        const delayMs = computeRetryDelayMs({
          attemptIndex: retryCount,
          policy,
          retryAfterSeconds: classified.retryAfterSeconds,
          remainingBudgetMs,
          randomFn,
        });

        if (delayMs !== null) {
          retryCount += 1;
          try {
            await sleepWithAbort(delayMs, sleepFn, params.signal);
          } catch (sleepErr: unknown) {
            params.circuitBreaker.recordNeutralCompletion();
            const disconnectErr =
              sleepErr instanceof ClientDisconnectedError
                ? sleepErr
                : new ClientDisconnectedError();
            (disconnectErr as any).__copilotRetryCount = retryCount;
            throw disconnectErr;
          }
          continue;
        }
      }

      // Logical failure after retries exhausted (or non-retryable failure)
      if (classified.countsTowardCircuitBreaker) {
        params.circuitBreaker.recordTransientFailure();
      } else {
        params.circuitBreaker.recordNeutralCompletion();
      }

      if (err && typeof err === 'object') {
        (err as any).__copilotRetryCount = retryCount;
        (err as any).__copilotClassified = classified;
      }
      throw err;
    }
  }
}

/**
 * Generates or validates a safe request correlation ID (`X-Request-Id`) for privacy-safe diagnostics.
 */
export function resolveCorrelationId(incomingHeader?: string | string[]): string {
  const candidate = Array.isArray(incomingHeader) ? incomingHeader[0] : incomingHeader;
  if (typeof candidate === 'string') {
    const trimmed = candidate.trim();
    if (/^[A-Za-z0-9._-]{8,64}$/.test(trimmed)) {
      return trimmed;
    }
  }
  return `req_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
}

/**
 * Resolves the operational log severity for a structured Copilot diagnostic event:
 * - Successful responses (HTTP 2xx / outcome === 'success') -> INFO
 * - Client disconnects / cancellations (HTTP 499 / CLIENT_DISCONNECTED) -> INFO (never ERROR)
 * - Expected client errors (HTTP 4xx, e.g. 400/401/403/404/429) -> WARN
 * - Genuine server / upstream failures (HTTP 5xx) -> ERROR
 */
export function resolveCopilotDiagnosticSeverity(
  record: Pick<CopilotDiagnosticRecord, 'outcome' | 'status' | 'code'>
): CopilotDiagnosticSeverity {
  if (record.outcome === 'success' || (record.status >= 200 && record.status < 300)) {
    return 'INFO';
  }
  if (record.status === 499 || record.code === 'CLIENT_DISCONNECTED') {
    return 'INFO';
  }
  if (record.status >= 500) {
    return 'ERROR';
  }
  if (record.status >= 400 && record.status < 500) {
    return 'WARN';
  }
  return record.outcome === 'error' ? 'ERROR' : 'INFO';
}

/**
 * Emits a privacy-safe single-line top-level structured JSON diagnostic event
 * (never contains prompts, tokens, keys, or bodies).
 *
 * Emitting valid top-level JSON (with `component` and `severity` at the root object rather than
 * a leading text prefix) allows Cloud Logging and structured stdout/stderr collectors to parse
 * `severity` directly instead of falling back to unstructured text heuristics.
 * Console methods remain strictly aligned with severity:
 * - INFO (2xx success, 499 disconnects) -> console.info
 * - WARN (expected 4xx client errors) -> console.warn
 * - ERROR (genuine 5xx server/upstream failures) -> console.error
 */
export function emitCopilotDiagnostic(
  record: CopilotDiagnosticRecord,
  logger?: CopilotDiagnosticLogger
): void {
  const severity = record.severity ?? resolveCopilotDiagnosticSeverity(record);
  const enrichedRecord: CopilotDiagnosticRecord = {
    component: record.component ?? 'CopilotDiagnostic',
    severity,
    ...record,
  };

  if (logger) {
    logger(enrichedRecord);
    return;
  }

  const line = JSON.stringify(enrichedRecord);
  if (severity === 'ERROR') {
    console.error(line);
  } else if (severity === 'WARN') {
    console.warn(line);
  } else {
    console.info(line);
  }
}
