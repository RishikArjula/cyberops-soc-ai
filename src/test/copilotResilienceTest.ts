/**
 * KRYPTRION — Copilot API Rate-Limit, Transient Error Resilience & Circuit-Breaker Test Suite
 *
 * Verifies:
 * 1. HTTP 429 with Retry-After (both delta-seconds and HTTP-date formats):
 *    - Within retry budget -> honors Retry-After delay and recovers cleanly
 *    - Exceeding retry budget -> fails fast (0 retries) and preserves Retry-After header
 * 2. HTTP 429 without Retry-After -> exponential backoff with jitter & recovery
 * 3. Quota / billing exhaustion (429 QUOTA_EXHAUSTED) -> non-retryable, does not trip breaker
 * 4. HTTP 502 (bad gateway / empty model / malformed RAG JSON), 503 (overload / cold start), 504 (timeout)
 * 5. Provider timeout & transient network errors (ECONNRESET / fetch failed) -> bounded retries & recovery
 * 6. Genuine 401 & 403 -> non-retryable (0 retries), never trips circuit breaker
 * 7. Provider-specific 403 rate-limit response (rateLimitExceeded / Retry-After) -> classified as 429 & retried
 * 8. HTTP 404 missing resource (MODEL_NOT_FOUND / RAG_RESOURCE_NOT_FOUND) -> non-retryable, never trips breaker
 * 9. Circuit breaker lifecycle: closed -> open (503 CIRCUIT_OPEN + Retry-After) -> half_open -> closed / re-open,
 *    plus independent isolation between 'rag' and 'gemini' circuit breakers
 * 10. Concurrent requests (per-user cap & global concurrency cap) & duplicate in-flight submissions
 * 11. Successful recovery after transient failure + privacy-safe structured diagnostics (zero secret/prompt leak)
 * 12. No cross-role access or fallback caused by retry or error handling
 * 13. Client-side HTTP-date Retry-After parsing, X-Request-Id & errorCategory propagation, and 0 client retries
 */

import express from 'express';
import http from 'node:http';
import { createCopilotRouter } from '../server/ai/copilotRouter';
import {
  GeminiAuthError,
  GeminiBadGatewayError,
  GeminiCopilotService,
  GeminiNotFoundError,
  GeminiPermissionError,
  GeminiRateLimitError,
  GeminiTimeoutError,
  GeminiUnavailableError,
} from '../server/ai/geminiClient';
import { ExternalRagClient, IRagClient } from '../server/ai/ragClient';
import { InMemoryUsageController } from '../server/ai/copilotUsageControl';
import {
  CopilotDiagnosticRecord,
  DEFAULT_RETRY_POLICY,
  ProviderCircuitBreaker,
  computeRetryDelayMs,
  isProviderThrottling403,
  isQuotaExhaustionText,
  parseRetryAfterHeader,
} from '../server/ai/copilotResilience';
import {
  CopilotClientError,
  parseClientRetryAfterHeader,
  sendCopilotMessage,
} from '../services/copilotClientService';
import { LocalAlertRepository } from '../repositories/local/LocalAlertRepository';
import { LocalAuditLogRepository } from '../repositories/local/LocalAuditLogRepository';
import { LocalMITRERepository } from '../repositories/local/LocalMITRERepository';
import { LocalDetectionRecommendationRepository } from '../repositories/local/LocalDetectionRecommendationRepository';
import { RepositoryBundle } from '../repositories';
import { UserProfile } from '../types/auth';

let passed = 0;
let failed = 0;

function assert(condition: boolean, testName: string, detail?: string): void {
  if (condition) {
    passed++;
    console.log(`  [PASS] ${testName}`);
  } else {
    failed++;
    console.error(`  [FAIL] ${testName}${detail ? ` -> ${detail}` : ''}`);
  }
}

const TEST_PROFILES: Record<string, UserProfile> = {
  'jwt-soc-analyst': {
    id: 'usr-resilience-soc',
    name: 'Alex Mercer',
    email: 'alex@kryptrion.test',
    role: 'soc_analyst',
    callsign: 'SPECTER-1',
    title: 'Senior SOC Analyst',
    accountStatus: 'approved',
  },
  'jwt-soc-analyst-2': {
    id: 'usr-resilience-soc-2',
    name: 'Maya Chen',
    email: 'maya@kryptrion.test',
    role: 'soc_analyst',
    callsign: 'SPECTER-2',
    title: 'SOC Analyst',
    accountStatus: 'approved',
  },
  'jwt-it-ops': {
    id: 'usr-resilience-itops',
    name: 'Jordan Rivera',
    email: 'jordan@kryptrion.test',
    role: 'it_operations',
    callsign: 'OPS-1',
    title: 'IT Operations Engineer',
    accountStatus: 'approved',
  },
  'jwt-super-admin': {
    id: 'usr-resilience-admin',
    name: 'Diana Prince',
    email: 'diana@kryptrion.test',
    role: 'super_admin',
    callsign: 'AEGIS-LEAD',
    title: 'Platform Administrator',
    accountStatus: 'approved',
  },
};

const mockTokenVerifier = async (token: string): Promise<UserProfile | null> => {
  return TEST_PROFILES[token] || null;
};

const testRepos: RepositoryBundle = {
  alertRepo: new LocalAlertRepository(),
  auditRepo: new LocalAuditLogRepository(),
  mitreRepo: new LocalMITRERepository(),
  recommendationRepo: new LocalDetectionRecommendationRepository(),
  isLive: false,
  mode: 'development_demo',
};

async function withRouterServer(
  router: express.Router,
  fn: (baseUrl: string) => Promise<void>
): Promise<void> {
  const app = express();
  app.use(express.json());
  app.use('/api/copilot', router);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function postChat(
  baseUrl: string,
  token: string,
  body: Record<string, unknown>,
  extraHeaders: Record<string, string> = {}
): Promise<{ status: number; headers: Headers; body: any; rawText: string }> {
  const res = await fetch(`${baseUrl}/api/copilot/chat`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  });
  const rawText = await res.text();
  let parsed: any = {};
  try {
    parsed = JSON.parse(rawText);
  } catch {
    parsed = {};
  }
  return { status: res.status, headers: res.headers, body: parsed, rawText };
}

async function runResilienceTests() {
  console.log('\n=== RUNNING KRYPTRION COPILOT RESILIENCE & RATE-LIMIT TEST SUITE ===\n');

  // ---------------------------------------------------------------------------
  // Group 1: Unit Tests for Retry-After, Backoff/Jitter, Classification & Breaker
  // ---------------------------------------------------------------------------
  console.log('-- Group 1: Retry-After Parsing, Backoff/Jitter & Classification Helpers --');

  const fixedNow = Date.UTC(2026, 11, 4, 12, 0, 0);
  const futureHttpDate = new Date(fixedNow + 42_000).toUTCString();
  const pastHttpDate = new Date(fixedNow - 10_000).toUTCString();

  assert(
    parseRetryAfterHeader('15', fixedNow) === 15,
    'parseRetryAfterHeader parses delta-seconds correctly'
  );
  assert(
    parseRetryAfterHeader(futureHttpDate, fixedNow) === 42,
    'parseRetryAfterHeader parses RFC 7231 HTTP-date format correctly'
  );
  assert(
    parseRetryAfterHeader(pastHttpDate, fixedNow) === undefined,
    'parseRetryAfterHeader ignores past HTTP-date'
  );
  assert(
    parseRetryAfterHeader('99999', fixedNow) === 3600,
    'parseRetryAfterHeader caps excessive Retry-After at 3600s'
  );
  assert(
    parseClientRetryAfterHeader(futureHttpDate, fixedNow) === 42 &&
      parseClientRetryAfterHeader('18', fixedNow) === 18,
    'Client parseClientRetryAfterHeader supports both HTTP-date and integer seconds'
  );

  assert(
    isQuotaExhaustionText('You exceeded your current quota, please check your plan and billing details.') &&
      isQuotaExhaustionText('insufficient_quota: daily limit reached') &&
      !isQuotaExhaustionText('429 Too Many Requests: per-minute rate limit exceeded'),
    'isQuotaExhaustionText accurately distinguishes billing/daily quota exhaustion from transient throttling'
  );

  assert(
    isProviderThrottling403('{"error":{"reason":"rateLimitExceeded"}}', null) &&
      isProviderThrottling403('Forbidden', '10') &&
      !isProviderThrottling403('Forbidden: insufficient role permissions', null),
    'isProviderThrottling403 accurately distinguishes provider 403 throttling from genuine authorization 403'
  );

  // Backoff + jitter bounds
  const lowJitter = computeRetryDelayMs({
    attemptIndex: 0,
    policy: DEFAULT_RETRY_POLICY,
    remainingBudgetMs: 6000,
    randomFn: () => 0,
  });
  const highJitter = computeRetryDelayMs({
    attemptIndex: 0,
    policy: DEFAULT_RETRY_POLICY,
    remainingBudgetMs: 6000,
    randomFn: () => 1,
  });
  const secondAttemptLow = computeRetryDelayMs({
    attemptIndex: 1,
    policy: DEFAULT_RETRY_POLICY,
    remainingBudgetMs: 6000,
    randomFn: () => 0,
  });
  assert(
    lowJitter === 200 && highJitter === 400 && secondAttemptLow === 400,
    `Exponential backoff with equal jitter stays within [0.5x, 1.0x] (${lowJitter}, ${highJitter}, ${secondAttemptLow})`
  );

  const retryAfterWithinBudget = computeRetryDelayMs({
    attemptIndex: 0,
    policy: DEFAULT_RETRY_POLICY,
    retryAfterSeconds: 2,
    remainingBudgetMs: 6000,
  });
  const retryAfterOverBudget = computeRetryDelayMs({
    attemptIndex: 0,
    policy: DEFAULT_RETRY_POLICY,
    retryAfterSeconds: 30,
    remainingBudgetMs: 6000,
  });
  assert(
    retryAfterWithinBudget === 2000 && retryAfterOverBudget === null,
    'computeRetryDelayMs honors Retry-After within budget and fails fast when exceeding budget'
  );

  // Circuit breaker state transitions unit check
  let breakerNow = 1_000_000;
  const breaker = new ProviderCircuitBreaker({ failureThreshold: 3, cooldownMs: 10_000 }, () => breakerNow);
  assert(breaker.tryAcquire().allowed && breaker.getState() === 'closed', 'Breaker starts closed');
  breaker.recordTransientFailure();
  breaker.recordTransientFailure();
  assert(breaker.getState() === 'closed', 'Breaker remains closed below failureThreshold');
  breaker.recordTransientFailure();
  assert(breaker.getState() === 'open', 'Breaker opens at failureThreshold');
  const blockedGate = breaker.tryAcquire();
  assert(
    !blockedGate.allowed && blockedGate.state === 'open' && blockedGate.retryAfterSeconds === 10,
    'Open breaker blocks calls and reports remaining cooldown seconds'
  );
  breakerNow += 10_000;
  const probeGate = breaker.tryAcquire();
  const concurrentProbeGate = breaker.tryAcquire();
  assert(
    probeGate.allowed && probeGate.state === 'half_open' && !concurrentProbeGate.allowed,
    'Breaker transitions to half_open after cooldown and permits exactly one probe'
  );
  breaker.recordTransientFailure();
  assert(breaker.getState() === 'open', 'Failed half_open probe immediately re-opens breaker');
  breakerNow += 10_000;
  assert(breaker.tryAcquire().allowed, 'Second half_open probe allowed after second cooldown');
  breaker.recordSuccess();
  assert(
    breaker.getState() === 'closed' && breaker.getConsecutiveFailures() === 0,
    'Successful half_open probe resets breaker to closed'
  );

  // ---------------------------------------------------------------------------
  // Group 2: Gemini & RAG Error Classification (401, 403-auth, 403-throttle, 404, 429-rate, 429-quota, 502/503/504, network)
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 2: Provider Error Classification (Gemini & RAG) --');

  const classifyCases: Array<{
    label: string;
    throwErr: unknown;
    expectedClass: any;
    expectedStatus: number;
    expectedCode: string;
    expectedRetryable?: boolean;
    expectedRetryAfter?: number;
  }> = [
    {
      label: 'Gemini 401 UNAUTHENTICATED',
      throwErr: Object.assign(new Error('401 UNAUTHENTICATED: API_KEY_INVALID'), { status: 401 }),
      expectedClass: GeminiAuthError,
      expectedStatus: 401,
      expectedCode: 'GEMINI_AUTH_FAILED',
    },
    {
      label: 'Gemini genuine 403 PERMISSION_DENIED',
      throwErr: Object.assign(new Error('403 PERMISSION_DENIED: API key lacks project access'), { status: 403 }),
      expectedClass: GeminiPermissionError,
      expectedStatus: 403,
      expectedCode: 'GEMINI_PERMISSION_DENIED',
    },
    {
      label: 'Gemini provider-specific 403 rateLimitExceeded -> 429 retryable',
      throwErr: Object.assign(new Error('403 Forbidden: rateLimitExceeded'), {
        status: 403,
        headers: { 'Retry-After': '2' },
      }),
      expectedClass: GeminiRateLimitError,
      expectedStatus: 429,
      expectedCode: 'RATE_LIMIT_EXCEEDED',
      expectedRetryable: true,
      expectedRetryAfter: 2,
    },
    {
      label: 'Gemini 404 NOT_FOUND',
      throwErr: Object.assign(new Error('404 NOT_FOUND: model does not exist'), { status: 404 }),
      expectedClass: GeminiNotFoundError,
      expectedStatus: 404,
      expectedCode: 'MODEL_NOT_FOUND',
    },
    {
      label: 'Gemini transient 429 RESOURCE_EXHAUSTED with retryDelay',
      throwErr: Object.assign(new Error('429 RESOURCE_EXHAUSTED {"retryDelay":"3s"}'), { status: 429 }),
      expectedClass: GeminiRateLimitError,
      expectedStatus: 429,
      expectedCode: 'RATE_LIMIT_EXCEEDED',
      expectedRetryable: true,
      expectedRetryAfter: 3,
    },
    {
      label: 'Gemini 429 billing/quota exhaustion -> non-retryable QUOTA_EXHAUSTED',
      throwErr: Object.assign(
        new Error('429 RESOURCE_EXHAUSTED: You exceeded your current quota, check billing details'),
        { status: 429 }
      ),
      expectedClass: GeminiRateLimitError,
      expectedStatus: 429,
      expectedCode: 'QUOTA_EXHAUSTED',
      expectedRetryable: false,
    },
    {
      label: 'Gemini 502 Bad Gateway',
      throwErr: Object.assign(new Error('502 Bad Gateway'), { status: 502 }),
      expectedClass: GeminiBadGatewayError,
      expectedStatus: 502,
      expectedCode: 'UPSTREAM_BAD_GATEWAY',
    },
    {
      label: 'Gemini 503 high demand',
      throwErr: Object.assign(new Error('503 UNAVAILABLE: model overloaded'), { status: 503 }),
      expectedClass: GeminiUnavailableError,
      expectedStatus: 503,
      expectedCode: 'COPILOT_UNAVAILABLE',
    },
    {
      label: 'Gemini 504 DEADLINE_EXCEEDED',
      throwErr: Object.assign(new Error('504 DEADLINE_EXCEEDED'), { status: 504 }),
      expectedClass: GeminiTimeoutError,
      expectedStatus: 504,
      expectedCode: 'MODEL_TIMEOUT',
    },
    {
      label: 'Gemini transient network failure (ECONNRESET)',
      throwErr: Object.assign(new Error('fetch failed: socket hang up'), { code: 'ECONNRESET' }),
      expectedClass: GeminiUnavailableError,
      expectedStatus: 503,
      expectedCode: 'UPSTREAM_NETWORK_ERROR',
    },
  ];

  for (const tc of classifyCases) {
    const svc = new GeminiCopilotService({}, async () => {
      throw tc.throwErr;
    });
    let caught: any = null;
    try {
      await svc.generateAdvisory('sys', 'user');
    } catch (e) {
      caught = e;
    }
    const retryableMatch =
      tc.expectedRetryable === undefined || caught?.retryable === tc.expectedRetryable;
    const retryAfterMatch =
      tc.expectedRetryAfter === undefined || caught?.retryAfterSeconds === tc.expectedRetryAfter;
    assert(
      caught instanceof tc.expectedClass &&
        caught.status === tc.expectedStatus &&
        caught.code === tc.expectedCode &&
        retryableMatch &&
        retryAfterMatch,
      `Gemini classifies ${tc.label}`,
      `got ${caught?.name} status=${caught?.status} code=${caught?.code} retryable=${caught?.retryable} retryAfter=${caught?.retryAfterSeconds}`
    );
  }

  // RAG client 403 throttling vs 403 auth, 404, and 429 quota exhaustion
  const ragClient403Throttle = new ExternalRagClient({
    baseUrl: 'https://rag.example.test',
    fetchImpl: async () =>
      new Response(JSON.stringify({ detail: 'rateLimitExceeded' }), {
        status: 403,
        headers: { 'Retry-After': '4' },
      }),
  });
  let rag403ThrottleErr: any = null;
  try {
    await ragClient403Throttle.query({ question: 'What is phishing?', accessToken: 'valid-jwt' });
  } catch (e) {
    rag403ThrottleErr = e;
  }
  assert(
    rag403ThrottleErr?.status === 429 &&
      rag403ThrottleErr?.code === 'RATE_LIMIT_EXCEEDED' &&
      rag403ThrottleErr?.retryAfterSeconds === 4 &&
      rag403ThrottleErr?.retryable === true,
    'ExternalRagClient classifies provider-specific 403 throttling as retryable 429 with Retry-After'
  );

  const ragClient404 = new ExternalRagClient({
    baseUrl: 'https://rag.example.test',
    fetchImpl: async () => new Response('Not Found', { status: 404 }),
  });
  let rag404Err: any = null;
  try {
    await ragClient404.query({ question: 'What is phishing?', accessToken: 'valid-jwt' });
  } catch (e) {
    rag404Err = e;
  }
  assert(
    rag404Err?.status === 404 && rag404Err?.code === 'RAG_RESOURCE_NOT_FOUND' && rag404Err?.retryable === false,
    'ExternalRagClient classifies HTTP 404 as non-retryable 404 RAG_RESOURCE_NOT_FOUND'
  );

  const ragClientQuota = new ExternalRagClient({
    baseUrl: 'https://rag.example.test',
    fetchImpl: async () =>
      new Response('Daily quota exhausted: billing limit reached', { status: 429 }),
  });
  let ragQuotaErr: any = null;
  try {
    await ragClientQuota.query({ question: 'What is phishing?', accessToken: 'valid-jwt' });
  } catch (e) {
    ragQuotaErr = e;
  }
  assert(
    ragQuotaErr?.status === 429 &&
      ragQuotaErr?.code === 'QUOTA_EXHAUSTED' &&
      ragQuotaErr?.retryable === false,
    'ExternalRagClient classifies 429 quota exhaustion as non-retryable QUOTA_EXHAUSTED'
  );

  // ---------------------------------------------------------------------------
  // Group 3: Router Single-Layer Retry, Recovery, Retry-After & Diagnostics Privacy
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3: Router Bounded Retry, Recovery & Privacy-Safe Diagnostics --');

  const sleepLog: number[] = [];
  const diagnostics: CopilotDiagnosticRecord[] = [];
  let virtualNow = Date.UTC(2026, 11, 4, 15, 0, 0);
  let geminiAttempts = 0;
  let geminiBehavior: (attempt: number) => Promise<string> = async () => 'OK';
  let ragAttempts = 0;
  let ragFetchResponder: (attempt: number) => Promise<Response> = async () =>
    new Response(
      JSON.stringify({
        answer: 'Phishing uses deceptive messages to steal credentials.',
        sources: [{ source: 'phishing-guide.pdf', page: 2 }],
        retrieved_chunks: 1,
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );

  const testRagClient = new ExternalRagClient({
    baseUrl: 'https://rag-resilience.test',
    fetchImpl: async () => {
      ragAttempts += 1;
      return ragFetchResponder(ragAttempts);
    },
  });

  const testGeminiService = new GeminiCopilotService({}, async () => {
    geminiAttempts += 1;
    return geminiBehavior(geminiAttempts);
  });

  const router = createCopilotRouter({
    geminiService: testGeminiService,
    ragClient: testRagClient,
    tokenVerifier: mockTokenVerifier,
    usageController: new InMemoryUsageController({
      maxConcurrentRequests: 5,
      maxConcurrentPerUser: 2,
      maxRequestsPerMinutePerUser: 100,
    }),
    repositoryBundle: testRepos,
    resilienceConfig: {
      retryPolicy: {
        maxRetries: 2,
        baseDelayMs: 400,
        maxDelayMs: 3000,
        maxTotalRetryDurationMs: 6000,
      },
      circuitBreaker: {
        failureThreshold: 3,
        cooldownMs: 30_000,
      },
      sleepFn: async (ms: number) => {
        sleepLog.push(ms);
        virtualNow += ms;
      },
      nowFn: () => virtualNow,
      randomFn: () => 0.5,
      diagnosticLogger: (rec) => diagnostics.push(rec),
    },
  });

  await withRouterServer(router, async (baseUrl) => {
    // 3a. 429 with Retry-After seconds within budget -> retries and recovers
    sleepLog.length = 0;
    diagnostics.length = 0;
    ragAttempts = 0;
    ragFetchResponder = async (attempt) => {
      if (attempt === 1) {
        return new Response('Rate limited', { status: 429, headers: { 'Retry-After': '2' } });
      }
      return new Response(
        JSON.stringify({
          answer: 'Phishing targets credentials via deceptive lures.',
          sources: [{ source: 'phishing-handbook.pdf', page: 1 }],
          retrieved_chunks: 1,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const res429Recover = await postChat(
      baseUrl,
      'jwt-soc-analyst',
      { prompt: 'What is phishing?' },
      { 'X-Request-Id': 'req_test_429_recover' }
    );
    assert(
      res429Recover.status === 200 &&
        ragAttempts === 2 &&
        sleepLog.length === 1 &&
        sleepLog[0] === 2000 &&
        res429Recover.headers.get('X-Request-Id') === 'req_test_429_recover' &&
        res429Recover.body.requestId === 'req_test_429_recover' &&
        diagnostics[0]?.retryCount === 1 &&
        diagnostics[0]?.outcome === 'success',
      'RAG 429 with Retry-After=2s waits 2000ms, retries once, and recovers cleanly with correlation ID'
    );

    // 3b. 429 with HTTP-date Retry-After within budget -> recovers cleanly
    sleepLog.length = 0;
    ragAttempts = 0;
    const httpDateIn3s = new Date(Date.now() + 3000).toUTCString();
    ragFetchResponder = async (attempt) => {
      if (attempt === 1) {
        return new Response('Rate limited', {
          status: 429,
          headers: { 'Retry-After': httpDateIn3s },
        });
      }
      return new Response(
        JSON.stringify({
          answer: 'Cybersecurity protects systems and data.',
          sources: [{ source: 'cyber-basics.pdf', page: 4 }],
          retrieved_chunks: 1,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };
    const resHttpDate = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'What is cybersecurity?',
    });
    assert(
      resHttpDate.status === 200 && ragAttempts === 2 && sleepLog.length === 1 && sleepLog[0] <= 4000,
      'RAG 429 with HTTP-date Retry-After within budget retries and recovers'
    );

    // 3c. 429 with Retry-After exceeding budget -> fails fast (0 retries) and preserves Retry-After
    sleepLog.length = 0;
    ragAttempts = 0;
    ragFetchResponder = async () =>
      new Response('Too many requests', { status: 429, headers: { 'Retry-After': '45' } });
    const resOverBudget = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Explain phishing indicators in enterprise email.',
    });
    assert(
      resOverBudget.status === 429 &&
        resOverBudget.body.code === 'RATE_LIMIT_EXCEEDED' &&
        resOverBudget.body.errorCategory === 'rate_limit' &&
        resOverBudget.headers.get('Retry-After') === '45' &&
        resOverBudget.body.retryAfterSeconds === 45 &&
        ragAttempts === 1 &&
        sleepLog.length === 0,
      'RAG 429 with Retry-After=45s (>6s budget) fails fast with 0 retries and propagates Retry-After'
    );

    // 3d. 429 without Retry-After -> exponential backoff with jitter & recovery on 3rd attempt
    sleepLog.length = 0;
    geminiAttempts = 0;
    geminiBehavior = async (attempt) => {
      if (attempt <= 2) {
        throw Object.assign(new Error('429 RESOURCE_EXHAUSTED: per minute rate limit'), { status: 429 });
      }
      return 'Alert ALT-2026-1046 recovered cleanly after transient throttling.';
    };
    const resBackoffRecover = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      resBackoffRecover.status === 200 &&
        geminiAttempts === 3 &&
        sleepLog.length === 2 &&
        sleepLog[0] === 300 &&
        sleepLog[1] === 600,
      `Gemini 429 without Retry-After uses bounded exponential backoff with jitter (${sleepLog.join(',')}) and recovers`
    );

    // 3e. Quota/billing exhaustion (429 QUOTA_EXHAUSTED) -> 0 retries, does NOT trip circuit breaker
    sleepLog.length = 0;
    geminiAttempts = 0;
    geminiBehavior = async () => {
      throw Object.assign(
        new Error('429 RESOURCE_EXHAUSTED: You exceeded your current quota, check your billing plan'),
        { status: 429 }
      );
    };
    const resQuota = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      resQuota.status === 429 &&
        resQuota.body.code === 'QUOTA_EXHAUSTED' &&
        resQuota.body.errorCategory === 'quota_exhausted' &&
        geminiAttempts === 1 &&
        sleepLog.length === 0,
      'Gemini 429 quota/billing exhaustion is NOT retried and returns QUOTA_EXHAUSTED'
    );

    // 3f. Provider-specific 403 throttling -> classified as 429 & retried to recovery
    sleepLog.length = 0;
    geminiAttempts = 0;
    geminiBehavior = async (attempt) => {
      if (attempt === 1) {
        throw Object.assign(new Error('403 Forbidden: rateLimitExceeded'), {
          status: 403,
          headers: { 'Retry-After': '1' },
        });
      }
      return 'Recovered after provider-specific 403 rateLimitExceeded.';
    };
    const res403Throttle = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      res403Throttle.status === 200 && geminiAttempts === 2 && sleepLog[0] === 1000,
      'Provider-specific 403 throttling is treated as retryable 429 and recovers'
    );

    // 3g. Genuine 401, genuine 403, and 404 -> strictly 0 retries and never trip circuit breaker
    for (const nonRetryCase of [
      {
        label: 'Gemini 401',
        err: Object.assign(new Error('401 UNAUTHENTICATED'), { status: 401 }),
        expectedStatus: 401,
        expectedCode: 'GEMINI_AUTH_FAILED',
        expectedCategory: 'authentication',
      },
      {
        label: 'Gemini genuine 403',
        err: Object.assign(new Error('403 PERMISSION_DENIED'), { status: 403 }),
        expectedStatus: 403,
        expectedCode: 'GEMINI_PERMISSION_DENIED',
        expectedCategory: 'authorization',
      },
      {
        label: 'Gemini 404',
        err: Object.assign(new Error('404 NOT_FOUND'), { status: 404 }),
        expectedStatus: 404,
        expectedCode: 'MODEL_NOT_FOUND',
        expectedCategory: 'not_found',
      },
    ]) {
      geminiAttempts = 0;
      sleepLog.length = 0;
      geminiBehavior = async () => {
        throw nonRetryCase.err;
      };
      const resNonRetry = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'Triage ALT-2026-1046',
        contextType: 'alert_triage',
        entityId: 'ALT-2026-1046',
      });
      assert(
        resNonRetry.status === nonRetryCase.expectedStatus &&
          resNonRetry.body.code === nonRetryCase.expectedCode &&
          resNonRetry.body.errorCategory === nonRetryCase.expectedCategory &&
          geminiAttempts === 1 &&
          sleepLog.length === 0,
        `${nonRetryCase.label} performs strictly 0 retries and returns ${nonRetryCase.expectedStatus} ${nonRetryCase.expectedCode}`
      );
    }

    // 3h. 502, 503, 504 & transient network error recovery
    for (const transientCase of [
      {
        label: '502 Bad Gateway',
        err: Object.assign(new Error('502 Bad Gateway'), { status: 502 }),
      },
      {
        label: '503 Service Unavailable',
        err: Object.assign(new Error('503 UNAVAILABLE: high demand'), { status: 503 }),
      },
      {
        label: '504 Gateway Timeout',
        err: Object.assign(new Error('504 DEADLINE_EXCEEDED'), { status: 504 }),
      },
      {
        label: 'Transient network failure (ECONNRESET)',
        err: Object.assign(new Error('fetch failed'), { code: 'ECONNRESET' }),
      },
    ]) {
      geminiAttempts = 0;
      geminiBehavior = async (attempt) => {
        if (attempt === 1) throw transientCase.err;
        return `Recovered cleanly after ${transientCase.label}`;
      };
      const resRecover = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'Triage ALT-2026-1046',
        contextType: 'alert_triage',
        entityId: 'ALT-2026-1046',
      });
      assert(
        resRecover.status === 200 && geminiAttempts === 2,
        `Gemini recovers after transient ${transientCase.label} on retry`
      );
    }

    // 3i. Privacy-safe diagnostic verification (zero prompt, JWT, key, or raw body leakage)
    diagnostics.length = 0;
    const secretPrompt = 'Triage ALT-2026-1046 SECRET_PROMPT_CANARY_9911';
    geminiBehavior = async () => 'Advisory complete for ALT-2026-1046.';
    await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: secretPrompt,
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    const diagJson = JSON.stringify(diagnostics);
    assert(
      diagnostics.length === 1 &&
        !diagJson.includes('SECRET_PROMPT_CANARY_9911') &&
        !diagJson.includes('jwt-soc-analyst') &&
        !diagJson.includes('Advisory complete') &&
        typeof diagnostics[0].requestId === 'string' &&
        diagnostics[0].provider === 'gemini' &&
        typeof diagnostics[0].latencyMs === 'number',
      'Structured diagnostic logs record requestId/provider/status/latency/retryCount/circuitState with zero prompt/token/body leakage'
    );

    // -------------------------------------------------------------------------
    // Group 4: Circuit Breaker Open -> Cooldown -> Half-Open -> Recovery + Provider Isolation
    // -------------------------------------------------------------------------
    console.log('\n-- Group 4: Circuit Breaker Lifecycle & Provider Isolation --');

    // Reset RAG breaker by succeeding once first
    ragFetchResponder = async () =>
      new Response(
        JSON.stringify({
          answer: 'Phishing is social engineering.',
          sources: [{ source: 'guide.pdf', page: 1 }],
          retrieved_chunks: 1,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    await postChat(baseUrl, 'jwt-soc-analyst', { prompt: 'What is phishing?' });

    // Trigger 3 consecutive exhausted transient failures on RAG (threshold=3)
    ragFetchResponder = async () => new Response('Upstream overloaded', { status: 503 });
    for (let i = 1; i <= 3; i++) {
      const r = await postChat(baseUrl, 'jwt-soc-analyst', { prompt: 'What is phishing?' });
      assert(r.status === 503 && r.body.code === 'RAG_UNAVAILABLE', `RAG transient failure ${i}/3 returns 503 RAG_UNAVAILABLE`);
    }

    // 4th RAG call must be short-circuited by open breaker with ZERO upstream RAG attempts AND zero Gemini fallback!
    const ragAttemptsBeforeOpen = ragAttempts;
    const geminiAttemptsBeforeOpen = geminiAttempts;
    const resCircuitOpen = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'What is phishing?',
    });
    assert(
      resCircuitOpen.status === 503 &&
        resCircuitOpen.body.code === 'CIRCUIT_OPEN' &&
        resCircuitOpen.body.errorCategory === 'service_unavailable' &&
        Number(resCircuitOpen.headers.get('Retry-After')) > 0 &&
        ragAttempts === ragAttemptsBeforeOpen &&
        geminiAttempts === geminiAttemptsBeforeOpen,
      'Open RAG circuit breaker returns 503 CIRCUIT_OPEN with Retry-After, 0 upstream calls, and 0 Gemini fallback'
    );

    // Verify independent provider isolation: Gemini operational queries still succeed while RAG breaker is OPEN!
    geminiBehavior = async () => 'Operational alert triage still healthy while RAG breaker is open.';
    const resGeminiIsolated = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      resGeminiIsolated.status === 200,
      'Per-provider breaker isolation: open RAG breaker does NOT block Gemini operational queries'
    );

    // Advance virtual clock past 30s cooldown -> half_open probe succeeds -> breaker closes
    virtualNow += 31_000;
    ragFetchResponder = async () =>
      new Response(
        JSON.stringify({
          answer: 'Phishing recovered after cooldown.',
          sources: [{ source: 'recovery.pdf', page: 3 }],
          retrieved_chunks: 1,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    const resHalfOpenRecover = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'What is phishing?',
    });
    assert(
      resHalfOpenRecover.status === 200 && resHalfOpenRecover.body.model === 'kryptrion-rag',
      'RAG circuit breaker transitions open -> half_open after cooldown and closes on successful probe'
    );

    // -------------------------------------------------------------------------
    // Group 5: No Cross-Role Access Caused by Retry or Fallback
    // -------------------------------------------------------------------------
    console.log('\n-- Group 5: Zero Cross-Role Bypass Under Retry & Fallback --');

    const gemBeforeAdmin = geminiAttempts;
    const ragBeforeAdmin = ragAttempts;
    const resAdminDenied = await postChat(baseUrl, 'jwt-super-admin', {
      prompt: 'Triage ALT-2026-1046',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      resAdminDenied.status === 403 &&
        resAdminDenied.body.code === 'ACCESS_DENIED' &&
        resAdminDenied.body.errorCategory === 'authorization' &&
        geminiAttempts === gemBeforeAdmin &&
        ragAttempts === ragBeforeAdmin,
      'Super Admin operational alert query returns 403 ACCESS_DENIED with 0 model/RAG retries and no fallback'
    );

    const gemBeforeItOps = geminiAttempts;
    const resItOpsDenied = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Explain ALT-2026-1049',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1049',
    });
    assert(
      resItOpsDenied.status === 403 &&
        resItOpsDenied.body.code === 'ACCESS_DENIED' &&
        geminiAttempts === gemBeforeItOps,
      'IT Operations unassigned alert query returns 403 ACCESS_DENIED with 0 model calls or retries'
    );
  });

  // ---------------------------------------------------------------------------
  // Group 6: Concurrent Requests, Per-User Cap, Global Cap & Duplicate Submissions
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 6: Concurrency Caps & Duplicate In-Flight Submission Protection --');

  let releaseInFlight!: () => void;
  const inFlightGate = new Promise<void>((resolve) => {
    releaseInFlight = resolve;
  });

  const concurrencyRouter = createCopilotRouter({
    geminiService: new GeminiCopilotService({}, async () => {
      await inFlightGate;
      return 'Completed after concurrent gate release.';
    }),
    ragClient: {
      isConfigured: () => false,
      getBaseUrl: () => undefined,
      getEndpointUrl: () => undefined,
      getModelName: () => 'kryptrion-rag',
      query: async () => {
        throw new Error('RAG not expected');
      },
    } as IRagClient,
    tokenVerifier: mockTokenVerifier,
    usageController: new InMemoryUsageController({
      maxConcurrentRequests: 3,
      maxConcurrentPerUser: 2,
      maxRequestsPerMinutePerUser: 50,
    }),
    repositoryBundle: testRepos,
  });

  await withRouterServer(concurrencyRouter, async (baseUrl) => {
    // Start request 1 (held open by inFlightGate)
    const req1Promise = postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046 first request',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });

    // Give server a tick to enter inFlightGate
    await new Promise((r) => setTimeout(r, 40));

    // Duplicate identical submission while req1 is in-flight -> 429 DUPLICATE_REQUEST_IN_FLIGHT
    const dupRes = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046 first request',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      dupRes.status === 429 &&
        dupRes.body.code === 'DUPLICATE_REQUEST_IN_FLIGHT' &&
        Number(dupRes.headers.get('Retry-After')) > 0,
      'Duplicate simultaneous submission from same user returns 429 DUPLICATE_REQUEST_IN_FLIGHT'
    );

    // Second distinct concurrent request for same user is allowed (per-user cap = 2)
    const req2Promise = postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046 second distinct request',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    await new Promise((r) => setTimeout(r, 40));

    // Third simultaneous request for same user hits per-user concurrency cap (2)
    const userCapRes = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046 third distinct request',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      userCapRes.status === 429 && userCapRes.body.code === 'USER_CONCURRENCY_LIMIT_REACHED',
      'Per-user concurrency cap (2) blocks 3rd concurrent request with 429 USER_CONCURRENCY_LIMIT_REACHED'
    );

    // Different user takes the 3rd global concurrency slot (global max = 3)
    const req3OtherUserPromise = postChat(baseUrl, 'jwt-soc-analyst-2', {
      prompt: 'Triage ALT-2026-1046 from second analyst',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    await new Promise((r) => setTimeout(r, 40));

    // 4th global concurrent request hits global concurrency cap -> 503 CONCURRENCY_LIMIT_REACHED
    const globalCapRes = await postChat(baseUrl, 'jwt-soc-analyst-2', {
      prompt: 'Triage ALT-2026-1046 fourth global request',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      globalCapRes.status === 503 && globalCapRes.body.code === 'CONCURRENCY_LIMIT_REACHED',
      'Global concurrency cap (3) rejects 4th simultaneous call with 503 CONCURRENCY_LIMIT_REACHED'
    );

    // Release gate -> all 3 active requests complete cleanly
    releaseInFlight();
    const [r1, r2, r3] = await Promise.all([req1Promise, req2Promise, req3OtherUserPromise]);
    assert(
      r1.status === 200 && r2.status === 200 && r3.status === 200,
      'All permitted concurrent requests complete cleanly without leaking slots'
    );

    // Sequential identical submission after completion succeeds cleanly
    const seqRes = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046 first request',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      seqRes.status === 200,
      'Sequential identical prompt succeeds after prior in-flight request completes'
    );
  });

  // ---------------------------------------------------------------------------
  // Group 7: Client Service HTTP-Date Retry-After, X-Request-Id & Zero Client Retries
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 7: Client Service Error Propagation & Zero Client Retries --');

  const origXhr = (globalThis as any).XMLHttpRequest;
  let clientXhrAttempts = 0;

  class MockResilienceXhr {
    public status = 429;
    public responseText = '';
    public timeout = 0;
    public onload: (() => void) | null = null;
    public onerror: (() => void) | null = null;
    public ontimeout: (() => void) | null = null;
    public onabort: (() => void) | null = null;
    private headers: Record<string, string> = {};

    open() {}
    setRequestHeader() {}
    abort() {
      this.onabort?.();
    }
    getResponseHeader(name: string): string | null {
      return this.headers[name.toLowerCase()] ?? null;
    }
    send() {
      clientXhrAttempts += 1;
      const retryDate = new Date(Date.now() + 25_000).toUTCString();
      this.headers = {
        'content-type': 'application/json',
        'retry-after': retryDate,
        'x-request-id': 'req_client_httpdate_01',
      };
      this.status = 429;
      this.responseText = JSON.stringify({
        error: 'Temporarily rate limited.',
        code: 'RATE_LIMIT_EXCEEDED',
        errorCategory: 'rate_limit',
        requestId: 'req_client_httpdate_01',
      });
      queueMicrotask(() => this.onload?.());
    }
  }

  (globalThis as any).XMLHttpRequest = MockResilienceXhr;
  try {
    let clientErr: any = null;
    try {
      await sendCopilotMessage({ prompt: 'What is phishing?', contextType: 'general_soc' }, 'tok');
    } catch (e) {
      clientErr = e;
    }
    assert(
      clientErr instanceof CopilotClientError &&
        clientXhrAttempts === 1 &&
        clientErr.status === 429 &&
        clientErr.code === 'RATE_LIMIT_EXCEEDED' &&
        clientErr.errorCategory === 'rate_limit' &&
        clientErr.requestId === 'req_client_httpdate_01' &&
        typeof clientErr.retryAfterSeconds === 'number' &&
        clientErr.retryAfterSeconds >= 20 &&
        clientErr.retryAfterSeconds <= 26,
      `Client parses HTTP-date Retry-After (${clientErr?.retryAfterSeconds}s), preserves errorCategory & requestId, and performs 0 client retries`
    );
  } finally {
    (globalThis as any).XMLHttpRequest = origXhr;
  }

  // ---------------------------------------------------------------------------
  // Group 8: Client-Disconnect Cancellation, Error Log Sanitization & Security Headers
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 8: Client-Disconnect Cancellation, Error Log Sanitization & Security Headers --');

  const disconnectDiagnostics: CopilotDiagnosticRecord[] = [];
  let geminiSignalAborted = false;
  let geminiDisconnectAttempts = 0;
  let ragSignalAborted = false;
  let ragDisconnectAttempts = 0;
  let forceInternalError = false;

  const disconnectUsage = new InMemoryUsageController({
    maxConcurrentRequests: 1,
    maxConcurrentPerUser: 1,
    maxRequestsPerMinutePerUser: 50,
  });

  const disconnectRouter = createCopilotRouter({
    geminiService: new GeminiCopilotService({}, async (_sys, _content, signal) => {
      geminiDisconnectAttempts += 1;
      if (forceInternalError) {
        throw new Error(
          'Unexpected failure for analyst@kryptrion.io with key=SECRET123456 and Bearer tok_abc123'
        );
      }
      if (geminiDisconnectAttempts === 1) {
        return await new Promise<string>((resolve, reject) => {
          const timer = setTimeout(() => resolve('Too late'), 5000);
          signal?.addEventListener(
            'abort',
            () => {
              clearTimeout(timer);
              geminiSignalAborted = true;
              reject(new Error('Aborted by caller disconnect'));
            },
            { once: true }
          );
        });
      }
      return 'Recovered cleanly after previous client disconnect.';
    }),
    ragClient: {
      isConfigured: () => true,
      getBaseUrl: () => 'https://rag.test.internal',
      getEndpointUrl: () => 'https://rag.test.internal/api/v1/chat',
      getModelName: () => 'kryptrion-rag',
      query: async (params) => {
        ragDisconnectAttempts += 1;
        return await new Promise((resolve, reject) => {
          const timer = setTimeout(
            () =>
              resolve({
                answer: 'Phishing is social engineering.',
                sources: [{ source: 'sec.pdf', page: 1 }],
                retrieved_chunks: 1,
              }),
            5000
          );
          params.signal?.addEventListener(
            'abort',
            () => {
              clearTimeout(timer);
              ragSignalAborted = true;
              reject(new Error('RAG aborted by caller disconnect'));
            },
            { once: true }
          );
        });
      },
    } as IRagClient,
    tokenVerifier: mockTokenVerifier,
    usageController: disconnectUsage,
    repositoryBundle: testRepos,
    resilienceConfig: {
      circuitBreaker: { failureThreshold: 1, cooldownMs: 30_000 },
      diagnosticLogger: (rec) => disconnectDiagnostics.push(rec),
      sleepFn: async () => {},
    },
  });

  await withRouterServer(disconnectRouter, async (baseUrl) => {
    // 8a. Abort an in-flight Gemini request mid-flight via client disconnect
    const gemAbort = new AbortController();
    const gemPromise = fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-soc-analyst',
      },
      body: JSON.stringify({
        prompt: 'Triage ALT-2026-1046 disconnect check',
        contextType: 'alert_triage',
        entityId: 'ALT-2026-1046',
      }),
      signal: gemAbort.signal,
    }).catch(() => null);

    await new Promise((r) => setTimeout(r, 40));
    gemAbort.abort();
    await gemPromise;
    await new Promise((r) => setTimeout(r, 60));

    assert(
      geminiSignalAborted && geminiDisconnectAttempts === 1,
      'Premature client disconnect aborts in-flight Gemini call with 0 retries'
    );
    assert(
      disconnectUsage.getMetrics().activeRequests === 0,
      'Concurrency slot is released cleanly after client disconnect'
    );

    const disconnectDiag = disconnectDiagnostics.find((d) => d.code === 'CLIENT_DISCONNECTED');
    assert(
      Boolean(disconnectDiag && disconnectDiag.status === 499 && disconnectDiag.provider === 'gemini'),
      'Client disconnect emits privacy-safe CLIENT_DISCONNECTED (499) diagnostic'
    );

    // 8b. Even with failureThreshold=1, identical retry succeeds immediately (no breaker trip, no leaked dedupe lock)
    const afterDisconnectRes = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Triage ALT-2026-1046 disconnect check',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
    });
    assert(
      afterDisconnectRes.status === 200,
      'After client disconnect, identical prompt succeeds immediately without circuit trip or leaked dedupe lock'
    );

    // 8c. Abort an in-flight RAG request mid-flight via client disconnect
    const ragAbort = new AbortController();
    const ragPromise = fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-soc-analyst',
      },
      body: JSON.stringify({
        prompt: 'What is phishing?',
        contextType: 'general_soc',
      }),
      signal: ragAbort.signal,
    }).catch(() => null);

    await new Promise((r) => setTimeout(r, 40));
    ragAbort.abort();
    await ragPromise;
    await new Promise((r) => setTimeout(r, 60));

    assert(
      ragSignalAborted && ragDisconnectAttempts === 1 && disconnectUsage.getMetrics().activeRequests === 0,
      'Premature client disconnect aborts in-flight RAG call with 0 retries and releases concurrency slot'
    );

    // 8d. Catch-all 500 error logging masks emails & secrets and logs requestId + userId (never email)
    forceInternalError = true;
    const capturedErrorLogs: string[] = [];
    const origConsoleError = console.error;
    console.error = (...args: unknown[]) => {
      capturedErrorLogs.push(args.map((a) => String(a)).join(' '));
    };
    let errRes!: { status: number; body: any; headers: Headers };
    try {
      errRes = await postChat(
        baseUrl,
        'jwt-soc-analyst',
        {
          prompt: 'Triage ALT-2026-1046 internal error log check',
          contextType: 'alert_triage',
          entityId: 'ALT-2026-1046',
        },
        { 'X-Request-Id': 'req_log_sanitize_01' }
      );
    } finally {
      console.error = origConsoleError;
      forceInternalError = false;
    }
    const joinedLogs = capturedErrorLogs.join('\n');
    assert(
      errRes.status === 500 &&
        joinedLogs.includes('req_log_sanitize_01') &&
        joinedLogs.includes(`userId=${TEST_PROFILES['jwt-soc-analyst'].id}`) &&
        !joinedLogs.includes(TEST_PROFILES['jwt-soc-analyst'].email) &&
        !joinedLogs.includes('analyst@kryptrion.io') &&
        !joinedLogs.includes('SECRET123456') &&
        !joinedLogs.includes('tok_abc123'),
      'Copilot 500 error logs include requestId and internal userId while masking emails, API keys, and tokens'
    );
  });

  // 8e. Baseline HTTP security headers in server.ts (safe for SPA and iframe preview)
  {
    const prevNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'test';
    try {
      const { createServer } = await import('../../server');
      const instance = await createServer({
        copilotOptions: {
          tokenVerifier: mockTokenVerifier,
          repositoryBundle: testRepos,
        },
      });
      await new Promise<void>((resolve) => instance.httpServer.listen(0, '127.0.0.1', resolve));
      try {
        const addr = instance.httpServer.address() as { port: number };
        const healthRes = await fetch(`http://127.0.0.1:${addr.port}/healthz`);
        assert(
          healthRes.status === 200 &&
            healthRes.headers.get('x-content-type-options') === 'nosniff' &&
            healthRes.headers.get('referrer-policy') === 'strict-origin-when-cross-origin' &&
            Boolean(healthRes.headers.get('permissions-policy')) &&
            !healthRes.headers.get('x-powered-by') &&
            !healthRes.headers.get('x-frame-options'),
          'Express server emits safe baseline security headers without X-Powered-By or iframe-breaking X-Frame-Options'
        );
      } finally {
        await instance.close();
      }
    } finally {
      process.env.NODE_ENV = prevNodeEnv;
    }
  }

  console.log('\n========================================================');
  console.log(`COPILOT RESILIENCE TEST RESULTS: ${passed} passed, ${failed} failed`);
  console.log('========================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

runResilienceTests().catch((err) => {
  console.error('Fatal error in copilotResilienceTest:', err);
  process.exit(1);
});
