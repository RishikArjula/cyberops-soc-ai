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
import {
  DEFAULT_RAG_TIMEOUT_MS,
  DEFAULT_RAG_WARMUP_BUDGET_MS,
  ExternalRagClient,
  IRagClient,
  RagTimeoutError,
  RagWarmingUpError,
  isValidReadinessPayload,
} from '../server/ai/ragClient';
import { shouldCheckRagWarmupOnClient } from '../hooks/useCopilot';
import { InMemoryUsageController } from '../server/ai/copilotUsageControl';
import {
  ClientDisconnectedError,
  CopilotDiagnosticRecord,
  DEFAULT_RETRY_POLICY,
  ProviderCircuitBreaker,
  computeRetryDelayMs,
  emitCopilotDiagnostic,
  executeWithResilience,
  isProviderThrottling403,
  isQuotaExhaustionText,
  parseRetryAfterHeader,
  resolveCopilotDiagnosticSeverity,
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

const VALID_PYTHON_READY_BODY = JSON.stringify({
  status: 'ready',
  application: 'KRYPTRION Role-Based RAG API',
  checks: {
    auth_config: 'ok',
    llm_config: 'ok',
    jwks: 'ok',
    database: 'ok',
    embedding: 'ok',
  },
  knowledge_base: 'ready',
});

function createValidReadyResponse(): Response {
  return new Response(VALID_PYTHON_READY_BODY, {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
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
  'jwt-sec-eng': {
    id: 'usr-resilience-seceng',
    name: 'Samira Patel',
    email: 'samira@kryptrion.test',
    role: 'security_engineer',
    callsign: 'WARDEN-1',
    title: 'Security Engineer',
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
    fetchImpl: async (url) => {
      if (String(url).endsWith('/health/ready')) {
        return createValidReadyResponse();
      }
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

  // -------------------------------------------------------------------------
  // Group 9: Render Cold-Start Readiness (/health/ready), Non-Retryable 504,
  //          Single-Flight Coalescing, Cancellation & Wall-Clock Retry Budget
  // -------------------------------------------------------------------------
  console.log('\n-- Group 9: Render Cold-Start Readiness & Non-Retryable RAG 504 --');

  // 9a. Default timeout separation check (90s cold-start warmup vs 28s chat timeout)
  assert(
    DEFAULT_RAG_WARMUP_BUDGET_MS === 90_000 && DEFAULT_RAG_TIMEOUT_MS === 28_000,
    'Cold-start warmup budget (90s) and chat timeout (28s) remain strictly separate'
  );

  // 9b. executeWithResilience accounts for actual request execution time (not only backoff delays)
  {
    let fakeNow = 1_000_000;
    let opCalls = 0;
    const sleepDurations: number[] = [];
    const breaker = new ProviderCircuitBreaker({ failureThreshold: 5 }, () => fakeNow);
    let caughtSlow503 = false;
    try {
      await executeWithResilience({
        provider: 'rag',
        circuitBreaker: breaker,
        retryPolicy: {
          maxRetries: 2,
          baseDelayMs: 400,
          maxDelayMs: 3000,
          maxTotalRetryDurationMs: 6000,
        },
        operation: async () => {
          opCalls += 1;
          // Simulate a slow upstream attempt that takes 6,100ms before failing with 503
          fakeNow += 6_100;
          throw new Error('503 temporary overload');
        },
        classifyError: () => ({
          status: 503,
          code: 'RAG_UNAVAILABLE',
          errorCategory: 'service_unavailable',
          message: 'Unavailable',
          retryable: true,
          countsTowardCircuitBreaker: true,
        }),
        sleepFn: async (ms) => {
          sleepDurations.push(ms);
          fakeNow += ms;
        },
        nowFn: () => fakeNow,
        randomFn: () => 0.5,
      });
    } catch {
      caughtSlow503 = true;
    }
    assert(
      caughtSlow503 && opCalls === 1 && sleepDurations.length === 0,
      'executeWithResilience accounts for actual execution time and stops retrying once 6s budget is consumed'
    );
  }

  // 9c. Warm backend: /health/ready succeeds immediately -> 0 sleep, NO JWT forwarded to /health/ready,
  //     POST /api/v1/chat sent exactly once with caller JWT
  {
    let readyCalls = 0;
    let chatCalls = 0;
    let readyHadAuthHeader = false;
    let chatAuthHeader = '';
    const warmSleeps: number[] = [];

    const warmRagClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      warmupBudgetMs: 90_000,
      readyPollIntervalMs: 1_000,
      sleepFn: async (ms) => {
        warmSleeps.push(ms);
      },
      fetchImpl: async (url, init) => {
        const urlStr = String(url);
        const headers = new Headers(init?.headers);
        if (urlStr.endsWith('/health/ready')) {
          readyCalls += 1;
          if (headers.has('Authorization')) {
            readyHadAuthHeader = true;
          }
          return createValidReadyResponse();
        }
        chatCalls += 1;
        chatAuthHeader = headers.get('Authorization') || '';
        return new Response(
          JSON.stringify({
            answer: 'Phishing is social engineering designed to steal credentials.',
            sources: [{ source: 'phishing-defense.pdf', page: 2 }],
            retrieved_chunks: 1,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
    });

    const warmRouter = createCopilotRouter({
      geminiService: new GeminiCopilotService({}, async () => 'Gemini operational reply'),
      ragClient: warmRagClient,
      tokenVerifier: mockTokenVerifier,
      usageController: new InMemoryUsageController({ maxConcurrentRequests: 5, maxRequestsPerMinutePerUser: 50 }),
      repositoryBundle: testRepos,
    });

    await withRouterServer(warmRouter, async (warmBaseUrl) => {
      const res = await postChat(warmBaseUrl, 'jwt-soc-analyst', { prompt: 'What is phishing?' });
      assert(
        res.status === 200 &&
          readyCalls === 1 &&
          warmSleeps.length === 0 &&
          !readyHadAuthHeader &&
          chatCalls === 1 &&
          chatAuthHeader === 'Bearer jwt-soc-analyst',
        'Warm backend: GET /health/ready succeeds immediately (0 sleep, no JWT), then sends POST /api/v1/chat once with JWT'
      );

      // Verify hybrid routing: operational query skips /health/ready and /api/v1/chat completely
      const readyBeforeOp = readyCalls;
      const chatBeforeOp = chatCalls;
      const opRes = await postChat(warmBaseUrl, 'jwt-soc-analyst', {
        prompt: 'Triage ALT-2026-1046',
        contextType: 'alert_triage',
        entityId: 'ALT-2026-1046',
      });
      assert(
        opRes.status === 200 && readyCalls === readyBeforeOp && chatCalls === chatBeforeOp,
        'Operational query routes to Gemini without calling RAG /health/ready or /api/v1/chat'
      );

      // Verify /api/copilot/rag-ready auth enforcement & quick response across all 4 roles
      const unauthReady = await fetch(`${warmBaseUrl}/api/copilot/rag-ready`);
      assert(unauthReady.status === 401, 'GET /api/copilot/rag-ready rejects unauthenticated callers with 401');

      for (const token of ['jwt-soc-analyst', 'jwt-sec-eng', 'jwt-it-ops', 'jwt-super-admin']) {
        const r = await fetch(`${warmBaseUrl}/api/copilot/rag-ready`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        const body = await r.json();
        assert(
          r.status === 200 && body.configured === true && body.ready === true,
          `GET /api/copilot/rag-ready returns ready=true for authenticated ${token}`
        );
      }
    });
  }

  // 9d. Cold backend: /health/ready initially returns 502, 503, 504, HTML 200, {ready:false}, and network error,
  //     then returns 200 JSON -> POST /api/v1/chat is called ONLY ONCE after readiness succeeds!
  {
    let coldNow = 2_000_000;
    let readyProbeIndex = 0;
    let chatCallsDuringCold = 0;
    let chatCalledBeforeReady = false;
    let readyAuthLeaked = false;
    let isBackendReady = false;

    const coldRagClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      warmupBudgetMs: 90_000,
      readyPollIntervalMs: 3_000,
      nowFn: () => coldNow,
      sleepFn: async (ms) => {
        coldNow += ms;
      },
      fetchImpl: async (url, init) => {
        const urlStr = String(url);
        const headers = new Headers(init?.headers);
        if (urlStr.endsWith('/health/ready')) {
          if (headers.has('Authorization')) readyAuthLeaked = true;
          readyProbeIndex += 1;
          if (readyProbeIndex === 1) return new Response('Bad Gateway', { status: 502 });
          if (readyProbeIndex === 2) return new Response('Starting up', { status: 503 });
          if (readyProbeIndex === 3) return new Response('Gateway Timeout', { status: 504 });
          if (readyProbeIndex === 4) {
            return new Response('<html><body>Render waking up...</body></html>', {
              status: 200,
              headers: { 'Content-Type': 'text/html' },
            });
          }
          if (readyProbeIndex === 5) {
            return new Response(JSON.stringify({ status: 'not_ready', ready: false }), {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            });
          }
          if (readyProbeIndex === 6) {
            throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
          }
          isBackendReady = true;
          return createValidReadyResponse();
        }
        if (!isBackendReady) chatCalledBeforeReady = true;
        chatCallsDuringCold += 1;
        return new Response(
          JSON.stringify({
            answer: 'MFA adds a second authentication factor beyond passwords.',
            sources: [{ source: 'nist-800-63b.pdf', page: 5 }],
            retrieved_chunks: 1,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
    });

    const coldRouter = createCopilotRouter({
      geminiService: new GeminiCopilotService({}, async () => 'Should not fall back to Gemini'),
      ragClient: coldRagClient,
      tokenVerifier: mockTokenVerifier,
      usageController: new InMemoryUsageController({ maxConcurrentRequests: 5, maxRequestsPerMinutePerUser: 50 }),
      repositoryBundle: testRepos,
    });

    await withRouterServer(coldRouter, async (coldBaseUrl) => {
      const res = await postChat(coldBaseUrl, 'jwt-soc-analyst', {
        prompt: 'What is multi-factor authentication?',
      });
      assert(
        res.status === 200 &&
          readyProbeIndex === 7 &&
          chatCallsDuringCold === 1 &&
          !chatCalledBeforeReady &&
          !readyAuthLeaked &&
          res.body.model === 'kryptrion-rag',
        'Cold backend: polls through 502/503/504/HTML/not_ready/network errors (0 JWT leaked) and sends POST /api/v1/chat once only after ready'
      );
    });
  }

  // 9e. Cold backend readiness budget expires -> HTTP 503 RAG_WARMING_UP, 0 chat POSTs,
  //     0 Gemini fallback, circuit breaker stays closed so user can retry cleanly!
  {
    let budgetNow = 3_000_000;
    let readyCount = 0;
    let chatCount = 0;
    let geminiFallbackCount = 0;
    let serviceNowWarm = false;

    const warmingClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      warmupBudgetMs: 9_000,
      readyPollIntervalMs: 3_000,
      nowFn: () => budgetNow,
      sleepFn: async (ms) => {
        budgetNow += ms;
      },
      fetchImpl: async (url) => {
        if (String(url).endsWith('/health/ready')) {
          readyCount += 1;
          if (!serviceNowWarm) {
            return new Response('Starting', { status: 503 });
          }
          return createValidReadyResponse();
        }
        chatCount += 1;
        return new Response(
          JSON.stringify({
            answer: 'Zero Trust verifies every request explicitly.',
            sources: [{ source: 'nist-800-207.pdf', page: 1 }],
            retrieved_chunks: 1,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
    });

    const warmingRouter = createCopilotRouter({
      geminiService: new GeminiCopilotService({}, async () => {
        geminiFallbackCount += 1;
        return 'Unexpected Gemini fallback';
      }),
      ragClient: warmingClient,
      tokenVerifier: mockTokenVerifier,
      usageController: new InMemoryUsageController({ maxConcurrentRequests: 5, maxRequestsPerMinutePerUser: 50 }),
      repositoryBundle: testRepos,
      resilienceConfig: {
        circuitBreaker: { failureThreshold: 1, cooldownMs: 30_000 },
      },
    });

    await withRouterServer(warmingRouter, async (warmingBaseUrl) => {
      const expiredRes = await postChat(warmingBaseUrl, 'jwt-soc-analyst', {
        prompt: 'What is zero trust architecture?',
      });
      assert(
        expiredRes.status === 503 &&
          expiredRes.body.code === 'RAG_WARMING_UP' &&
          expiredRes.body.errorCategory === 'service_unavailable' &&
          Number(expiredRes.headers.get('Retry-After')) > 0 &&
          readyCount >= 3 &&
          chatCount === 0 &&
          geminiFallbackCount === 0,
        'Warmup budget expiry returns 503 RAG_WARMING_UP with Retry-After, 0 chat POSTs, and 0 Gemini fallback'
      );

      // Verify /api/copilot/rag-ready?wait=1 also returns 503 RAG_WARMING_UP when budget expires
      const waitReadyRes = await fetch(`${warmingBaseUrl}/api/copilot/rag-ready?wait=1`, {
        headers: { Authorization: 'Bearer jwt-soc-analyst' },
      });
      const waitReadyBody = await waitReadyRes.json();
      assert(
        waitReadyRes.status === 503 && waitReadyBody.code === 'RAG_WARMING_UP' && chatCount === 0,
        'GET /api/copilot/rag-ready?wait=1 returns 503 RAG_WARMING_UP on budget expiry with 0 chat POSTs'
      );

      // Verify RAG_WARMING_UP did NOT trip the circuit breaker (threshold=1): immediate retry succeeds once warm!
      serviceNowWarm = true;
      const retryRes = await postChat(warmingBaseUrl, 'jwt-soc-analyst', {
        prompt: 'What is zero trust architecture?',
      });
      assert(
        retryRes.status === 200 && chatCount === 1,
        'RAG_WARMING_UP does not open circuit breaker; immediate retry succeeds once backend is ready'
      );
    });
  }

  // 9f. Chat HTTP 504 / RagTimeoutError -> strictly NON-RETRYABLE (0 duplicate POST /api/v1/chat calls!)
  {
    let chatPostAttempts = 0;
    const timeoutSleeps: number[] = [];

    const timeoutRagClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      fetchImpl: async (url) => {
        if (String(url).endsWith('/health/ready')) {
          return createValidReadyResponse();
        }
        chatPostAttempts += 1;
        return new Response('Gateway Timeout', { status: 504 });
      },
    });

    const timeoutRouter = createCopilotRouter({
      geminiService: new GeminiCopilotService({}, async () => 'Should not run'),
      ragClient: timeoutRagClient,
      tokenVerifier: mockTokenVerifier,
      usageController: new InMemoryUsageController({ maxConcurrentRequests: 5, maxRequestsPerMinutePerUser: 50 }),
      repositoryBundle: testRepos,
      resilienceConfig: {
        retryPolicy: { maxRetries: 2, baseDelayMs: 100, maxDelayMs: 500, maxTotalRetryDurationMs: 6000 },
        sleepFn: async (ms) => {
          timeoutSleeps.push(ms);
        },
      },
    });

    await withRouterServer(timeoutRouter, async (timeoutBaseUrl) => {
      const res504 = await postChat(timeoutBaseUrl, 'jwt-soc-analyst', {
        prompt: 'Explain ransomware containment steps.',
      });
      const ragTimeoutInstance = new RagTimeoutError();
      const ragWarmingInstance = new RagWarmingUpError();
      assert(
        res504.status === 504 &&
          res504.body.code === 'RAG_TIMEOUT' &&
          res504.body.errorCategory === 'timeout' &&
          chatPostAttempts === 1 &&
          timeoutSleeps.length === 0 &&
          ragTimeoutInstance.retryable === false &&
          ragWarmingInstance.retryable === false,
        'Chat HTTP 504 / RagTimeoutError is non-retryable: strictly 1 POST /api/v1/chat (0 duplicate retries)'
      );
    });
  }

  // 9g. Concurrent requests share SINGLE-FLIGHT readiness polling & partial cancellation safety:
  //     - Caller A and Caller B both wait while cold -> shared single-flight poller (not doubled probes!)
  //     - Caller A cancels mid-warmup -> ONLY Caller A rejects with ClientDisconnectedError;
  //       Caller B remains attached and completes once backend becomes ready!
  {
    let probeCount = 0;
    let releaseFirstProbe!: () => void;
    let firstProbeStarted!: () => void;
    const firstProbeReadyPromise = new Promise<void>((r) => {
      firstProbeStarted = r;
    });
    const firstProbeGate = new Promise<void>((r) => {
      releaseFirstProbe = r;
    });

    const sharedClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      warmupBudgetMs: 30_000,
      readyPollIntervalMs: 25,
      fetchImpl: async (url) => {
        if (String(url).endsWith('/health/ready')) {
          probeCount += 1;
          if (probeCount === 1) {
            firstProbeStarted();
            await firstProbeGate;
            return new Response('Starting', { status: 503 });
          }
          return createValidReadyResponse();
        }
        return new Response(
          JSON.stringify({ answer: 'OK', sources: [{ source: 'doc.pdf', page: 1 }], retrieved_chunks: 1 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
    });

    const ctrlA = new AbortController();
    const ctrlB = new AbortController();

    const waitA = sharedClient.ensureReady({ signal: ctrlA.signal });
    await firstProbeReadyPromise;
    // Caller B attaches while probe 1 is already in flight
    const waitB = sharedClient.ensureReady({ signal: ctrlB.signal });

    // Cancel Caller A while Caller B is still waiting
    ctrlA.abort();
    let callerACancelled = false;
    try {
      await waitA;
    } catch (err) {
      callerACancelled = err instanceof ClientDisconnectedError;
    }

    // Release probe 1 -> shared loop runs probe 2 -> Caller B resolves cleanly!
    releaseFirstProbe();
    let callerBSucceeded = false;
    try {
      await waitB;
      callerBSucceeded = true;
    } catch {
      callerBSucceeded = false;
    }

    assert(
      callerACancelled && callerBSucceeded && probeCount === 2,
      'Single-flight readiness coalesces concurrent waiters (probeCount=2, not doubled) and cancelling 1 waiter does not abort remaining waiters'
    );
  }

  // 9h. Cancelling the LAST waiter during readiness polling aborts the shared poller immediately
  //     and releases Express concurrency & in-flight dedupe slots
  {
    let lastWaiterProbeAborted = false;
    let readinessProbeCount = 0;
    let chatPostCountAfterCancel = 0;
    let notifyProbeEntered!: () => void;
    const probeEnteredPromise = new Promise<void>((r) => {
      notifyProbeEntered = r;
    });

    const cancelReadyUsage = new InMemoryUsageController({
      maxConcurrentRequests: 2,
      maxConcurrentPerUser: 2,
      maxRequestsPerMinutePerUser: 50,
    });

    const cancelReadyClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      warmupBudgetMs: 30_000,
      readyPollIntervalMs: 1_000,
      fetchImpl: async (url, init) => {
        if (String(url).endsWith('/health/ready')) {
          readinessProbeCount += 1;
          notifyProbeEntered();
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener(
              'abort',
              () => {
                lastWaiterProbeAborted = true;
                reject(new Error('Readiness probe aborted'));
              },
              { once: true }
            );
          });
        }
        chatPostCountAfterCancel += 1;
        return new Response('Should never be called', { status: 500 });
      },
    });

    const cancelReadyRouter = createCopilotRouter({
      geminiService: new GeminiCopilotService({}, async () => 'Unused'),
      ragClient: cancelReadyClient,
      tokenVerifier: mockTokenVerifier,
      usageController: cancelReadyUsage,
      repositoryBundle: testRepos,
    });

    await withRouterServer(cancelReadyRouter, async (cancelBaseUrl) => {
      const reqAbort = new AbortController();
      const pendingFetch = fetch(`${cancelBaseUrl}/api/copilot/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer jwt-soc-analyst',
        },
        body: JSON.stringify({ prompt: 'What is ransomware?' }),
        signal: reqAbort.signal,
      }).catch(() => null);

      await probeEnteredPromise;
      reqAbort.abort();
      await pendingFetch;
      await new Promise((r) => setTimeout(r, 80));

      assert(
        lastWaiterProbeAborted &&
          readinessProbeCount === 1 &&
          chatPostCountAfterCancel === 0 &&
          cancelReadyUsage.getMetrics().activeRequests === 0,
        'Client disconnect during readiness polling aborts shared probe immediately, sends 0 chat POSTs, and releases all slots'
      );
    });
  }

  // 9i. Strict readiness payload & HTTP status validation (Fix 1)
  {
    assert(
      isValidReadinessPayload(VALID_PYTHON_READY_BODY, 'application/json') === true &&
        isValidReadinessPayload(VALID_PYTHON_READY_BODY, 'application/json; charset=utf-8') === true,
      'Strict readiness validator accepts exact HTTP 200 Python /health/ready schema with application/json'
    );

    const invalidPayloadCases: Array<{ label: string; body: string; contentType: string | null }> = [
      { label: 'empty JSON object {}', body: '{}', contentType: 'application/json' },
      { label: 'arbitrary JSON', body: JSON.stringify({ foo: 'bar' }), contentType: 'application/json' },
      { label: 'malformed JSON', body: '{"status":"ready",', contentType: 'application/json' },
      {
        label: 'missing required check (database)',
        body: JSON.stringify({
          status: 'ready',
          checks: { auth_config: 'ok', llm_config: 'ok', jwks: 'ok', embedding: 'ok' },
          knowledge_base: 'ready',
        }),
        contentType: 'application/json',
      },
      {
        label: 'failed required check (embedding=error)',
        body: JSON.stringify({
          status: 'ready',
          checks: { auth_config: 'ok', llm_config: 'ok', jwks: 'ok', database: 'ok', embedding: 'error' },
          knowledge_base: 'ready',
        }),
        contentType: 'application/json',
      },
      {
        label: 'boolean false check (jwks=false)',
        body: JSON.stringify({
          status: 'ready',
          checks: { auth_config: 'ok', llm_config: 'ok', jwks: false, database: 'ok', embedding: 'ok' },
          knowledge_base: 'ready',
        }),
        contentType: 'application/json',
      },
      {
        label: 'extra unknown failed check',
        body: JSON.stringify({
          status: 'ready',
          checks: { auth_config: 'ok', llm_config: 'ok', jwks: 'ok', database: 'ok', embedding: 'ok', vector_store: 'failed' },
          knowledge_base: 'ready',
        }),
        contentType: 'application/json',
      },
      {
        label: 'unknown status (booting)',
        body: JSON.stringify({
          status: 'booting',
          checks: { auth_config: 'ok', llm_config: 'ok', jwks: 'ok', database: 'ok', embedding: 'ok' },
          knowledge_base: 'ready',
        }),
        contentType: 'application/json',
      },
      {
        label: 'non-ready knowledge_base',
        body: JSON.stringify({
          status: 'ready',
          checks: { auth_config: 'ok', llm_config: 'ok', jwks: 'ok', database: 'ok', embedding: 'ok' },
          knowledge_base: 'loading',
        }),
        contentType: 'application/json',
      },
      {
        label: 'missing Content-Type header',
        body: VALID_PYTHON_READY_BODY,
        contentType: null,
      },
      {
        label: 'invalid Content-Type (text/plain)',
        body: VALID_PYTHON_READY_BODY,
        contentType: 'text/plain',
      },
      {
        label: 'HTML page',
        body: '<html><body>Waking up</body></html>',
        contentType: 'text/html',
      },
    ];

    let allRejected = true;
    for (const c of invalidPayloadCases) {
      if (isValidReadinessPayload(c.body, c.contentType) !== false) {
        allRejected = false;
        console.error(`    Unexpectedly accepted: ${c.label}`);
      }
    }
    assert(
      allRejected,
      'Strict readiness validator rejects {}, arbitrary JSON, malformed JSON, missing/failed/extra-failed checks, unknown status, missing/invalid Content-Type, and HTML'
    );

    // Reject HTTP 201 and HTTP 202 even when body & Content-Type are valid
    for (const non200Status of [201, 202]) {
      const statusClient = new ExternalRagClient({
        baseUrl: 'https://kryptrion-rag-api.onrender.com',
        nodeEnv: 'production',
        fetchImpl: async () =>
          new Response(VALID_PYTHON_READY_BODY, {
            status: non200Status,
            headers: { 'Content-Type': 'application/json' },
          }),
      });
      const accepted = await statusClient.probeReadyOnce();
      assert(
        accepted === false,
        `probeReadyOnce strictly requires HTTP 200 and rejects HTTP ${non200Status}`
      );
    }
  }

  // 9j. Deterministic regression test for single-flight post-abort race (Fix 2):
  //     New Caller B enters ensureReady() synchronously immediately after final Caller A cancels,
  //     BEFORE Caller A's session .finally() microtask runs. Caller B MUST start a fresh session and succeed!
  {
    let raceProbeNum = 0;
    let firstProbeStartedResolve!: () => void;
    const firstProbeStartedPromise = new Promise<void>((r) => {
      firstProbeStartedResolve = r;
    });

    const raceClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      warmupBudgetMs: 10_000,
      readyPollIntervalMs: 20,
      fetchImpl: async (_url, init) => {
        raceProbeNum += 1;
        if (raceProbeNum === 1) {
          firstProbeStartedResolve();
          return new Promise<Response>((_res, rej) => {
            init?.signal?.addEventListener('abort', () => rej(new Error('Probe 1 aborted')), { once: true });
          });
        }
        return createValidReadyResponse();
      },
    });

    const ctrlFirst = new AbortController();
    const ctrlSecond = new AbortController();

    const pFirst = raceClient.ensureReady({ signal: ctrlFirst.signal });
    await firstProbeStartedPromise;

    // Abort final waiter AND immediately (same tick, before any await) start a new caller!
    ctrlFirst.abort();
    const pSecond = raceClient.ensureReady({ signal: ctrlSecond.signal });

    let firstCancelled = false;
    try {
      await pFirst;
    } catch (err) {
      firstCancelled = err instanceof ClientDisconnectedError;
    }

    let secondSucceeded = false;
    try {
      await pSecond;
      secondSucceeded = true;
    } catch {
      secondSucceeded = false;
    }

    assert(
      firstCancelled && secondSucceeded && raceProbeNum === 2,
      'Single-flight post-abort race fixed: new caller arriving synchronously after final waiter cancels starts fresh session and succeeds'
    );
  }

  // 9k. Abortable default polling sleep clears underlying timer immediately without dangling wait (Fix 5)
  {
    let sleepProbeCount = 0;
    let firstReturnedResolve!: () => void;
    const firstReturnedPromise = new Promise<void>((r) => {
      firstReturnedResolve = r;
    });

    // No custom sleepFn -> exercises default setTimeout-based sleepAbortable with 10s interval
    const sleepAbortClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      warmupBudgetMs: 30_000,
      readyPollIntervalMs: 10_000,
      fetchImpl: async () => {
        sleepProbeCount += 1;
        firstReturnedResolve();
        return new Response('Starting', { status: 503 });
      },
    });

    const sleepCtrl = new AbortController();
    const startedAt = Date.now();
    const sleepWait = sleepAbortClient.ensureReady({ signal: sleepCtrl.signal });
    await firstReturnedPromise;
    await new Promise((r) => setTimeout(r, 20));
    sleepCtrl.abort();

    let abortedDuringSleep = false;
    try {
      await sleepWait;
    } catch (err) {
      abortedDuringSleep = err instanceof ClientDisconnectedError;
    }
    const elapsedMs = Date.now() - startedAt;

    assert(
      abortedDuringSleep && sleepProbeCount === 1 && elapsedMs < 500,
      `Aborting during 10s polling sleep rejects immediately (${elapsedMs}ms) with ClientDisconnectedError and clears underlying timer`
    );
  }

  // 9l. Tiny remaining warmup budget does not overshoot probe timeout (Fix 6)
  {
    let tinyNow = 5_000_000;
    let tinyProbeCalls = 0;
    let secondProbeAbortedAtMs = 0;

    const tinyBudgetClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      warmupBudgetMs: 120,
      readyProbeTimeoutMs: 5_000,
      readyPollIntervalMs: 10,
      nowFn: () => tinyNow,
      sleepFn: async (ms) => {
        tinyNow += ms;
      },
      fetchImpl: async (_url, init) => {
        tinyProbeCalls += 1;
        if (tinyProbeCalls === 1) {
          // Consume 95ms (plus 10ms sleep = 105ms -> only 15ms remaining for probe 2!)
          tinyNow += 95;
          return new Response('Starting', { status: 503 });
        }
        const probe2Start = Date.now();
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener(
            'abort',
            () => {
              secondProbeAbortedAtMs = Date.now() - probe2Start;
              tinyNow += 15;
              reject(new Error('Probe 2 timed out within 15ms remaining budget'));
            },
            { once: true }
          );
        });
      },
    });

    let tinyBudgetExpired = false;
    try {
      await tinyBudgetClient.ensureReady();
    } catch (err) {
      tinyBudgetExpired = err instanceof RagWarmingUpError;
    }

    assert(
      tinyBudgetExpired && tinyProbeCalls === 2 && secondProbeAbortedAtMs < 45,
      `Tiny remaining warmup budget (15ms) caps probe timeout without overshooting to 50ms (aborted in ${secondProbeAbortedAtMs}ms)`
    );
  }

  // 9m. Coalesced quick readiness probes avoid redundant bursts (Fix 6)
  {
    let quickProbeCalls = 0;
    let releaseQuickProbe!: () => void;
    let quickProbeEntered!: () => void;
    const quickEnteredPromise = new Promise<void>((r) => {
      quickProbeEntered = r;
    });
    const quickGate = new Promise<void>((r) => {
      releaseQuickProbe = r;
    });

    const quickClient = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      fetchImpl: async () => {
        quickProbeCalls += 1;
        quickProbeEntered();
        await quickGate;
        return createValidReadyResponse();
      },
    });

    const q1 = quickClient.checkQuickReady();
    await quickEnteredPromise;
    const q2 = quickClient.checkQuickReady();
    releaseQuickProbe();
    const [r1, r2] = await Promise.all([q1, q2]);

    assert(
      r1 === true && r2 === true && quickProbeCalls === 1,
      'Concurrent checkQuickReady() calls coalesce into a single GET /health/ready probe'
    );
  }

  // 9n. Stale operational entityId in drawer still allows warmup precheck for general questions (Fix 3)
  {
    assert(
      shouldCheckRagWarmupOnClient('What is phishing?', undefined, 'ALT-2026-1046', 'soc_analyst') === true &&
        shouldCheckRagWarmupOnClient('What is phishing?', undefined, 'ALT-2026-1046', 'security_engineer') === true &&
        shouldCheckRagWarmupOnClient('What is phishing?', undefined, 'ALT-2026-1046', 'it_operations') === true,
      'General question "What is phishing?" with stale operational entityId runs warmup precheck for operational roles'
    );
    assert(
      shouldCheckRagWarmupOnClient('What is phishing?', undefined, 'ALT-2026-1046', 'super_admin') === false &&
        shouldCheckRagWarmupOnClient('What is phishing?', undefined, undefined, 'super_admin') === true,
      'Super Admin preserves entityId isolation (skips warmup when entityId present; runs warmup for general questions without entityId)'
    );
    assert(
      shouldCheckRagWarmupOnClient('Explain this alert', undefined, 'ALT-2026-1046', 'soc_analyst') === false &&
        shouldCheckRagWarmupOnClient('Triage ALT-2026-1046', undefined, undefined, 'soc_analyst') === false &&
        shouldCheckRagWarmupOnClient('Explain SIM-WIN-001', undefined, undefined, 'soc_analyst') === false,
      'Operational and contextual prompts still skip RAG warmup precheck and stay on operational Gemini path'
    );
  }

  // ---------------------------------------------------------------------------
  // Group 10: Copilot Diagnostic Logging Severity & Structured JSON Integrity
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 10: Copilot Diagnostic Logging Severity --');

  {
    const infoCalls: string[] = [];
    const warnCalls: string[] = [];
    const errorCalls: string[] = [];
    const origInfo = console.info;
    const origWarn = console.warn;
    const origError = console.error;

    const resetConsoleSpies = () => {
      infoCalls.length = 0;
      warnCalls.length = 0;
      errorCalls.length = 0;
    };

    const parseDiagLine = (line: string): Record<string, any> | null => {
      // Must be valid top-level single-line JSON (no leading non-JSON prefix like "[CopilotDiagnostic] ")
      if (!line.startsWith('{') || !line.endsWith('}')) return null;
      try {
        const parsed = JSON.parse(line);
        return parsed?.component === 'CopilotDiagnostic' ? parsed : null;
      } catch {
        return null;
      }
    };

    console.info = (...args: unknown[]) => infoCalls.push(args.map(String).join(' '));
    console.warn = (...args: unknown[]) => warnCalls.push(args.map(String).join(' '));
    console.error = (...args: unknown[]) => errorCalls.push(args.map(String).join(' '));

    try {
      // 10a. Successful RAG request (HTTP 200) -> INFO via console.info, valid top-level JSON, never console.error
      resetConsoleSpies();
      emitCopilotDiagnostic({
        event: 'copilot_request',
        timestamp: '2026-12-15T12:00:00.000Z',
        requestId: 'req_log_rag_200',
        role: 'soc_analyst',
        provider: 'rag',
        status: 200,
        errorCategory: 'none',
        code: 'OK',
        latencyMs: 19651,
        retryCount: 0,
        circuitState: 'closed',
        outcome: 'success',
      });
      const ragParsed = infoCalls.length === 1 ? parseDiagLine(infoCalls[0]) : null;
      assert(
        infoCalls.length === 1 &&
          warnCalls.length === 0 &&
          errorCalls.length === 0 &&
          ragParsed?.component === 'CopilotDiagnostic' &&
          ragParsed?.severity === 'INFO' &&
          ragParsed?.event === 'copilot_request' &&
          ragParsed?.timestamp === '2026-12-15T12:00:00.000Z' &&
          ragParsed?.requestId === 'req_log_rag_200' &&
          ragParsed?.role === 'soc_analyst' &&
          ragParsed?.provider === 'rag' &&
          ragParsed?.status === 200 &&
          ragParsed?.errorCategory === 'none' &&
          ragParsed?.code === 'OK' &&
          ragParsed?.latencyMs === 19651 &&
          ragParsed?.retryCount === 0 &&
          ragParsed?.circuitState === 'closed' &&
          ragParsed?.outcome === 'success',
        'Successful RAG request (HTTP 200) logs valid top-level JSON at INFO via console.info with all diagnostic fields intact (never ERROR)'
      );

      // 10b. Successful Gemini request (HTTP 200) -> INFO via console.info, valid top-level JSON, never console.error
      resetConsoleSpies();
      emitCopilotDiagnostic({
        event: 'copilot_request',
        timestamp: '2026-12-15T12:00:01.000Z',
        requestId: 'req_log_gemini_200',
        role: 'super_admin',
        provider: 'gemini',
        status: 200,
        errorCategory: 'none',
        code: 'OK',
        latencyMs: 2404,
        retryCount: 0,
        circuitState: 'closed',
        outcome: 'success',
      });
      const gemParsed = infoCalls.length === 1 ? parseDiagLine(infoCalls[0]) : null;
      assert(
        infoCalls.length === 1 &&
          warnCalls.length === 0 &&
          errorCalls.length === 0 &&
          gemParsed?.component === 'CopilotDiagnostic' &&
          gemParsed?.severity === 'INFO' &&
          gemParsed?.provider === 'gemini' &&
          gemParsed?.role === 'super_admin' &&
          gemParsed?.status === 200 &&
          gemParsed?.errorCategory === 'none' &&
          gemParsed?.code === 'OK' &&
          gemParsed?.outcome === 'success' &&
          gemParsed?.requestId === 'req_log_gemini_200' &&
          gemParsed?.latencyMs === 2404 &&
          gemParsed?.retryCount === 0 &&
          gemParsed?.circuitState === 'closed',
        'Successful Gemini request (HTTP 200) logs valid top-level JSON at INFO via console.info with all diagnostic fields intact (never ERROR)'
      );

      // 10c. Genuine HTTP 5xx server failures -> ERROR via console.error
      resetConsoleSpies();
      emitCopilotDiagnostic({
        event: 'copilot_request',
        timestamp: '2026-12-15T12:00:02.000Z',
        requestId: 'req_log_503',
        role: 'soc_analyst',
        provider: 'rag',
        status: 503,
        errorCategory: 'service_unavailable',
        code: 'RAG_UNAVAILABLE',
        latencyMs: 3100,
        retryCount: 2,
        circuitState: 'open',
        outcome: 'error',
      });
      const err503Parsed = errorCalls.length === 1 ? parseDiagLine(errorCalls[0]) : null;
      assert(
        errorCalls.length === 1 &&
          infoCalls.length === 0 &&
          warnCalls.length === 0 &&
          err503Parsed?.component === 'CopilotDiagnostic' &&
          err503Parsed?.severity === 'ERROR' &&
          err503Parsed?.status === 503 &&
          err503Parsed?.errorCategory === 'service_unavailable' &&
          err503Parsed?.code === 'RAG_UNAVAILABLE' &&
          err503Parsed?.retryCount === 2 &&
          err503Parsed?.circuitState === 'open' &&
          err503Parsed?.outcome === 'error',
        'Genuine HTTP 5xx server failure logs valid top-level JSON at ERROR via console.error'
      );

      // 10d. Expected HTTP 4xx client errors (400/401/403/429) -> WARN via console.warn, never console.error
      resetConsoleSpies();
      for (const [status, code, category] of [
        [400, 'EMPTY_PROMPT', 'validation'],
        [401, 'UNAUTHENTICATED', 'authentication'],
        [403, 'ACCESS_DENIED', 'authorization'],
        [429, 'RATE_LIMITED', 'rate_limit'],
      ] as const) {
        emitCopilotDiagnostic({
          event: 'copilot_request',
          timestamp: '2026-12-15T12:00:03.000Z',
          requestId: `req_log_${status}`,
          role: 'soc_analyst',
          provider: 'router',
          status,
          errorCategory: category,
          code,
          latencyMs: 12,
          retryCount: 0,
          circuitState: 'closed',
          outcome: 'error',
        });
      }
      const allWarnParsed = warnCalls.map(parseDiagLine);
      assert(
        warnCalls.length === 4 &&
          errorCalls.length === 0 &&
          infoCalls.length === 0 &&
          allWarnParsed.every(
            (p) => p?.component === 'CopilotDiagnostic' && p?.severity === 'WARN' && p?.outcome === 'error'
          ),
        'Expected HTTP 4xx client errors (400/401/403/429) log valid top-level JSON at WARN via console.warn and never as ERROR'
      );

      // 10e. Client disconnect / cancellation (499 / CLIENT_DISCONNECTED) -> INFO, never ERROR
      resetConsoleSpies();
      emitCopilotDiagnostic({
        event: 'copilot_request',
        timestamp: '2026-12-15T12:00:04.000Z',
        requestId: 'req_log_499',
        role: 'soc_analyst',
        provider: 'rag',
        status: 499,
        errorCategory: 'network',
        code: 'CLIENT_DISCONNECTED',
        latencyMs: 850,
        retryCount: 0,
        circuitState: 'closed',
        outcome: 'error',
      });
      const disconnectParsed = infoCalls.length === 1 ? parseDiagLine(infoCalls[0]) : null;
      assert(
        infoCalls.length === 1 &&
          warnCalls.length === 0 &&
          errorCalls.length === 0 &&
          resolveCopilotDiagnosticSeverity({
            outcome: 'error',
            status: 499,
            code: 'CLIENT_DISCONNECTED',
          }) === 'INFO' &&
          disconnectParsed?.component === 'CopilotDiagnostic' &&
          disconnectParsed?.severity === 'INFO' &&
          disconnectParsed?.status === 499 &&
          disconnectParsed?.code === 'CLIENT_DISCONNECTED',
        'Client disconnect (HTTP 499 / CLIENT_DISCONNECTED) logs valid top-level JSON at INFO and never as ERROR'
      );

      // 10f. End-to-end router check using default console logger (no custom diagnosticLogger override)
      let failGemini500 = false;
      const defaultLoggerRouter = createCopilotRouter({
        geminiService: new GeminiCopilotService({}, async () => {
          if (failGemini500) {
            throw new Error(
              'Unexpected panic with key=AIzaSyLeakyKey1234567890 email=victim@corp.internal'
            );
          }
          return 'Direct role summary.';
        }),
        ragClient: new ExternalRagClient({
          baseUrl: 'https://rag-resilience.test',
          fetchImpl: async (url) => {
            if (String(url).endsWith('/health/ready')) {
              return createValidReadyResponse();
            }
            return new Response(
              JSON.stringify({
                answer: 'Phishing is a social engineering attack.',
                sources: [{ source: 'phishing.pdf', page: 1 }],
                retrieved_chunks: 1,
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            );
          },
        }),
        tokenVerifier: mockTokenVerifier,
        usageController: new InMemoryUsageController({
          maxConcurrentRequests: 5,
          maxRequestsPerMinutePerUser: 100,
        }),
        repositoryBundle: testRepos,
      });

      await withRouterServer(defaultLoggerRouter, async (baseUrl) => {
        // End-to-end RAG 200 -> console.info, zero secrets or prompts in logs
        resetConsoleSpies();
        const e2eRag = await postChat(baseUrl, 'jwt-soc-analyst', { prompt: 'What is phishing?' });
        const e2eRagDiag = infoCalls.map(parseDiagLine).find(Boolean);
        const allRagLogs = [...infoCalls, ...warnCalls, ...errorCalls].join('\n');
        assert(
          e2eRag.status === 200 &&
            errorCalls.length === 0 &&
            warnCalls.length === 0 &&
            e2eRagDiag?.severity === 'INFO' &&
            e2eRagDiag?.provider === 'rag' &&
            e2eRagDiag?.status === 200 &&
            e2eRagDiag?.outcome === 'success' &&
            !allRagLogs.includes('jwt-soc-analyst') &&
            !allRagLogs.includes('What is phishing?'),
          'End-to-end HTTP 200 RAG route emits top-level JSON via console.info with severity=INFO, 0 errors, and zero JWT/prompt leakage'
        );

        // End-to-end Gemini 200 -> console.info, zero secrets or prompts in logs
        resetConsoleSpies();
        const e2eGem = await postChat(baseUrl, 'jwt-soc-analyst', {
          prompt: 'What is my role and responsibilities?',
        });
        const e2eGemDiag = infoCalls.map(parseDiagLine).find(Boolean);
        const allGemLogs = [...infoCalls, ...warnCalls, ...errorCalls].join('\n');
        assert(
          e2eGem.status === 200 &&
            errorCalls.length === 0 &&
            warnCalls.length === 0 &&
            e2eGemDiag?.severity === 'INFO' &&
            e2eGemDiag?.provider === 'gemini' &&
            e2eGemDiag?.status === 200 &&
            e2eGemDiag?.outcome === 'success' &&
            !allGemLogs.includes('jwt-soc-analyst') &&
            !allGemLogs.includes('What is my role and responsibilities?'),
          'End-to-end HTTP 200 Gemini route emits top-level JSON via console.info with severity=INFO, 0 errors, and zero JWT/prompt leakage'
        );

        // End-to-end expected 400 validation error -> console.warn, never console.error
        resetConsoleSpies();
        const e2e400 = await postChat(baseUrl, 'jwt-soc-analyst', { prompt: '   ' });
        const e2e400Diag = warnCalls.map(parseDiagLine).find(Boolean);
        assert(
          e2e400.status === 400 &&
            errorCalls.length === 0 &&
            e2e400Diag?.severity === 'WARN' &&
            e2e400Diag?.status === 400 &&
            e2e400Diag?.code === 'EMPTY_PROMPT',
          'End-to-end HTTP 400 validation error logs valid top-level JSON at WARN via console.warn (never ERROR)'
        );

        // End-to-end unexpected 500 server exception -> console.error, API keys & emails redacted
        resetConsoleSpies();
        failGemini500 = true;
        const e2e500 = await postChat(baseUrl, 'jwt-soc-analyst', {
          prompt: 'What is my role and responsibilities?',
        });
        failGemini500 = false;
        const e2e500Diag = errorCalls.map(parseDiagLine).find(Boolean);
        const all500Logs = [...infoCalls, ...warnCalls, ...errorCalls].join('\n');
        assert(
          e2e500.status === 500 &&
            errorCalls.length >= 2 &&
            e2e500Diag?.severity === 'ERROR' &&
            e2e500Diag?.status === 500 &&
            e2e500Diag?.code === 'INTERNAL_COPILOT_ERROR' &&
            !all500Logs.includes('AIzaSyLeakyKey1234567890') &&
            !all500Logs.includes('victim@corp.internal') &&
            !all500Logs.includes('jwt-soc-analyst'),
          'End-to-end HTTP 500 unexpected server exception logs valid top-level JSON at ERROR via console.error with keys/emails/JWT redacted'
        );
      });
    } finally {
      console.info = origInfo;
      console.warn = origWarn;
      console.error = origError;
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
