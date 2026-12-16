/**
 * KRYPTRION — Stage 3: Persistent Hybrid Copilot + External RAG Regression Test Suite
 *
 * Fully isolated, deterministic automated regression tests (mocked upstream HTTP only;
 * zero live Render API calls, zero live Supabase/database calls, zero external secrets).
 *
 * Coverage:
 * 1. RAG Client URL validation (production HTTPS, private/loopback/link-local/.internal/.local
 *    rejection, IPv4-mapped IPv6 rejection, and legitimate fc* / fd* public hostnames).
 * 2. RAG Client auth token validation, exact `{"question":"..."}` payload, bearer forwarding,
 *    and redirect rejection (`redirect: 'error'` and explicit 3xx blocking).
 * 3. RAG Client response schema validation, secret redaction, 1 MB response-size limit
 *    (Content-Length and streamed chunks), timeout & stalled body handling, and HTTP error mapping.
 * 4. Hybrid Router conservative routing policy (general cybersecurity -> RAG; operational,
 *    entity-bound, ambiguous, account-specific, live-workspace, and unconfigured -> Gemini).
 * 5. Hybrid Router response contract, zero-retrieval abstention without Gemini fallback,
 *    sanitized/deduplicated citations, error mapping with Retry-After, and zero secret/body leaks.
 * 6. Rate limiting, concurrency saturation & finally-based release, token usage accounting,
 *    unchanged `/api/copilot/status` contract, and production dependency-injection guards.
 */

import express from 'express';
import {
  DEFAULT_RAG_TIMEOUT_MS,
  ExternalRagClient,
  IRagClient,
  MAX_RAG_RESPONSE_BYTES,
  RAG_CHAT_PATH,
  RAG_MODEL_IDENTIFIER,
  RagAuthError,
  RagMalformedResponseError,
  RagPermissionError,
  RagRateLimitError,
  RagTimeoutError,
  RagUnavailableError,
  isRagApiConfigured,
  parseRetryAfterSeconds,
  redactRagSensitiveData,
  resolveRagApiBaseUrl,
  validateExternalRagResponse,
} from '../server/ai/ragClient';
import {
  RAG_ZERO_RETRIEVAL_ABSTENTION,
  createCopilotRouter,
  formatExternalRagCitations,
  shouldRouteToExternalRag,
} from '../server/ai/copilotRouter';
import { GeminiCopilotService } from '../server/ai/geminiClient';
import { IUsageController, InMemoryUsageController } from '../server/ai/copilotUsageControl';
import { TokenVerifier } from '../server/ai/copilotAuth';
import { RepositoryBundle } from '../repositories';
import { LocalAlertRepository } from '../repositories/local/LocalAlertRepository';
import { LocalAuditLogRepository } from '../repositories/local/LocalAuditLogRepository';
import { LocalMITRERepository } from '../repositories/local/LocalMITRERepository';
import { LocalDetectionRecommendationRepository } from '../repositories/local/LocalDetectionRecommendationRepository';
import { UserProfile } from '../types/auth';

let passed = 0;
let failed = 0;

function assert(condition: boolean, testName: string, detail?: string): void {
  if (condition) {
    passed++;
    console.log(`  [PASS] Test ${passed}: ${testName}`);
  } else {
    failed++;
    console.error(`  [FAIL] Test ${passed + failed}: ${testName}${detail ? ` -> ${detail}` : ''}`);
  }
}

const TEST_USERS: Record<string, UserProfile> = {
  'jwt-soc-analyst-valid': {
    id: 'usr-hybrid-analyst-01',
    name: 'Alex Mercer',
    email: 'alex@kryptrion.test',
    role: 'soc_analyst',
    callsign: 'SPECTER-1',
    title: 'Senior SOC Analyst',
    accountStatus: 'approved',
  },
  'jwt-sec-eng-valid': {
    id: 'usr-hybrid-eng-01',
    name: 'Elena Rostova',
    email: 'elena@kryptrion.test',
    role: 'security_engineer',
    callsign: 'AEGIS-4',
    title: 'Detection Engineer',
    accountStatus: 'approved',
  },
  'jwt-it-ops-valid': {
    id: 'usr-hybrid-it-01',
    name: 'Marcus Vance',
    email: 'marcus@kryptrion.test',
    role: 'it_operations',
    callsign: 'FORGE-7',
    title: 'IT Operations Lead',
    accountStatus: 'approved',
  },
  'jwt-super-admin-valid': {
    id: 'usr-hybrid-admin-01',
    name: 'Commander Hayes',
    email: 'hayes@kryptrion.test',
    role: 'super_admin',
    callsign: 'OVERWATCH-1',
    title: 'Platform Administrator',
    accountStatus: 'approved',
  },
};

const mockTokenVerifier: TokenVerifier = async (token: string) => TEST_USERS[token] || null;

function createTestRepos(): RepositoryBundle {
  const auditRepo = new LocalAuditLogRepository();
  return {
    alertRepo: new LocalAlertRepository(),
    auditRepo,
    mitreRepo: new LocalMITRERepository(),
    recommendationRepo: new LocalDetectionRecommendationRepository(auditRepo),
    isLive: false,
    mode: 'development_demo',
  };
}

async function withServer(
  router: express.Router,
  fn: (baseUrl: string) => Promise<void>
): Promise<void> {
  const app = express();
  app.use(express.json());
  app.use('/api/copilot', router);

  const server = app.listen(0);
  const address = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function runHybridRagTests(): Promise<void> {
  console.log('\n=== KRYPTRION STAGE 3: PERSISTENT HYBRID RAG REGRESSION TEST SUITE ===\n');

  // ===========================================================================
  // Group 1: RAG Client Production URL Validation & Destination Filtering
  // ===========================================================================
  console.log('-- Group 1: RAG Client Production URL Validation & Destination Filtering --');

  const prodRender = resolveRagApiBaseUrl({
    baseUrl: 'https://kryptrion-rag-api.onrender.com///',
    nodeEnv: 'production',
  });
  assert(
    prodRender.ok === true &&
      prodRender.baseUrl === 'https://kryptrion-rag-api.onrender.com' &&
      prodRender.endpointUrl === `https://kryptrion-rag-api.onrender.com${RAG_CHAT_PATH}`,
    'Normalizes production Render HTTPS URL and constructs exact /api/v1/chat endpoint'
  );

  // Legitimate public hostnames beginning with fc / fd must NOT be falsely rejected
  const fcPublic = resolveRagApiBaseUrl({
    baseUrl: 'https://fc-rag.onrender.com',
    nodeEnv: 'production',
  });
  const fdPublic = resolveRagApiBaseUrl({
    baseUrl: 'https://fd-knowledge.kryptrion.io',
    nodeEnv: 'production',
  });
  assert(
    fcPublic.ok === true && fdPublic.ok === true,
    'Allows legitimate public HTTPS hostnames beginning with "fc" or "fd" in production'
  );

  // HTTP rejected in production, permitted outside production for local development
  const httpProd = resolveRagApiBaseUrl({
    baseUrl: 'http://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
  });
  const httpDev = resolveRagApiBaseUrl({
    baseUrl: 'http://127.0.0.1:8000',
    nodeEnv: 'development',
  });
  assert(httpProd.ok === false && httpProd.reason === 'invalid', 'Rejects non-HTTPS URL in production');
  assert(
    httpDev.ok === true && httpDev.endpointUrl === 'http://127.0.0.1:8000/api/v1/chat',
    'Permits local HTTP URL outside production for development'
  );

  // Missing, placeholder, malformed, credentialed, query, fragment URLs rejected
  assert(
    resolveRagApiBaseUrl({ baseUrl: '', nodeEnv: 'production' }).reason === 'missing',
    'Flags empty RAG_API_BASE_URL as missing'
  );
  assert(
    resolveRagApiBaseUrl({ baseUrl: 'https://your-rag-api.onrender.com', nodeEnv: 'production' }).ok === false &&
      resolveRagApiBaseUrl({ baseUrl: 'https://example.com', nodeEnv: 'production' }).ok === false &&
      resolveRagApiBaseUrl({ baseUrl: 'not-a-url', nodeEnv: 'production' }).ok === false &&
      resolveRagApiBaseUrl({ baseUrl: 'ftp://kryptrion-rag-api.onrender.com', nodeEnv: 'production' }).ok === false,
    'Rejects placeholder, malformed, and non-HTTP(S) schemes'
  );
  assert(
    resolveRagApiBaseUrl({ baseUrl: 'https://user:pass@kryptrion-rag-api.onrender.com', nodeEnv: 'production' }).ok === false &&
      resolveRagApiBaseUrl({ baseUrl: 'https://kryptrion-rag-api.onrender.com?debug=1', nodeEnv: 'production' }).ok === false &&
      resolveRagApiBaseUrl({ baseUrl: 'https://kryptrion-rag-api.onrender.com#frag', nodeEnv: 'production' }).ok === false,
    'Rejects URLs with embedded credentials, query parameters, or hash fragments'
  );

  // Disallowed private, loopback, link-local, metadata, IPv6 ULA/link-local, IPv4-mapped IPv6, .internal, .local
  const disallowedProdUrls = [
    'https://localhost',
    'https://api.localhost',
    'https://127.0.0.1',
    'https://0.0.0.0',
    'https://10.0.0.1',
    'https://172.16.0.1',
    'https://192.168.1.10',
    'https://169.254.169.254',
    'https://[::1]',
    'https://[::]',
    'https://[fc00::1]',
    'https://[fd12:3456::1]',
    'https://[fe80::1]',
    'https://[febf::1]',
    'https://[::ffff:127.0.0.1]',
    'https://[::ffff:169.254.169.254]',
    'https://[::ffff:10.0.0.5]',
    'https://metadata.google.internal',
    'https://rag-backend.local',
  ];
  const allDisallowedBlocked = disallowedProdUrls.every(
    (url) => resolveRagApiBaseUrl({ baseUrl: url, nodeEnv: 'production' }).ok === false
  );
  assert(
    allDisallowedBlocked,
    `Rejects all ${disallowedProdUrls.length} private, loopback, link-local, IPv4-mapped IPv6, .internal, and .local destinations in production`
  );

  assert(
    isRagApiConfigured({ env: { RAG_API_BASE_URL: 'https://kryptrion-rag-api.onrender.com' }, nodeEnv: 'production' }) === true &&
      isRagApiConfigured({ env: {}, nodeEnv: 'production' }) === false,
    'isRagApiConfigured reflects server environment validity accurately'
  );

  // ===========================================================================
  // Group 2: RAG Client Auth Validation, Exact Outbound Request & Redirect Guard
  // ===========================================================================
  console.log('\n-- Group 2: RAG Client Auth, Outbound Contract & Redirect Rejection --');

  const malformedTokens = [
    '',
    '   ',
    '\r\nsecret_tok_lead_crlf',
    'secret_tok_trail_crlf\r\n',
    ' secret_tok_leading_space',
    'secret_tok_trailing_space ',
    'secret_tok\r\nX-Injected: evil',
    'secret_tok\x00nullbyte',
    'secret_tok\x1bescape',
    'secret_tok\x7fdel',
    'secret_tok_unicode_é',
  ];

  let fetchCalledForBadToken = false;
  const authCheckClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async () => {
      fetchCalledForBadToken = true;
      return new Response(JSON.stringify({ answer: 'ok', sources: [], retrieved_chunks: 1 }), { status: 200 });
    },
  });

  let allBadTokensRejectedCleanly = true;
  for (const badToken of malformedTokens) {
    try {
      await authCheckClient.query({ question: 'What is Zero Trust?', accessToken: badToken });
      allBadTokensRejectedCleanly = false;
    } catch (err: unknown) {
      const isExpectedAuthErr = err instanceof RagAuthError && err.status === 401;
      const leaksRawToken =
        badToken.trim().length > 0 &&
        err instanceof Error &&
        err.message.includes(badToken.trim());
      if (!isExpectedAuthErr || leaksRawToken) {
        allBadTokensRejectedCleanly = false;
      }
    }
  }
  assert(
    allBadTokensRejectedCleanly && !fetchCalledForBadToken,
    `Rejects all ${malformedTokens.length} malformed bearer tokens before dispatch without leaking token values`
  );

  // Exact outbound request contract verification
  let capturedUrl = '';
  let capturedInit: RequestInit | undefined;
  const contractClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async (input, init) => {
      capturedUrl = String(input);
      capturedInit = init;
      return new Response(
        JSON.stringify({
          answer: 'Zero Trust mandates explicit verification.',
          sources: [{ source: 'nist-sp-800-207.pdf', page: 12 }],
          retrieved_chunks: 1,
          extraUnexpectedUpstreamField: 'should-be-discarded',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    },
  });

  const contractResult = await contractClient.query({
    question: '  What is Zero Trust architecture?  ',
    accessToken: 'eyJHeader.eyJPayload.Signature123',
  });
  const capturedHeaders = new Headers(capturedInit?.headers);
  const parsedSentBody = JSON.parse(String(capturedInit?.body || '{}')) as Record<string, unknown>;
  assert(
    capturedUrl === 'https://kryptrion-rag-api.onrender.com/api/v1/chat' &&
      capturedInit?.method === 'POST' &&
      capturedInit?.redirect === 'error',
    'Dispatches POST /api/v1/chat with redirect: "error"'
  );
  assert(
    Object.keys(parsedSentBody).length === 1 &&
      parsedSentBody.question === 'What is Zero Trust architecture?',
    'Outbound JSON body contains strictly the single trimmed "question" field'
  );
  assert(
    capturedHeaders.get('Authorization') === 'Bearer eyJHeader.eyJPayload.Signature123' &&
      capturedHeaders.get('Content-Type') === 'application/json' &&
      capturedHeaders.get('Accept') === 'application/json',
    'Forwards verified bearer token and JSON headers accurately'
  );
  assert(
    contractResult.answer === 'Zero Trust mandates explicit verification.' &&
      contractResult.retrieved_chunks === 1 &&
      contractResult.sources.length === 1 &&
      !('extraUnexpectedUpstreamField' in contractResult),
    'Returns strictly validated ExternalRagResponse and discards extra upstream fields'
  );

  // Redirect rejection: both fetch redirect TypeError and explicit 3xx status
  const redirect302Client = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async () =>
      new Response('', { status: 302, headers: { Location: 'https://evil.attacker.invalid/steal' } }),
  });
  let redirect302Blocked = false;
  try {
    await redirect302Client.query({ question: 'What is Zero Trust?', accessToken: 'valid_jwt_token' });
  } catch (err: unknown) {
    redirect302Blocked = err instanceof RagUnavailableError && err.status === 503;
  }
  assert(redirect302Blocked, 'Explicit 302 redirect response is rejected with RagUnavailableError (503)');

  const redirectTypeErrClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async () => {
      throw new TypeError('unexpected redirect');
    },
  });
  let redirectTypeErrBlocked = false;
  try {
    await redirectTypeErrClient.query({ question: 'What is Zero Trust?', accessToken: 'valid_jwt_token' });
  } catch (err: unknown) {
    redirectTypeErrBlocked = err instanceof RagUnavailableError && err.status === 503;
  }
  assert(redirectTypeErrBlocked, 'Fetch redirect/network TypeError maps cleanly to RagUnavailableError (503)');

  // ===========================================================================
  // Group 3: Response Validation, Size Cap, Timeouts & Upstream HTTP Error Mapping
  // ===========================================================================
  console.log('\n-- Group 3: Response Validation, Size Cap, Timeouts & Upstream Error Mapping --');

  // Strict schema validation checks
  const zeroChunkValid = validateExternalRagResponse({ answer: '', sources: [], retrieved_chunks: 0 });
  assert(
    zeroChunkValid.retrieved_chunks === 0 && zeroChunkValid.sources.length === 0,
    'Permits retrieved_chunks === 0 with empty answer for abstention'
  );

  const malformedPayloads: unknown[] = [
    null,
    [],
    'plain string',
    { answer: 123, sources: [], retrieved_chunks: 1 },
    { answer: '   ', sources: [], retrieved_chunks: 1 },
    { answer: 'Valid', sources: 'not-array', retrieved_chunks: 1 },
    { answer: 'Valid', sources: [], retrieved_chunks: -1 },
    { answer: 'Valid', sources: [], retrieved_chunks: 1.5 },
    { answer: 'Valid', sources: [{ source: '', page: 1 }], retrieved_chunks: 1 },
    { answer: 'Valid', sources: [{ source: 'doc.pdf', page: -2 }], retrieved_chunks: 1 },
    { answer: 'Valid', sources: [{ source: 'doc.pdf', page: 1.5 }], retrieved_chunks: 1 },
    { answer: 'Valid', sources: [{ source: 'doc.pdf', page: '' }], retrieved_chunks: 1 },
  ];
  const allMalformedRejected = malformedPayloads.every((payload) => {
    try {
      validateExternalRagResponse(payload);
      return false;
    } catch (err: unknown) {
      return err instanceof RagMalformedResponseError && err.status === 502;
    }
  });
  assert(
    allMalformedRejected,
    `Rejects all ${malformedPayloads.length} malformed response schemas with RagMalformedResponseError (502)`
  );

  // Secret redaction helper
  const redactedOutput = redactRagSensitiveData(
    'Token Bearer abc.def.ghi and eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigValue1234567890 and AIzaSyD12345678901234567890123456789012 and postgresql://admin:topSecret@db.local/app'
  );
  assert(
    !redactedOutput.includes('abc.def.ghi') &&
      !redactedOutput.includes('sigValue1234567890') &&
      !redactedOutput.includes('AIzaSyD1234567890') &&
      !redactedOutput.includes('topSecret'),
    'Redacts reflected Bearer tokens, JWTs, API keys, and DB credentials from RAG outputs'
  );

  // 1 MB response-size limit enforcement: Content-Length header
  assert(MAX_RAG_RESPONSE_BYTES === 1_048_576, 'MAX_RAG_RESPONSE_BYTES constant is set to 1 MB');
  let headerBodyCancelled = false;
  const oversizedHeaderClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async () => {
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('tiny'));
        },
        cancel() {
          headerBodyCancelled = true;
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { 'Content-Length': String(MAX_RAG_RESPONSE_BYTES + 1) },
      });
    },
  });
  let oversizedHeaderRejected = false;
  try {
    await oversizedHeaderClient.query({ question: 'What is Zero Trust?', accessToken: 'valid_jwt_token' });
  } catch (err: unknown) {
    oversizedHeaderRejected = err instanceof RagMalformedResponseError && err.status === 502;
  }
  assert(
    oversizedHeaderRejected && headerBodyCancelled,
    'Rejects response exceeding 1 MB via Content-Length and cancels stream'
  );

  // 1 MB response-size limit enforcement: multi-chunk streamed body without Content-Length
  let streamedChunksEmitted = 0;
  let streamCancelledOnLimit = false;
  const oversizedStreamClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async () => {
      const chunkBytes = new Uint8Array(256 * 1024).fill(65); // 256 KB per chunk
      const stream = new ReadableStream({
        pull(controller) {
          streamedChunksEmitted++;
          if (streamedChunksEmitted <= 20) {
            controller.enqueue(chunkBytes);
          } else {
            controller.close();
          }
        },
        cancel() {
          streamCancelledOnLimit = true;
        },
      });
      return new Response(stream, { status: 200 });
    },
  });
  let oversizedStreamRejected = false;
  try {
    await oversizedStreamClient.query({ question: 'What is Zero Trust?', accessToken: 'valid_jwt_token' });
  } catch (err: unknown) {
    oversizedStreamRejected = err instanceof RagMalformedResponseError && err.status === 502;
  }
  assert(
    oversizedStreamRejected && streamCancelledOnLimit && streamedChunksEmitted < 20,
    'Stops and cancels oversized streamed body incrementally once 1 MB limit is exceeded'
  );

  // Request timeout during fetch dispatch (must not retry)
  let fetchTimeoutAttempts = 0;
  const slowFetchClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    timeoutMs: 110,
    fetchImpl: async (_url, init) => {
      fetchTimeoutAttempts++;
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('Aborted')), { once: true });
      });
    },
  });
  let slowFetchTimedOut = false;
  try {
    await slowFetchClient.query({ question: 'What is Zero Trust?', accessToken: 'valid_jwt_token' });
  } catch (err: unknown) {
    slowFetchTimedOut = err instanceof RagTimeoutError && err.status === 504;
  }
  assert(
    slowFetchTimedOut && fetchTimeoutAttempts === 1,
    'Slow fetch triggers RagTimeoutError (504) with zero automatic retries'
  );

  // Timeout during stalled response-body stream
  let stalledStreamCancelled = false;
  const stalledBodyClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    timeoutMs: 110,
    fetchImpl: async () => {
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"answer":"partial'));
          // Intentionally never closes or emits more bytes
        },
        cancel() {
          stalledStreamCancelled = true;
        },
      });
      return new Response(stream, { status: 200 });
    },
  });
  let stalledBodyTimedOut = false;
  try {
    await stalledBodyClient.query({ question: 'What is Zero Trust?', accessToken: 'valid_jwt_token' });
  } catch (err: unknown) {
    stalledBodyTimedOut = err instanceof RagTimeoutError && err.status === 504;
  }
  assert(
    stalledBodyTimedOut && stalledStreamCancelled,
    'Stalled response-body stream triggers RagTimeoutError (504) and cancels reader'
  );

  // Upstream HTTP status mapping & Retry-After parsing
  assert(
    parseRetryAfterSeconds('45') === 45 &&
      parseRetryAfterSeconds('999999') === 3600 &&
      parseRetryAfterSeconds('0') === undefined &&
      parseRetryAfterSeconds('-5') === undefined &&
      parseRetryAfterSeconds('invalid-date') === undefined,
    'parseRetryAfterSeconds safely parses bounded delta-seconds and rejects invalid values'
  );

  const futureHttpDate = new Date(Date.now() + 30_000).toUTCString();
  const parsedDateRetry = parseRetryAfterSeconds(futureHttpDate);
  assert(
    typeof parsedDateRetry === 'number' && parsedDateRetry >= 1 && parsedDateRetry <= 35,
    'parseRetryAfterSeconds parses HTTP-date headers into bounded positive seconds'
  );

  const httpStatusChecks: Array<{
    upstreamStatus: number;
    headers?: Record<string, string>;
    check: (err: unknown) => boolean;
    label: string;
  }> = [
    {
      upstreamStatus: 401,
      check: (e) => e instanceof RagAuthError && e.status === 401 && e.code === 'RAG_AUTH_FAILED',
      label: 'HTTP 401 -> RagAuthError (401)',
    },
    {
      upstreamStatus: 403,
      check: (e) => e instanceof RagPermissionError && e.status === 403 && e.code === 'RAG_ACCESS_DENIED',
      label: 'HTTP 403 -> RagPermissionError (403)',
    },
    {
      upstreamStatus: 429,
      headers: { 'Retry-After': '37' },
      check: (e) =>
        e instanceof RagRateLimitError &&
        e.status === 429 &&
        e.code === 'RATE_LIMIT_EXCEEDED' &&
        e.retryAfterSeconds === 37,
      label: 'HTTP 429 -> RagRateLimitError (429) with Retry-After',
    },
    {
      upstreamStatus: 502,
      check: (e) => e instanceof RagUnavailableError && e.status === 503 && e.code === 'RAG_UNAVAILABLE',
      label: 'HTTP 502 (Render cold start/restart) -> RagUnavailableError (503)',
    },
    {
      upstreamStatus: 503,
      check: (e) => e instanceof RagUnavailableError && e.status === 503 && e.code === 'RAG_UNAVAILABLE',
      label: 'HTTP 503 -> RagUnavailableError (503)',
    },
    {
      upstreamStatus: 504,
      check: (e) => e instanceof RagTimeoutError && e.status === 504 && e.code === 'RAG_TIMEOUT',
      label: 'HTTP 504 -> RagTimeoutError (504)',
    },
    {
      upstreamStatus: 422,
      check: (e) =>
        e instanceof RagMalformedResponseError && e.status === 502 && e.code === 'RAG_MALFORMED_RESPONSE',
      label: 'HTTP 422 -> RagMalformedResponseError (502)',
    },
  ];

  for (const tc of httpStatusChecks) {
    const c = new ExternalRagClient({
      baseUrl: 'https://kryptrion-rag-api.onrender.com',
      nodeEnv: 'production',
      fetchImpl: async () =>
        new Response('SENSITIVE_UPSTREAM_BODY_MUST_NOT_LEAK', {
          status: tc.upstreamStatus,
          headers: tc.headers,
        }),
    });
    let matched = false;
    try {
      await c.query({ question: 'What is Zero Trust?', accessToken: 'valid_jwt_token' });
    } catch (err: unknown) {
      matched =
        tc.check(err) &&
        err instanceof Error &&
        !err.message.includes('SENSITIVE_UPSTREAM_BODY_MUST_NOT_LEAK');
    }
    assert(matched, `Upstream ${tc.label} without leaking upstream body`);
  }

  assert(
    DEFAULT_RAG_TIMEOUT_MS === 28_000 && RAG_MODEL_IDENTIFIER === 'kryptrion-rag',
    'Default RAG timeout (28s) and model identifier ("kryptrion-rag") constants match specification'
  );

  // ===========================================================================
  // Group 4: Hybrid Router — Conservative Routing Policy (Approach B)
  // ===========================================================================
  console.log('\n-- Group 4: Hybrid Router Conservative Routing Policy --');

  const testRepos = createTestRepos();
  let ragCallCount = 0;
  let geminiCallCount = 0;
  let lastRagQuestion = '';
  let lastRagAuthHeader = '';
  let ragResponder: () => Promise<Response> = async () =>
    new Response(
      JSON.stringify({
        answer: 'Zero Trust assumes breach and continuously verifies identity, device posture, and least-privilege access.',
        sources: [
          { source: 'nist-sp-800-207.pdf', page: 4 },
          { source: 'nist-sp-800-207.pdf', page: 4 },
          { source: 'incident-response.pdf\r\n', page: 2 },
        ],
        retrieved_chunks: 2,
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );

  const mockRagClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async (url, init) => {
      if (String(url).endsWith('/health/ready')) {
        return new Response(
          JSON.stringify({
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
          }),
          {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }
        );
      }
      ragCallCount++;
      const parsed = JSON.parse(String(init?.body || '{}')) as { question?: string };
      lastRagQuestion = parsed.question || '';
      lastRagAuthHeader = new Headers(init?.headers).get('Authorization') || '';
      return ragResponder();
    },
  });

  const mockGeminiService = new GeminiCopilotService({}, async () => {
    geminiCallCount++;
    return 'Gemini operational advisory response.';
  });

  // Spy usage controller wrapping InMemoryUsageController to assert token accounting
  const innerUsage = new InMemoryUsageController({
    maxConcurrentRequests: 5,
    maxRequestsPerMinutePerUser: 100,
  });
  const recordedTokenEvents: Array<{ userId: string; promptTokens: number; responseTokens: number }> = [];
  const spyUsage: IUsageController = {
    acquireConcurrency: () => innerUsage.acquireConcurrency(),
    releaseConcurrency: () => innerUsage.releaseConcurrency(),
    evaluateUserLimits: (userId) => innerUsage.evaluateUserLimits(userId),
    recordTokens: (userId, promptTokens, responseTokens) => {
      recordedTokenEvents.push({ userId, promptTokens, responseTokens });
      innerUsage.recordTokens(userId, promptTokens, responseTokens);
    },
    getMetrics: () => innerUsage.getMetrics(),
  };

  const hybridRouter = createCopilotRouter({
    geminiService: mockGeminiService,
    ragClient: mockRagClient,
    tokenVerifier: mockTokenVerifier,
    usageController: spyUsage,
    repositoryBundle: testRepos,
  });

  await withServer(hybridRouter, async (baseUrl) => {
    // 1. Eligible general cybersecurity knowledge question -> Render RAG
    const resGeneral = await fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-soc-analyst-valid',
        'x-user-role': 'super_admin', // Spoofed header must be ignored
      },
      body: JSON.stringify({
        prompt: 'What is Zero Trust architecture in cybersecurity?',
        role: 'super_admin', // Spoofed body role must be ignored
      }),
    });
    const bodyGeneral = (await resGeneral.json()) as Record<string, any>;

    assert(
      resGeneral.status === 200 && ragCallCount === 1 && geminiCallCount === 0,
      'General cybersecurity knowledge question routes exclusively to Render RAG without calling Gemini'
    );
    assert(
      lastRagQuestion === 'What is Zero Trust architecture in cybersecurity?' &&
        lastRagAuthHeader === 'Bearer jwt-soc-analyst-valid',
      'Router forwards exact question and verified caller Bearer token to RAG client'
    );
    assert(
      bodyGeneral.response === bodyGeneral.text &&
        bodyGeneral.role === 'soc_analyst' &&
        bodyGeneral.contextType === 'general_soc' &&
        bodyGeneral.entityId === undefined &&
        bodyGeneral.isAdvisory === true &&
        typeof bodyGeneral.disclaimer === 'string' &&
        bodyGeneral.disclaimer.includes('human verification') &&
        typeof bodyGeneral.timestamp === 'string' &&
        bodyGeneral.model === 'kryptrion-rag' &&
        bodyGeneral.detectedIntent?.category === 'general_soc' &&
        bodyGeneral.retrievedKnowledgeCount === 2,
      'Successful RAG answer preserves full CopilotChatResponse contract and authoritative role'
    );
    assert(
      JSON.stringify(bodyGeneral.retrievedCitations) ===
        JSON.stringify(['nist-sp-800-207.pdf (p. 4)', 'incident-response.pdf (p. 2)']),
      'RAG citations are sanitized (control chars stripped) and deduplicated'
    );
    assert(
      recordedTokenEvents.length === 1 &&
        recordedTokenEvents[0].userId === 'usr-hybrid-analyst-01' &&
        recordedTokenEvents[0].promptTokens > 0 &&
        recordedTokenEvents[0].responseTokens > 0 &&
        spyUsage.getMetrics().activeRequests === 0,
      'Usage accounting records prompt/response tokens and releases concurrency slot on RAG success'
    );

    // 2. Operational, MITRE, remediation, platform health, explicit/extracted entity, ambiguous, account, live workspace -> Gemini
    const stayOnGeminiCases: Array<{
      label: string;
      token: string;
      payload: Record<string, unknown>;
    }> = [
      {
        label: 'Alert triage with explicit ALT ID',
        token: 'jwt-soc-analyst-valid',
        payload: { prompt: 'Investigate alert ALT-2026-1046' },
      },
      {
        label: 'MITRE ATT&CK analysis with technique ID',
        token: 'jwt-sec-eng-valid',
        payload: { prompt: 'Analyze detection coverage for technique T1059.001' },
      },
      {
        label: 'Remediation task with explicit TSK ID',
        token: 'jwt-it-ops-valid',
        payload: { prompt: 'Check containment status on TSK-2026-001' },
      },
      {
        label: 'Platform health & governance logs',
        token: 'jwt-super-admin-valid',
        payload: { prompt: 'Summarize platform health and governance audit logs' },
      },
      {
        label: 'Explicit entityId attached to general question',
        token: 'jwt-soc-analyst-valid',
        payload: {
          prompt: 'What is Zero Trust architecture in cybersecurity?',
          contextType: 'general_soc',
          entityId: 'ALT-2026-1046',
        },
      },
      {
        label: 'Explicit alert_triage contextType on general question',
        token: 'jwt-soc-analyst-valid',
        payload: {
          prompt: 'What is Zero Trust architecture in cybersecurity?',
          contextType: 'alert_triage',
        },
      },
      {
        label: 'Ambiguous single-word query ("help")',
        token: 'jwt-soc-analyst-valid',
        payload: { prompt: 'help' },
      },
      {
        label: 'Ambiguous short query ("status?")',
        token: 'jwt-soc-analyst-valid',
        payload: { prompt: 'status?' },
      },
      {
        label: 'Incomplete conversational continuation ("tell me more")',
        token: 'jwt-soc-analyst-valid',
        payload: { prompt: 'tell me more' },
      },
      {
        label: 'Account/role-specific platform question',
        token: 'jwt-soc-analyst-valid',
        payload: { prompt: 'What is my role and permissions in KRYPTRION?' },
      },
      {
        label: 'Live workspace open incidents question',
        token: 'jwt-soc-analyst-valid',
        payload: { prompt: 'Show me the open incidents in our workspace right now' },
      },
      {
        label: 'Explicit contextType=general_soc with embedded entity ID',
        token: 'jwt-soc-analyst-valid',
        payload: {
          prompt: 'Explain what happened in ALT-2026-1046',
          contextType: 'general_soc',
        },
      },
    ];

    for (const tc of stayOnGeminiCases) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const res = await fetch(`${baseUrl}/api/copilot/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tc.token}`,
        },
        body: JSON.stringify(tc.payload),
      });
      assert(
        res.status === 200 && ragCallCount === ragBefore && geminiCallCount === gemBefore + 1,
        `Stays on existing Gemini Copilot: ${tc.label}`
      );
    }

    // 3. Super Admin operational isolation still returns 403 ACCESS_DENIED (never sent to RAG)
    const ragBeforeAdminDenied = ragCallCount;
    const resAdminDenied = await fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-super-admin-valid',
      },
      body: JSON.stringify({ prompt: 'Inspect alert ALT-2026-1046' }),
    });
    const bodyAdminDenied = (await resAdminDenied.json()) as { code?: string };
    assert(
      resAdminDenied.status === 403 &&
        bodyAdminDenied.code === 'ACCESS_DENIED' &&
        ragCallCount === ragBeforeAdminDenied,
      'Super Admin operational alert query stays blocked (403 ACCESS_DENIED) and never hits RAG'
    );

    // =========================================================================
    // Group 5: Zero-Retrieval Abstention, Citations & RAG Error Mapping
    // =========================================================================
    console.log('\n-- Group 5: Zero-Retrieval Abstention, Citations & RAG Error Mapping --');

    // Citation sanitizer unit check (secrets + control chars + duplicates)
    const formattedCits = formatExternalRagCitations([
      { source: 'guide.pdf\n\t', page: 3 },
      { source: 'guide.pdf', page: '3' },
      { source: 'leak Bearer secret_tok_123', page: 1 },
    ]);
    assert(
      formattedCits.length === 2 &&
        formattedCits[0] === 'guide.pdf (p. 3)' &&
        !formattedCits[1].includes('secret_tok_123') &&
        formattedCits[1].includes('Bearer [REDACTED_TOKEN]'),
      'formatExternalRagCitations deduplicates, removes control chars, and redacts secrets'
    );

    // Zero retrieved chunks -> deterministic abstention without Gemini fallback
    const gemBeforeZero = geminiCallCount;
    const ragBeforeZero = ragCallCount;
    ragResponder = async () =>
      new Response(JSON.stringify({ answer: '', sources: [], retrieved_chunks: 0 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });

    const resZero = await fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-sec-eng-valid',
      },
      body: JSON.stringify({
        prompt: 'Explain post-quantum lattice cryptography migration timelines',
      }),
    });
    const bodyZero = (await resZero.json()) as Record<string, any>;
    assert(
      resZero.status === 200 &&
        ragCallCount === ragBeforeZero + 1 &&
        geminiCallCount === gemBeforeZero &&
        bodyZero.response === RAG_ZERO_RETRIEVAL_ABSTENTION &&
        bodyZero.text === RAG_ZERO_RETRIEVAL_ABSTENTION &&
        bodyZero.model === 'kryptrion-rag' &&
        bodyZero.role === 'security_engineer' &&
        bodyZero.isAdvisory === true &&
        bodyZero.retrievedKnowledgeCount === 0 &&
        Array.isArray(bodyZero.retrievedCitations) &&
        bodyZero.retrievedCitations.length === 0,
      'Zero retrieved chunks return deterministic abstention with zero Gemini fallback'
    );

    // RAG error mapping via router (no Gemini fallback, no body/secret/stack leak, Retry-After preserved)
    const routerErrorCases: Array<{
      label: string;
      responder: () => Promise<Response>;
      expectedStatus: number;
      expectedCode: string;
      expectedRetryAfter?: string;
    }> = [
      {
        label: '401 RagAuthError',
        responder: async () =>
          new Response('RAW_401_JWT_eyJhbGciOiJIUzI1NiJ9.payload.sig', { status: 401 }),
        expectedStatus: 401,
        expectedCode: 'RAG_AUTH_FAILED',
      },
      {
        label: '403 RagPermissionError',
        responder: async () => new Response('RAW_403_INTERNAL_POLICY_DETAIL', { status: 403 }),
        expectedStatus: 403,
        expectedCode: 'RAG_ACCESS_DENIED',
      },
      {
        label: '429 RagRateLimitError with Retry-After',
        responder: async () =>
          new Response('RAW_429_UPSTREAM_QUOTA', { status: 429, headers: { 'Retry-After': '55' } }),
        expectedStatus: 429,
        expectedCode: 'RATE_LIMIT_EXCEEDED',
        expectedRetryAfter: '55',
      },
      {
        label: '502 Render cold-start -> 503 RagUnavailableError',
        responder: async () => new Response('<html>Render 502 Bad Gateway</html>', { status: 502 }),
        expectedStatus: 503,
        expectedCode: 'RAG_UNAVAILABLE',
      },
      {
        label: '503 RagUnavailableError',
        responder: async () => new Response('RAW_503_INTERNAL_TRACE', { status: 503 }),
        expectedStatus: 503,
        expectedCode: 'RAG_UNAVAILABLE',
      },
      {
        label: '504 RagTimeoutError',
        responder: async () => new Response('RAW_504_GATEWAY_TIMEOUT', { status: 504 }),
        expectedStatus: 504,
        expectedCode: 'RAG_TIMEOUT',
      },
      {
        label: 'Malformed 200 JSON -> 502 RagMalformedResponseError',
        responder: async () => new Response('<html>NOT_JSON_RAW_SECRET</html>', { status: 200 }),
        expectedStatus: 502,
        expectedCode: 'RAG_MALFORMED_RESPONSE',
      },
    ];

    for (const tc of routerErrorCases) {
      const gemBeforeErr = geminiCallCount;
      ragResponder = tc.responder;
      const resErr = await fetch(`${baseUrl}/api/copilot/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer jwt-soc-analyst-valid',
        },
        body: JSON.stringify({ prompt: 'Explain defense in depth network segmentation concepts' }),
      });
      const errText = await resErr.text();
      const errBody = JSON.parse(errText) as { error?: string; code?: string };

      const noLeak =
        !errText.includes('RAW_') &&
        !errText.includes('Render 502') &&
        !errText.includes('NOT_JSON_RAW_SECRET') &&
        !errText.includes('eyJhbGci') &&
        !errText.includes('at ExternalRagClient');

      assert(
        resErr.status === tc.expectedStatus &&
          errBody.code === tc.expectedCode &&
          noLeak &&
          geminiCallCount === gemBeforeErr &&
          spyUsage.getMetrics().activeRequests === 0,
        `Router maps ${tc.label} safely without Gemini fallback, leaks, or leaked concurrency`
      );
      if (tc.expectedRetryAfter) {
        assert(
          resErr.headers.get('Retry-After') === tc.expectedRetryAfter,
          `Router preserves Retry-After: ${tc.expectedRetryAfter} on 429`
        );
      }
    }

    // =========================================================================
    // Group 6: Unchanged /status Contract
    // =========================================================================
    console.log('\n-- Group 6: Status Endpoint, Missing Config, Limits & Production DI Guard --');

    for (const [token, role] of [
      ['jwt-soc-analyst-valid', 'soc_analyst'],
      ['jwt-sec-eng-valid', 'security_engineer'],
      ['jwt-it-ops-valid', 'it_operations'],
    ] as const) {
      const resStatus = await fetch(`${baseUrl}/api/copilot/status`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const statusBody = (await resStatus.json()) as Record<string, unknown>;
      assert(
        resStatus.status === 200 &&
          statusBody.role === role &&
          Object.keys(statusBody).sort().join(',') === 'model,modelConfigured,role,status' &&
          !JSON.stringify(statusBody).includes('onrender.com'),
        `GET /api/copilot/status preserves exact 4-key contract for ${role}`
      );
    }

    const resAdminStatus = await fetch(`${baseUrl}/api/copilot/status`, {
      headers: { Authorization: 'Bearer jwt-super-admin-valid' },
    });
    const adminStatusBody = (await resAdminStatus.json()) as Record<string, any>;
    assert(
      resAdminStatus.status === 200 &&
        adminStatusBody.role === 'super_admin' &&
        typeof adminStatusBody.metrics?.activeRequests === 'number' &&
        typeof adminStatusBody.metrics?.maxConcurrency === 'number' &&
        typeof adminStatusBody.metrics?.trackedUsers === 'number' &&
        !JSON.stringify(adminStatusBody).includes('onrender.com'),
      'GET /api/copilot/status preserves Super Admin metrics without exposing RAG URL'
    );
  });

  // Missing or invalid RAG_API_BASE_URL in real env preserves existing Gemini Copilot behavior
  const prevRagUrl = process.env.RAG_API_BASE_URL;
  try {
    delete process.env.RAG_API_BASE_URL;
    let unconfiguredGeminiCalls = 0;
    const unconfiguredRouter = createCopilotRouter({
      geminiService: new GeminiCopilotService({}, async () => {
        unconfiguredGeminiCalls++;
        return 'Fallback-free existing Gemini response when RAG is unset.';
      }),
      tokenVerifier: mockTokenVerifier,
      usageController: new InMemoryUsageController(),
      repositoryBundle: testRepos,
    });

    await withServer(unconfiguredRouter, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/api/copilot/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer jwt-soc-analyst-valid',
        },
        body: JSON.stringify({ prompt: 'What is Zero Trust architecture in cybersecurity?' }),
      });
      const body = (await res.json()) as Record<string, any>;
      assert(
        res.status === 200 &&
          unconfiguredGeminiCalls === 1 &&
          body.model === 'gemini-3.1-flash-lite',
        'Missing RAG_API_BASE_URL preserves existing Gemini Copilot behavior'
      );
    });

    process.env.RAG_API_BASE_URL = 'not-a-valid-url';
    let invalidConfigGeminiCalls = 0;
    const invalidConfigRouter = createCopilotRouter({
      geminiService: new GeminiCopilotService({}, async () => {
        invalidConfigGeminiCalls++;
        return 'Gemini response when RAG URL is invalid.';
      }),
      tokenVerifier: mockTokenVerifier,
      usageController: new InMemoryUsageController(),
      repositoryBundle: testRepos,
    });

    await withServer(invalidConfigRouter, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/api/copilot/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer jwt-soc-analyst-valid',
        },
        body: JSON.stringify({ prompt: 'What is Zero Trust architecture in cybersecurity?' }),
      });
      assert(
        res.status === 200 && invalidConfigGeminiCalls === 1,
        'Invalid RAG_API_BASE_URL safely preserves existing Gemini Copilot behavior'
      );
    });
  } finally {
    if (prevRagUrl === undefined) delete process.env.RAG_API_BASE_URL;
    else process.env.RAG_API_BASE_URL = prevRagUrl;
  }

  // Rate limiting on RAG branch
  let rlRagCalls = 0;
  const rlRagClient: IRagClient = {
    isConfigured: () => true,
    getBaseUrl: () => 'https://kryptrion-rag-api.onrender.com',
    getEndpointUrl: () => 'https://kryptrion-rag-api.onrender.com/api/v1/chat',
    getModelName: () => 'kryptrion-rag',
    query: async () => {
      rlRagCalls++;
      return {
        answer: 'TLS 1.3 eliminates legacy ciphers.',
        sources: [{ source: 'tls-rfc8446.pdf', page: 1 }],
        retrieved_chunks: 1,
      };
    },
  };
  const rlUsage = new InMemoryUsageController({
    maxConcurrentRequests: 5,
    maxRequestsPerMinutePerUser: 2,
  });
  const rlRouter = createCopilotRouter({
    geminiService: mockGeminiService,
    ragClient: rlRagClient,
    tokenVerifier: mockTokenVerifier,
    usageController: rlUsage,
    repositoryBundle: testRepos,
  });

  await withServer(rlRouter, async (baseUrl) => {
    const r1 = await fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-soc-analyst-valid',
      },
      body: JSON.stringify({ prompt: 'How does TLS 1.3 handshake work?' }),
    });
    const r2 = await fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-soc-analyst-valid',
      },
      body: JSON.stringify({ prompt: 'How does TLS 1.3 handshake work?' }),
    });
    const r3 = await fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-soc-analyst-valid',
      },
      body: JSON.stringify({ prompt: 'How does TLS 1.3 handshake work?' }),
    });
    const b3 = (await r3.json()) as { code?: string };
    assert(
      r1.status === 200 &&
        r2.status === 200 &&
        r3.status === 429 &&
        b3.code === 'RATE_LIMIT_EXCEEDED' &&
        Boolean(r3.headers.get('Retry-After')) &&
        rlRagCalls === 2 &&
        rlUsage.getMetrics().activeRequests === 0,
      'Per-user rate limit blocks excess RAG requests with 429 and Retry-After before hitting RAG'
    );
  });

  // Concurrency saturation + guaranteed finally release on concurrent RAG requests
  let releaseFirstRag!: () => void;
  const firstRagGate = new Promise<void>((resolve) => {
    releaseFirstRag = resolve;
  });
  let inFlightStarted!: () => void;
  const inFlightReady = new Promise<void>((resolve) => {
    inFlightStarted = resolve;
  });

  const concRagClient: IRagClient = {
    isConfigured: () => true,
    getBaseUrl: () => 'https://kryptrion-rag-api.onrender.com',
    getEndpointUrl: () => 'https://kryptrion-rag-api.onrender.com/api/v1/chat',
    getModelName: () => 'kryptrion-rag',
    query: async () => {
      inFlightStarted();
      await firstRagGate;
      return {
        answer: 'Concurrency test answer.',
        sources: [],
        retrieved_chunks: 1,
      };
    },
  };
  const concUsage = new InMemoryUsageController({
    maxConcurrentRequests: 1,
    maxRequestsPerMinutePerUser: 20,
  });
  const concRouter = createCopilotRouter({
    geminiService: mockGeminiService,
    ragClient: concRagClient,
    tokenVerifier: mockTokenVerifier,
    usageController: concUsage,
    repositoryBundle: testRepos,
  });

  await withServer(concRouter, async (baseUrl) => {
    const req1Promise = fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-soc-analyst-valid',
      },
      body: JSON.stringify({ prompt: 'Explain the principle of least privilege in cybersecurity' }),
    });
    await inFlightReady;

    const req2 = await fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer jwt-sec-eng-valid',
      },
      body: JSON.stringify({ prompt: 'Explain the principle of least privilege in cybersecurity' }),
    });
    const req2Body = (await req2.json()) as { code?: string };

    releaseFirstRag();
    const req1 = await req1Promise;

    assert(
      req1.status === 200 &&
        req2.status === 503 &&
        req2Body.code === 'CONCURRENCY_LIMIT_REACHED' &&
        concUsage.getMetrics().activeRequests === 0,
      'Concurrency limit returns 503 when saturated and always releases slot in finally'
    );
  });

  // Production dependency-injection guard rejects injected ragClient, tokenVerifier, repositoryBundle
  const prevNodeEnv = process.env.NODE_ENV;
  try {
    process.env.NODE_ENV = 'production';

    let ragInjectBlocked = false;
    try {
      createCopilotRouter({ ragClient: rlRagClient });
    } catch (err: unknown) {
      ragInjectBlocked =
        err instanceof Error &&
        err.message.includes('Test dependency injection') &&
        err.message.includes('ragClient');
    }

    let verifierInjectBlocked = false;
    try {
      createCopilotRouter({ tokenVerifier: mockTokenVerifier });
    } catch (err: unknown) {
      verifierInjectBlocked = err instanceof Error && err.message.includes('Test dependency injection');
    }

    let repoInjectBlocked = false;
    try {
      createCopilotRouter({ repositoryBundle: testRepos });
    } catch (err: unknown) {
      repoInjectBlocked = err instanceof Error && err.message.includes('Test dependency injection');
    }

    assert(
      ragInjectBlocked && verifierInjectBlocked && repoInjectBlocked,
      'Production dependency-injection guard strictly forbids ragClient, tokenVerifier, and repositoryBundle'
    );
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
  }

  // Direct predicate sanity check for order-independence
  assert(
    shouldRouteToExternalRag({
      ragClientConfigured: true,
      resolvedContextType: 'general_soc',
      prompt: 'Explain SPF, DKIM, and DMARC email authentication protocols',
      userRole: 'soc_analyst',
    }) === true &&
      shouldRouteToExternalRag({
        ragClientConfigured: false,
        resolvedContextType: 'general_soc',
        prompt: 'Explain SPF, DKIM, and DMARC email authentication protocols',
        userRole: 'soc_analyst',
      }) === false,
    'shouldRouteToExternalRag predicate is pure and deterministic'
  );

  console.log('\n======================================================');
  console.log(`HYBRID RAG REGRESSION TEST RESULTS: ${passed} passed, ${failed} failed`);
  console.log('======================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

runHybridRagTests().catch((err) => {
  console.error('Fatal Hybrid RAG test runner error:', err);
  process.exit(1);
});
