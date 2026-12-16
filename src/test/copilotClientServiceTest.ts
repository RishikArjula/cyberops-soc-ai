/**
 * KRYPTRION — Focused Unit Tests for copilotClientService.ts
 *
 * Verifies strict HTTP 2xx application/json response validation and safe
 * transient error mapping (`503 UPSTREAM_UNAVAILABLE`) for non-JSON, HTML,
 * empty, or malformed 2xx payloads while preserving all existing auth,
 * request, timeout, abort, and HTTP 401/403/502/503/504 error behaviors.
 *
 * Strictly uses a mocked XMLHttpRequest (zero external network calls).
 */

import {
  sendCopilotMessage,
  fetchCopilotStatus,
  checkCopilotRagReadiness,
  CopilotClientError,
} from '../services/copilotClientService';
import type { CopilotChatResponse, CopilotStatusResponse } from '../server/ai/types';

let passed = 0;
let failed = 0;

function assert(condition: boolean, name: string, detail?: string): void {
  if (condition) {
    passed++;
    console.log(`  [PASS] ${name}`);
  } else {
    failed++;
    console.error(`  [FAIL] ${name}${detail ? ` -> ${detail}` : ''}`);
  }
}

interface MockXhrScenario {
  mode?: 'load' | 'error' | 'timeout' | 'abort_midflight';
  status?: number;
  responseText?: string;
  headers?: Record<string, string>;
}

interface CapturedXhrRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | null | undefined;
  timeout: number;
}

const EXPECTED_UPSTREAM_MESSAGE =
  'The AI service is temporarily unavailable. Please retry shortly.';

const TEST_FAKE_TOKEN = 'test-session-token-not-a-real-secret';

const SAMPLE_CHAT_RESPONSE: CopilotChatResponse = {
  response: 'Phishing is a social engineering attack targeting credentials.',
  text: 'Phishing is a social engineering attack targeting credentials.',
  role: 'soc_analyst',
  contextType: 'general_soc',
  isAdvisory: true,
  disclaimer:
    'AI Copilot analysis is strictly advisory and requires human verification before operational action.',
  timestamp: '2026-12-03T20:03:00.000Z',
  model: 'kryptrion-rag',
  retrievedKnowledgeCount: 2,
  retrievedCitations: ['phishing-defense-guide.pdf (p. 4)'],
};

const SAMPLE_STATUS_RESPONSE: CopilotStatusResponse = {
  status: 'online',
  modelConfigured: true,
  role: 'soc_analyst',
  model: 'gemini-3.1-flash-lite',
};

const WARMUP_HTML =
  '<!doctype html><html lang="en"><head><title>Starting Server...</title></head><body><h1>Starting Server...</h1></body></html>';

let nextScenario: MockXhrScenario = { mode: 'load', status: 200, responseText: '{}', headers: {} };
let lastCapturedRequest: CapturedXhrRequest | null = null;

class MockXMLHttpRequest {
  public status = 0;
  public responseText = '';
  public timeout = 0;
  public onload: (() => void) | null = null;
  public onerror: (() => void) | null = null;
  public ontimeout: (() => void) | null = null;
  public onabort: (() => void) | null = null;

  private method = '';
  private url = '';
  private reqHeaders: Record<string, string> = {};
  private resHeaders: Record<string, string> = {};
  private aborted = false;

  open(method: string, url: string) {
    this.method = method;
    this.url = url;
  }

  setRequestHeader(name: string, value: string) {
    this.reqHeaders[name] = value;
  }

  getResponseHeader(name: string): string | null {
    const lower = name.toLowerCase();
    for (const [k, v] of Object.entries(this.resHeaders)) {
      if (k.toLowerCase() === lower) {
        return v;
      }
    }
    return null;
  }

  abort() {
    this.aborted = true;
    this.onabort?.();
  }

  send(body?: string | null) {
    lastCapturedRequest = {
      method: this.method,
      url: this.url,
      headers: { ...this.reqHeaders },
      body,
      timeout: this.timeout,
    };

    const scenario = nextScenario;
    const mode = scenario.mode ?? 'load';

    if (mode === 'error') {
      queueMicrotask(() => {
        if (!this.aborted) this.onerror?.();
      });
      return;
    }

    if (mode === 'timeout') {
      queueMicrotask(() => {
        if (!this.aborted) this.ontimeout?.();
      });
      return;
    }

    if (mode === 'abort_midflight') {
      // Wait for caller AbortSignal to call abort()
      return;
    }

    queueMicrotask(() => {
      if (this.aborted) return;
      this.status = scenario.status ?? 200;
      this.responseText = scenario.responseText ?? '';
      this.resHeaders = { ...(scenario.headers ?? {}) };
      this.onload?.();
    });
  }
}

async function expectClientError(
  fn: () => Promise<unknown>,
  label: string
): Promise<CopilotClientError | null> {
  try {
    await fn();
    assert(false, `${label} threw CopilotClientError`, 'Resolved unexpectedly');
    return null;
  } catch (err: unknown) {
    if (err instanceof CopilotClientError) {
      assert(true, `${label} threw CopilotClientError`);
      return err;
    }
    assert(false, `${label} threw CopilotClientError`, `Unexpected error: ${String(err)}`);
    return null;
  }
}

async function runTests(): Promise<void> {
  console.log('\n=== RUNNING KRYPTRION COPILOT CLIENT SERVICE TESTS ===\n');

  const originalXhr = (globalThis as any).XMLHttpRequest;
  (globalThis as any).XMLHttpRequest = MockXMLHttpRequest;

  try {
    // -----------------------------------------------------------------------
    // Group 1: Valid JSON HTTP 200 responses & preserved request invariants
    // -----------------------------------------------------------------------
    console.log('-- Group 1: Valid JSON HTTP 200 & Request Invariants --');

    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      responseText: JSON.stringify(SAMPLE_CHAT_RESPONSE),
    };

    const chatRes = await sendCopilotMessage(
      { prompt: 'what is phishing', contextType: 'auto' },
      TEST_FAKE_TOKEN
    );

    assert(chatRes.response === SAMPLE_CHAT_RESPONSE.response, 'Valid 200 JSON preserves response text');
    assert(chatRes.model === 'kryptrion-rag', 'Valid 200 JSON preserves model identifier');
    assert(
      Array.isArray(chatRes.retrievedCitations) &&
        chatRes.retrievedCitations[0] === 'phishing-defense-guide.pdf (p. 4)',
      'Valid 200 JSON preserves retrievedCitations'
    );
    assert(lastCapturedRequest?.method === 'POST', 'Preserves POST method');
    assert(lastCapturedRequest?.url === '/api/copilot/chat', 'Preserves same-origin /api/copilot/chat endpoint');
    assert(
      lastCapturedRequest?.headers['Authorization'] === `Bearer ${TEST_FAKE_TOKEN}`,
      'Preserves Supabase Bearer Authorization header'
    );
    assert(
      lastCapturedRequest?.headers['Content-Type'] === 'application/json',
      'Preserves JSON Content-Type request header'
    );
    assert(
      lastCapturedRequest?.body === JSON.stringify({ prompt: 'what is phishing', contextType: 'auto' }),
      'Preserves exact JSON request payload'
    );
    assert(lastCapturedRequest?.timeout === 45_000, 'Preserves 45-second chat timeout');

    // Exact application/json without charset parameter (case-insensitive)
    nextScenario = {
      status: 200,
      headers: { 'content-type': 'Application/JSON' },
      responseText: JSON.stringify(SAMPLE_CHAT_RESPONSE),
    };
    const chatResNoCharset = await sendCopilotMessage(
      { prompt: 'what is cybersecurity', contextType: 'auto' },
      TEST_FAKE_TOKEN
    );
    assert(
      chatResNoCharset.text === SAMPLE_CHAT_RESPONSE.text,
      'Valid 200 JSON accepts Application/JSON without charset'
    );

    // Valid HTTP 200 for fetchCopilotStatus
    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      responseText: JSON.stringify(SAMPLE_STATUS_RESPONSE),
    };
    const statusRes = await fetchCopilotStatus(TEST_FAKE_TOKEN);
    assert(statusRes.status === 'online' && statusRes.modelConfigured === true, 'fetchCopilotStatus accepts valid 200 JSON');
    assert(lastCapturedRequest?.url === '/api/copilot/status', 'fetchCopilotStatus preserves /api/copilot/status endpoint');

    // -----------------------------------------------------------------------
    // Group 2: HTTP 200 with HTML warmup page / non-JSON Content-Type
    // -----------------------------------------------------------------------
    console.log('\n-- Group 2: HTTP 200 HTML Warmup Page & Non-JSON Content-Type --');

    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'text/html' },
      responseText: WARMUP_HTML,
    };
    const htmlChatErr = await expectClientError(
      () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
      'sendCopilotMessage HTTP 200 HTML warmup page'
    );
    assert(htmlChatErr?.status === 503, 'HTML warmup page maps to status 503');
    assert(htmlChatErr?.code === 'UPSTREAM_UNAVAILABLE', 'HTML warmup page maps to code UPSTREAM_UNAVAILABLE');
    assert(htmlChatErr?.message === EXPECTED_UPSTREAM_MESSAGE, 'HTML warmup page uses exact sanitized message');
    assert(
      !htmlChatErr?.message.includes('Starting Server') &&
        !htmlChatErr?.message.includes('<html') &&
        !htmlChatErr?.message.includes(TEST_FAKE_TOKEN),
      'HTML warmup error does not expose response body or token'
    );

    // Valid JSON text served with text/html Content-Type must also be rejected
    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
      responseText: JSON.stringify(SAMPLE_CHAT_RESPONSE),
    };
    const wrongCtErr = await expectClientError(
      () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
      'sendCopilotMessage HTTP 200 with text/html Content-Type'
    );
    assert(
      wrongCtErr?.status === 503 &&
        wrongCtErr?.code === 'UPSTREAM_UNAVAILABLE' &&
        wrongCtErr?.message === EXPECTED_UPSTREAM_MESSAGE,
      'HTTP 200 with non-JSON Content-Type maps to 503 UPSTREAM_UNAVAILABLE'
    );

    // Missing Content-Type header on HTTP 200 must also be rejected
    nextScenario = {
      status: 200,
      headers: {},
      responseText: JSON.stringify(SAMPLE_CHAT_RESPONSE),
    };
    const missingCtErr = await expectClientError(
      () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
      'sendCopilotMessage HTTP 200 with missing Content-Type'
    );
    assert(
      missingCtErr?.status === 503 && missingCtErr?.code === 'UPSTREAM_UNAVAILABLE',
      'HTTP 200 without Content-Type maps to 503 UPSTREAM_UNAVAILABLE'
    );

    // fetchCopilotStatus HTTP 200 HTML warmup page
    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'text/html' },
      responseText: WARMUP_HTML,
    };
    const htmlStatusErr = await expectClientError(
      () => fetchCopilotStatus(TEST_FAKE_TOKEN),
      'fetchCopilotStatus HTTP 200 HTML warmup page'
    );
    assert(
      htmlStatusErr?.status === 503 &&
        htmlStatusErr?.code === 'UPSTREAM_UNAVAILABLE' &&
        htmlStatusErr?.message === EXPECTED_UPSTREAM_MESSAGE,
      'fetchCopilotStatus HTTP 200 HTML warmup page maps to 503 UPSTREAM_UNAVAILABLE'
    );

    // -----------------------------------------------------------------------
    // Group 3: HTTP 200 with empty body
    // -----------------------------------------------------------------------
    console.log('\n-- Group 3: HTTP 200 Empty Body --');

    for (const emptyBody of ['', '   \n\t  ']) {
      nextScenario = {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
        responseText: emptyBody,
      };
      const emptyErr = await expectClientError(
        () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
        `sendCopilotMessage HTTP 200 empty body (${JSON.stringify(emptyBody)})`
      );
      assert(
        emptyErr?.status === 503 &&
          emptyErr?.code === 'UPSTREAM_UNAVAILABLE' &&
          emptyErr?.message === EXPECTED_UPSTREAM_MESSAGE,
        `HTTP 200 empty body (${JSON.stringify(emptyBody)}) maps to 503 UPSTREAM_UNAVAILABLE`
      );
    }

    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
      responseText: '',
    };
    const statusEmptyErr = await expectClientError(
      () => fetchCopilotStatus(TEST_FAKE_TOKEN),
      'fetchCopilotStatus HTTP 200 empty body'
    );
    assert(
      statusEmptyErr?.status === 503 && statusEmptyErr?.code === 'UPSTREAM_UNAVAILABLE',
      'fetchCopilotStatus HTTP 200 empty body maps to 503 UPSTREAM_UNAVAILABLE'
    );

    // -----------------------------------------------------------------------
    // Group 4: HTTP 200 with malformed JSON or non-object JSON
    // -----------------------------------------------------------------------
    console.log('\n-- Group 4: HTTP 200 Malformed JSON --');

    const malformedPayloads = [
      '{"response":"truncated',
      'not-json-at-all-secret-leak-check',
      '[]',
      '"plain-string"',
      'null',
      '12345',
    ];

    for (const badBody of malformedPayloads) {
      nextScenario = {
        status: 200,
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        responseText: badBody,
      };
      const malformedErr = await expectClientError(
        () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
        `sendCopilotMessage HTTP 200 malformed JSON (${badBody.slice(0, 20)})`
      );
      assert(
        malformedErr?.status === 503 &&
          malformedErr?.code === 'UPSTREAM_UNAVAILABLE' &&
          malformedErr?.message === EXPECTED_UPSTREAM_MESSAGE &&
          !malformedErr?.message.includes('secret-leak-check') &&
          !malformedErr?.message.includes(TEST_FAKE_TOKEN),
        `HTTP 200 malformed payload (${badBody.slice(0, 20)}) maps to sanitized 503 UPSTREAM_UNAVAILABLE`
      );
    }

    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
      responseText: '{bad json',
    };
    const statusMalformedErr = await expectClientError(
      () => fetchCopilotStatus(TEST_FAKE_TOKEN),
      'fetchCopilotStatus HTTP 200 malformed JSON'
    );
    assert(
      statusMalformedErr?.status === 503 && statusMalformedErr?.code === 'UPSTREAM_UNAVAILABLE',
      'fetchCopilotStatus HTTP 200 malformed JSON maps to 503 UPSTREAM_UNAVAILABLE'
    );

    // -----------------------------------------------------------------------
    // Group 5: Existing HTTP 401 and 403 behavior preserved
    // -----------------------------------------------------------------------
    console.log('\n-- Group 5: Existing HTTP 401 & 403 Behavior --');

    nextScenario = {
      status: 401,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      responseText: JSON.stringify({
        error: 'Authentication failed: Invalid, expired, or unverified session token.',
        code: 'INVALID_TOKEN',
      }),
    };
    const err401 = await expectClientError(
      () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
      'HTTP 401 JSON'
    );
    assert(
      err401?.status === 401 &&
        err401?.code === 'INVALID_TOKEN' &&
        err401?.message.includes('Invalid, expired, or unverified'),
      'Preserves HTTP 401 status, code, and message'
    );

    nextScenario = {
      status: 403,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      responseText: JSON.stringify({
        error: 'Access denied for role.',
        code: 'ACCESS_DENIED',
        requiredPermission: 'alerts:read',
      }),
    };
    const err403Json = await expectClientError(
      () => sendCopilotMessage({ prompt: 'show alerts', contextType: 'alert_triage' }, TEST_FAKE_TOKEN),
      'HTTP 403 JSON'
    );
    assert(
      err403Json?.status === 403 &&
        err403Json?.code === 'ACCESS_DENIED' &&
        err403Json?.requiredPermission === 'alerts:read',
      'Preserves HTTP 403 status, code, and requiredPermission'
    );

    nextScenario = {
      status: 403,
      headers: { 'Content-Type': 'text/html' },
      responseText: '<html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1></body></html>',
    };
    const err403Html = await expectClientError(
      () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
      'HTTP 403 HTML'
    );
    assert(
      err403Html?.status === 403 &&
        err403Html?.code === 'API_ERROR' &&
        err403Html?.message === 'Copilot request failed with HTTP 403',
      'Preserves HTTP 403 fallback behavior without leaking HTML body'
    );

    // -----------------------------------------------------------------------
    // Group 6: Existing HTTP 502 / 503 / 504 & Abort/Timeout Behavior
    // -----------------------------------------------------------------------
    console.log('\n-- Group 6: Existing HTTP 502/503/504, Retry-After, Timeout & Abort --');

    const upstreamErrorCases: Array<{
      status: number;
      code: string;
      error: string;
      headers?: Record<string, string>;
      expectedRetryAfter?: number;
    }> = [
      {
        status: 502,
        code: 'RAG_MALFORMED_RESPONSE',
        error: 'Knowledge service returned an invalid or unexpected response format. Please retry your query.',
      },
      {
        status: 502,
        code: 'EMPTY_MODEL_RESPONSE',
        error: 'The AI Copilot model returned an empty advisory response. Please retry your query.',
      },
      {
        status: 503,
        code: 'RAG_UNAVAILABLE',
        error: 'Knowledge service is temporarily unavailable. Please retry shortly.',
      },
      {
        status: 504,
        code: 'RAG_TIMEOUT',
        error: 'Knowledge service request timed out before returning a response. Please retry shortly.',
      },
      {
        status: 429,
        code: 'RATE_LIMIT_EXCEEDED',
        error: 'Too many requests.',
        headers: { 'Retry-After': '30' },
        expectedRetryAfter: 30,
      },
    ];

    for (const c of upstreamErrorCases) {
      nextScenario = {
        status: c.status,
        headers: { 'Content-Type': 'application/json', ...(c.headers ?? {}) },
        responseText: JSON.stringify({ error: c.error, code: c.code }),
      };
      const err = await expectClientError(
        () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
        `HTTP ${c.status} ${c.code}`
      );
      assert(
        err?.status === c.status &&
          err?.code === c.code &&
          err?.message === c.error &&
          err?.retryAfterSeconds === c.expectedRetryAfter,
        `Preserves HTTP ${c.status} ${c.code} contract`
      );
    }

    // Non-JSON 502/503/504 preserve original status code and generic message (no body leak)
    for (const status of [502, 503, 504]) {
      nextScenario = {
        status,
        headers: { 'Content-Type': 'text/html' },
        responseText: `<html>Gateway ${status} internal-trace-xyz</html>`,
      };
      const err = await expectClientError(
        () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
        `Non-JSON HTTP ${status}`
      );
      assert(
        err?.status === status &&
          err?.code === 'API_ERROR' &&
          err?.message === `Copilot request failed with HTTP ${status}` &&
          !err?.message.includes('internal-trace-xyz'),
        `Preserves non-JSON HTTP ${status} status without leaking HTML body`
      );
    }

    // Mid-flight AbortSignal cancellation
    const midAbortController = new AbortController();
    nextScenario = { mode: 'abort_midflight' };
    const abortPromise = sendCopilotMessage(
      { prompt: 'what is phishing', contextType: 'auto' },
      TEST_FAKE_TOKEN,
      { signal: midAbortController.signal }
    );
    midAbortController.abort();
    const midAbortErr = await expectClientError(() => abortPromise, 'Mid-flight AbortSignal');
    assert(
      midAbortErr?.status === 0 && midAbortErr?.code === 'REQUEST_ABORTED',
      'Preserves mid-flight AbortSignal cancellation as REQUEST_ABORTED'
    );

    // XHR timeout
    nextScenario = { mode: 'timeout' };
    const timeoutErr = await expectClientError(
      () => sendCopilotMessage({ prompt: 'what is phishing', contextType: 'auto' }, TEST_FAKE_TOKEN),
      'XHR timeout'
    );
    assert(
      timeoutErr?.status === 504 && timeoutErr?.code === 'REQUEST_TIMEOUT',
      'Preserves XHR timeout as 504 REQUEST_TIMEOUT'
    );

    // -------------------------------------------------------------------------
    // 5. checkCopilotRagReadiness quick check, wait mode timeout separation & RAG_WARMING_UP
    // -------------------------------------------------------------------------
    console.log('\n-- 5. RAG Readiness Precheck & Cold-Start Wait Contract --');

    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
      responseText: JSON.stringify({ configured: true, ready: true, requestId: 'req_ready_warm' }),
    };
    const quickWarm = await checkCopilotRagReadiness({ wait: false }, TEST_FAKE_TOKEN);
    assert(
      quickWarm.configured === true &&
        quickWarm.ready === true &&
        lastCapturedRequest?.url === '/api/copilot/rag-ready' &&
        lastCapturedRequest?.timeout === 10_000,
      'Quick readiness check hits GET /api/copilot/rag-ready with 10s timeout and returns ready=true'
    );

    nextScenario = {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
      responseText: JSON.stringify({ configured: true, ready: true, requestId: 'req_ready_wait' }),
    };
    const waitWarm = await checkCopilotRagReadiness({ wait: true }, TEST_FAKE_TOKEN);
    assert(
      waitWarm.configured === true &&
        waitWarm.ready === true &&
        lastCapturedRequest?.url === '/api/copilot/rag-ready?wait=1' &&
        lastCapturedRequest?.timeout === 95_000,
      'Cold-start wait mode hits GET /api/copilot/rag-ready?wait=1 with separate 95s timeout budget'
    );

    nextScenario = {
      status: 503,
      headers: { 'Content-Type': 'application/json', 'Retry-After': '15', 'X-Request-Id': 'req_warm_503' },
      responseText: JSON.stringify({
        error: 'The knowledge service is still waking up after an idle period. Please wait a few seconds and retry your question.',
        code: 'RAG_WARMING_UP',
        errorCategory: 'service_unavailable',
        retryAfterSeconds: 15,
      }),
    };
    const warmingErr = await expectClientError(
      () => checkCopilotRagReadiness({ wait: true }, TEST_FAKE_TOKEN),
      '503 RAG_WARMING_UP'
    );
    assert(
      warmingErr?.status === 503 &&
        warmingErr?.code === 'RAG_WARMING_UP' &&
        warmingErr?.errorCategory === 'service_unavailable' &&
        warmingErr?.retryAfterSeconds === 15 &&
        warmingErr?.requestId === 'req_warm_503',
      'Preserves 503 RAG_WARMING_UP error contract with Retry-After and requestId'
    );

    nextScenario = {
      status: 504,
      headers: { 'Content-Type': 'text/html' },
      responseText: '<html>504 Gateway Timeout proxy-internal-trace</html>',
    };
    const proxyTimeoutErr = await expectClientError(
      () => checkCopilotRagReadiness({ wait: true }, TEST_FAKE_TOKEN),
      'Proxy 504 during readiness wait'
    );
    assert(
      proxyTimeoutErr?.status === 504 &&
        proxyTimeoutErr?.code === 'RAG_READY_ERROR' &&
        proxyTimeoutErr?.errorCategory === 'service_unavailable' &&
        proxyTimeoutErr?.message.includes('retry your question') &&
        !proxyTimeoutErr?.message.includes('proxy-internal-trace'),
      'Maps non-JSON 504 proxy cutoff during readiness wait to temporary RAG_READY_ERROR with retry guidance and zero HTML leak'
    );
  } finally {
    (globalThis as any).XMLHttpRequest = originalXhr;
  }

  console.log(`\n========================================================`);
  console.log(`COPILOT CLIENT SERVICE TEST RESULTS: ${passed} passed, ${failed} failed`);
  console.log(`========================================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Fatal test error:', err);
  process.exit(1);
});
