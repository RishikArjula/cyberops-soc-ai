/**
 * KRYPTRION — Client-Side AI Security Copilot Service
 *
 * Communicates exclusively with the authoritative server-side endpoint:
 *   POST /api/copilot/chat
 *   GET /api/copilot/status
 *
 * Transport: Uses XMLHttpRequest to avoid browser window.fetch wrapper interference in
 * preview iframe environments while preserving exact same-origin paths, Supabase
 * Bearer authentication headers, JSON payloads, timeouts, aborts, and error handling.
 *
 * Security Invariants:
 * 1. Never imports @google/genai or references GEMINI_API_KEY on the client.
 * 2. Extracts JWT bearer tokens strictly from verified Supabase session state.
 * 3. Never sends client-asserted roles or permissions; backend role derivation is authoritative.
 * 4. Fails safely on 401, 403, 429, 503, 504 and network errors without fabricating fake AI text.
 */

import { supabase, isSupabaseConfigured } from '../lib/supabaseClient';
import {
  CopilotChatRequest,
  CopilotChatResponse,
  CopilotStatusResponse,
} from '../server/ai/types';

export interface CopilotApiError {
  status: number;
  code: string;
  message: string;
  errorCategory?: string;
  requestId?: string;
  retryAfterSeconds?: number;
  requiredPermission?: string;
}

export interface CopilotRequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export class CopilotClientError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly errorCategory?: string;
  public readonly requestId?: string;
  public readonly retryAfterSeconds?: number;
  public readonly requiredPermission?: string;

  constructor(error: CopilotApiError) {
    super(error.message);
    this.name = 'CopilotClientError';
    this.status = error.status;
    this.code = error.code;
    this.errorCategory = error.errorCategory;
    this.requestId = error.requestId;
    this.retryAfterSeconds = error.retryAfterSeconds;
    this.requiredPermission = error.requiredPermission;
  }
}

export interface CopilotRagReadinessResponse {
  configured: boolean;
  ready: boolean;
  requestId?: string;
}

const DEFAULT_STATUS_TIMEOUT_MS = 15_000;
const DEFAULT_CHAT_TIMEOUT_MS = 45_000;
const DEFAULT_RAG_READY_CHECK_TIMEOUT_MS = 10_000;
const DEFAULT_RAG_READY_WAIT_TIMEOUT_MS = 95_000;
const MAX_RETRY_AFTER_SECONDS = 3_600;

const UPSTREAM_UNAVAILABLE_ERROR: CopilotApiError = {
  status: 503,
  code: 'UPSTREAM_UNAVAILABLE',
  errorCategory: 'service_unavailable',
  message: 'The AI service is temporarily unavailable. Please retry shortly.',
};

interface XhrJsonResponse {
  status: number;
  payload: Record<string, any>;
  isValidJsonObject: boolean;
  contentTypeHeader: string | null;
  retryAfterHeader: string | null;
  requestIdHeader: string | null;
}

/**
 * Parses an HTTP Retry-After header supporting both integer delta-seconds and HTTP-date formats.
 */
export function parseClientRetryAfterHeader(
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
    const parsed = Number.parseInt(trimmed, 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.min(parsed, MAX_RETRY_AFTER_SECONDS);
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

interface ParsedJsonResult {
  ok: boolean;
  payload: Record<string, any>;
}

function isJsonContentType(contentTypeHeader: string | null): boolean {
  if (!contentTypeHeader) {
    return false;
  }
  const mediaType = contentTypeHeader.split(';')[0]?.trim().toLowerCase();
  return mediaType === 'application/json';
}

function parseJsonObjectSafely(rawText: string): ParsedJsonResult {
  if (!rawText || !rawText.trim()) {
    return { ok: false, payload: {} };
  }
  try {
    const parsed = JSON.parse(rawText);
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { ok: true, payload: parsed as Record<string, any> };
    }
    return { ok: false, payload: {} };
  } catch {
    return { ok: false, payload: {} };
  }
}

function assertValidSuccessJsonResponse(response: XhrJsonResponse): void {
  if (!isJsonContentType(response.contentTypeHeader) || !response.isValidJsonObject) {
    throw new CopilotClientError(UPSTREAM_UNAVAILABLE_ERROR);
  }
}

function executeCopilotXhr(params: {
  method: 'GET' | 'POST';
  url: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  signal?: AbortSignal;
}): Promise<XhrJsonResponse> {
  const { method, url, headers, body, timeoutMs, signal } = params;

  if (signal?.aborted) {
    return Promise.reject(
      new CopilotClientError({
        status: 0,
        code: 'REQUEST_ABORTED',
        message: 'Copilot request was aborted.',
      })
    );
  }

  if (typeof XMLHttpRequest === 'undefined') {
    return Promise.reject(
      new CopilotClientError({
        status: 0,
        code: 'TRANSPORT_UNAVAILABLE',
        message: 'XMLHttpRequest transport is unavailable in this runtime.',
      })
    );
  }

  return new Promise<XhrJsonResponse>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    let settled = false;

    const cleanupAbortListener = () => {
      if (signal) {
        signal.removeEventListener('abort', handleSignalAbort);
      }
    };

    const fail = (error: CopilotApiError) => {
      if (settled) return;
      settled = true;
      cleanupAbortListener();
      reject(new CopilotClientError(error));
    };

    const handleSignalAbort = () => {
      try {
        xhr.abort();
      } catch {
        // Ignore errors from aborting an already-closed XHR
      }
      fail({
        status: 0,
        code: 'REQUEST_ABORTED',
        message: 'Copilot request was aborted.',
      });
    };

    if (signal) {
      signal.addEventListener('abort', handleSignalAbort, { once: true });
    }

    xhr.onload = () => {
      if (settled) return;
      settled = true;
      cleanupAbortListener();

      if (xhr.status === 0) {
        reject(
          new CopilotClientError({
            status: 0,
            code: 'NETWORK_FAILURE',
            message: 'Network error: Unable to reach KRYPTRION Copilot service.',
          })
        );
        return;
      }

      const { ok: isValidJsonObject, payload } = parseJsonObjectSafely(xhr.responseText);
      const contentTypeHeader =
        typeof xhr.getResponseHeader === 'function'
          ? xhr.getResponseHeader('Content-Type')
          : null;
      const retryAfterHeader =
        typeof xhr.getResponseHeader === 'function'
          ? xhr.getResponseHeader('Retry-After')
          : null;
      const requestIdHeader =
        typeof xhr.getResponseHeader === 'function'
          ? xhr.getResponseHeader('X-Request-Id')
          : null;

      resolve({
        status: xhr.status,
        payload,
        isValidJsonObject,
        contentTypeHeader,
        retryAfterHeader,
        requestIdHeader,
      });
    };

    xhr.onerror = () => {
      fail({
        status: 0,
        code: 'NETWORK_FAILURE',
        errorCategory: 'network',
        message: 'Network error: Unable to reach KRYPTRION Copilot service.',
      });
    };

    xhr.ontimeout = () => {
      fail({
        status: 504,
        code: 'REQUEST_TIMEOUT',
        errorCategory: 'timeout',
        message: 'Request timed out while waiting for KRYPTRION Copilot service.',
      });
    };

    xhr.onabort = () => {
      fail({
        status: 0,
        code: 'REQUEST_ABORTED',
        message: 'Copilot request was aborted.',
      });
    };

    try {
      xhr.open(method, url, true);
      if (timeoutMs > 0) {
        xhr.timeout = timeoutMs;
      }

      for (const [headerName, headerValue] of Object.entries(headers)) {
        xhr.setRequestHeader(headerName, headerValue);
      }

      xhr.send(body ?? null);
    } catch {
      fail({
        status: 0,
        code: 'NETWORK_FAILURE',
        message: 'Network error: Unable to reach KRYPTRION Copilot service.',
      });
    }
  });
}

/**
 * Retrieves the current caller's access token from the active session.
 */
export async function getClientAccessToken(): Promise<string | null> {
  if (!isSupabaseConfigured() || !supabase) {
    return null;
  }
  try {
    const { data } = await supabase.auth.getSession();
    return data.session?.access_token || null;
  } catch {
    return null;
  }
}

/**
 * Checks Copilot operational status from GET /api/copilot/status.
 */
export async function fetchCopilotStatus(
  tokenOverride?: string,
  options?: CopilotRequestOptions
): Promise<CopilotStatusResponse> {
  const token = tokenOverride !== undefined ? tokenOverride : await getClientAccessToken();
  const headers: Record<string, string> = {};
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const response = await executeCopilotXhr({
    method: 'GET',
    url: '/api/copilot/status',
    headers,
    timeoutMs: options?.timeoutMs ?? DEFAULT_STATUS_TIMEOUT_MS,
    signal: options?.signal,
  });
  const { status, payload, retryAfterHeader, requestIdHeader } = response;

  if (status < 200 || status >= 300) {
    const headerRetryAfter = parseClientRetryAfterHeader(retryAfterHeader);
    const bodyRetryAfter =
      typeof payload.retryAfterSeconds === 'number' &&
      Number.isFinite(payload.retryAfterSeconds) &&
      payload.retryAfterSeconds > 0
        ? Math.min(Math.ceil(payload.retryAfterSeconds), MAX_RETRY_AFTER_SECONDS)
        : undefined;
    const retryAfterSeconds = headerRetryAfter ?? bodyRetryAfter;
    const requestId =
      (typeof payload.requestId === 'string' && payload.requestId.trim()) ||
      (typeof requestIdHeader === 'string' && requestIdHeader.trim()) ||
      undefined;

    throw new CopilotClientError({
      status,
      code: payload.code || 'STATUS_ERROR',
      errorCategory: typeof payload.errorCategory === 'string' ? payload.errorCategory : undefined,
      requestId,
      message: payload.error || `Status request failed with HTTP ${status}`,
      retryAfterSeconds,
    });
  }

  assertValidSuccessJsonResponse(response);

  return payload as CopilotStatusResponse;
}

/**
 * Dispatches an advisory chat prompt to POST /api/copilot/chat.
 */
export async function sendCopilotMessage(
  request: CopilotChatRequest,
  tokenOverride?: string,
  options?: CopilotRequestOptions
): Promise<CopilotChatResponse> {
  const token = tokenOverride !== undefined ? tokenOverride : await getClientAccessToken();

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };

  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const response = await executeCopilotXhr({
    method: 'POST',
    url: '/api/copilot/chat',
    headers,
    body: JSON.stringify(request),
    timeoutMs: options?.timeoutMs ?? DEFAULT_CHAT_TIMEOUT_MS,
    signal: options?.signal,
  });
  const { status, payload, retryAfterHeader, requestIdHeader } = response;

  if (status < 200 || status >= 300) {
    const headerRetryAfter = parseClientRetryAfterHeader(retryAfterHeader);
    const bodyRetryAfter =
      typeof payload.retryAfterSeconds === 'number' &&
      Number.isFinite(payload.retryAfterSeconds) &&
      payload.retryAfterSeconds > 0
        ? Math.min(Math.ceil(payload.retryAfterSeconds), MAX_RETRY_AFTER_SECONDS)
        : undefined;
    const retryAfterSeconds = headerRetryAfter ?? bodyRetryAfter;
    const requestId =
      (typeof payload.requestId === 'string' && payload.requestId.trim()) ||
      (typeof requestIdHeader === 'string' && requestIdHeader.trim()) ||
      undefined;

    throw new CopilotClientError({
      status,
      code: payload.code || 'API_ERROR',
      errorCategory: typeof payload.errorCategory === 'string' ? payload.errorCategory : undefined,
      requestId,
      message: payload.error || `Copilot request failed with HTTP ${status}`,
      retryAfterSeconds,
      requiredPermission: payload.requiredPermission,
    });
  }

  assertValidSuccessJsonResponse(response);

  return payload as CopilotChatResponse;
}

/**
 * Checks whether the external RAG knowledge backend is warm (quick probe) or waits
 * for cold-start readiness (`wait: true`, bounded by the server's 90-second warmup budget).
 * Uses a separate timeout budget from chat requests so Render cold starts never consume chat timeout.
 */
export async function checkCopilotRagReadiness(
  options?: CopilotRequestOptions & { wait?: boolean },
  tokenOverride?: string
): Promise<CopilotRagReadinessResponse> {
  const token = tokenOverride !== undefined ? tokenOverride : await getClientAccessToken();
  const headers: Record<string, string> = {};
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const waitMode = Boolean(options?.wait);
  const url = waitMode ? '/api/copilot/rag-ready?wait=1' : '/api/copilot/rag-ready';
  const defaultTimeout = waitMode
    ? DEFAULT_RAG_READY_WAIT_TIMEOUT_MS
    : DEFAULT_RAG_READY_CHECK_TIMEOUT_MS;

  const response = await executeCopilotXhr({
    method: 'GET',
    url,
    headers,
    timeoutMs: options?.timeoutMs ?? defaultTimeout,
    signal: options?.signal,
  });
  const { status, payload, retryAfterHeader, requestIdHeader } = response;

  if (status < 200 || status >= 300) {
    const headerRetryAfter = parseClientRetryAfterHeader(retryAfterHeader);
    const bodyRetryAfter =
      typeof payload.retryAfterSeconds === 'number' &&
      Number.isFinite(payload.retryAfterSeconds) &&
      payload.retryAfterSeconds > 0
        ? Math.min(Math.ceil(payload.retryAfterSeconds), MAX_RETRY_AFTER_SECONDS)
        : undefined;
    const retryAfterSeconds = headerRetryAfter ?? bodyRetryAfter;
    const requestId =
      (typeof payload.requestId === 'string' && payload.requestId.trim()) ||
      (typeof requestIdHeader === 'string' && requestIdHeader.trim()) ||
      undefined;

    const isTransientProxyStatus = status === 502 || status === 503 || status === 504;
    throw new CopilotClientError({
      status,
      code: payload.code || 'RAG_READY_ERROR',
      errorCategory:
        typeof payload.errorCategory === 'string'
          ? payload.errorCategory
          : isTransientProxyStatus
            ? 'service_unavailable'
            : undefined,
      requestId,
      message:
        payload.error ||
        (isTransientProxyStatus
          ? 'The knowledge service is still starting up or temporarily unreachable. Please wait a few seconds and retry your question.'
          : `Knowledge readiness check failed with HTTP ${status}`),
      retryAfterSeconds,
    });
  }

  assertValidSuccessJsonResponse(response);

  return {
    configured: Boolean(payload.configured),
    ready: Boolean(payload.ready),
    requestId: typeof payload.requestId === 'string' ? payload.requestId : undefined,
  };
}
