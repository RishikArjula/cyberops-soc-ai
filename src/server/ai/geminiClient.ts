/**
 * CyberOps SOC — Server-Side Gemini AI Client Service
 *
 * Exclusively executes Gemini API calls server-side using @google/genai.
 * Adheres strictly to the Google GenAI SDK guidelines:
 * - Reads GEMINI_API_KEY strictly from process.env.
 * - Sets 'User-Agent': 'aistudio-build' in httpOptions.
 * - Uses 'gemini-3.8-flash' with configurable override.
 * - Applies timeout, secret redaction, and bounded output tokens.
 * - Fails safely with typed errors; NEVER fabricates fake responses when key is missing.
 */

import { GoogleGenAI } from '@google/genai';
import {
  ClientDisconnectedError,
  MAX_RETRY_AFTER_SECONDS,
  isProviderThrottling403,
  isQuotaExhaustionText,
  isTransientNetworkError,
  parseRetryAfterHeader,
} from './copilotResilience';

export class GeminiUnavailableError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(
    message = 'AI Copilot service is temporarily unavailable: The upstream model is experiencing high demand. Please retry shortly.',
    status = 503,
    code = 'COPILOT_UNAVAILABLE'
  ) {
    super(message);
    this.name = 'GeminiUnavailableError';
    this.status = status;
    this.code = code;
  }
}

export class GeminiRateLimitError extends Error {
  public readonly status: number;
  public readonly code: 'RATE_LIMIT_EXCEEDED' | 'QUOTA_EXHAUSTED';
  public readonly retryAfterSeconds?: number;
  public readonly retryable: boolean;

  constructor(
    message = 'AI Copilot service rate limit or quota exceeded. Please wait a moment before retrying.',
    retryAfterSeconds?: number,
    code: 'RATE_LIMIT_EXCEEDED' | 'QUOTA_EXHAUSTED' = 'RATE_LIMIT_EXCEEDED',
    retryable = true
  ) {
    super(message);
    this.name = 'GeminiRateLimitError';
    this.status = 429;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
    this.retryable = retryable;
  }
}

export class GeminiTimeoutError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(message = 'Gemini model request timed out after 30 seconds.') {
    super(message);
    this.name = 'GeminiTimeoutError';
    this.status = 504;
    this.code = 'MODEL_TIMEOUT';
  }
}

export class GeminiAuthError extends Error {
  public readonly status = 401;
  public readonly code = 'GEMINI_AUTH_FAILED';

  constructor(
    message = 'AI Copilot upstream authentication failed. Please contact a platform administrator.'
  ) {
    super(message);
    this.name = 'GeminiAuthError';
  }
}

export class GeminiPermissionError extends Error {
  public readonly status = 403;
  public readonly code = 'GEMINI_PERMISSION_DENIED';

  constructor(
    message = 'AI Copilot upstream model access was denied by provider permissions.'
  ) {
    super(message);
    this.name = 'GeminiPermissionError';
  }
}

export class GeminiNotFoundError extends Error {
  public readonly status = 404;
  public readonly code = 'MODEL_NOT_FOUND';

  constructor(
    message = 'Configured AI Copilot model resource was not found by the upstream provider.'
  ) {
    super(message);
    this.name = 'GeminiNotFoundError';
  }
}

export class GeminiBadGatewayError extends Error {
  public readonly status = 502;
  public readonly code = 'UPSTREAM_BAD_GATEWAY';

  constructor(
    message = 'AI Copilot upstream provider returned an invalid gateway response. Please retry shortly.'
  ) {
    super(message);
    this.name = 'GeminiBadGatewayError';
  }
}

function extractHeaderCaseInsensitive(headers: unknown, headerName: string): string | null {
  if (!headers) return null;
  if (typeof (headers as any).get === 'function') {
    const val = (headers as any).get(headerName) ?? (headers as any).get(headerName.toLowerCase());
    return typeof val === 'string' ? val : null;
  }
  if (typeof headers === 'object') {
    const targetLower = headerName.toLowerCase();
    for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
      if (k.toLowerCase() === targetLower) {
        if (Array.isArray(v)) return typeof v[0] === 'string' ? v[0] : null;
        return typeof v === 'string' ? v : null;
      }
    }
  }
  return null;
}

function extractRetryAfterFromProviderError(
  err: unknown,
  message: string
): { rawHeader: string | null; retryAfterSeconds?: number } {
  const errObj = err as any;
  const rawHeader =
    extractHeaderCaseInsensitive(errObj?.headers, 'Retry-After') ??
    extractHeaderCaseInsensitive(errObj?.response?.headers, 'Retry-After');

  const parsedHeader = parseRetryAfterHeader(rawHeader);
  if (parsedHeader !== undefined) {
    return { rawHeader, retryAfterSeconds: parsedHeader };
  }

  // Gemini SDK error payloads sometimes include `"retryDelay": "12s"` or `retry in 12.5s`
  const retryDelayMatch =
    message.match(/"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"/i) ||
    message.match(/\bretry\s+(?:in|after)\s+(\d+(?:\.\d+)?)\s*(?:s|sec|seconds)\b/i);
  if (retryDelayMatch) {
    const parsedSec = Math.ceil(Number.parseFloat(retryDelayMatch[1]));
    if (Number.isFinite(parsedSec) && parsedSec > 0) {
      return {
        rawHeader,
        retryAfterSeconds: Math.min(parsedSec, MAX_RETRY_AFTER_SECONDS),
      };
    }
  }

  return { rawHeader, retryAfterSeconds: undefined };
}

/**
 * Safely extracts non-empty text from a @google/genai GenerateContentResponse.
 * Handles both the .text getter and direct inspection of candidate content parts,
 * gracefully ignoring thought/reasoning blocks while recovering substantive text.
 */
export function extractGeneratedText(response: any): string {
  if (!response) return '';

  // 1. Primary getter from @google/genai GenerateContentResponse
  if (typeof response.text === 'string' && response.text.trim().length > 0) {
    return response.text.trim();
  }

  // 2. Candidate inspection: iterate parts in candidates
  if (response.candidates && Array.isArray(response.candidates) && response.candidates.length > 0) {
    for (const candidate of response.candidates) {
      if (candidate.content && Array.isArray(candidate.content.parts)) {
        // Collect non-thought text parts
        const nonThought = candidate.content.parts.filter(
          (p: any) => typeof p.text === 'string' && !p.thought
        );
        const partsToUse = nonThought.length > 0 ? nonThought : candidate.content.parts;
        const joined = partsToUse
          .map((p: any) => (typeof p.text === 'string' ? p.text : ''))
          .join('')
          .trim();
        if (joined.length > 0) {
          return joined;
        }
      }
    }
  }

  return '';
}

export interface GeminiClientOptions {
  apiKey?: string;
  modelName?: string;
  timeoutMs?: number;
  maxOutputTokens?: number;
}

export interface CopilotGenerationResult {
  text: string;
  model: string;
  disclaimer: string;
}

export type ModelGenerator = (
  systemInstruction: string,
  userContent: string,
  signal?: AbortSignal
) => Promise<string>;

export class GeminiCopilotService {
  private client: GoogleGenAI | null = null;
  private readonly apiKey?: string;
  private readonly modelName: string;
  private readonly timeoutMs: number;
  private readonly maxOutputTokens: number;
  private customGenerator?: ModelGenerator;

  constructor(options: GeminiClientOptions = {}, customGenerator?: ModelGenerator) {
    this.modelName = options.modelName || process.env.COPILOT_MODEL || 'gemini-3.1-flash-lite';
    this.timeoutMs = options.timeoutMs || 30000;
    this.maxOutputTokens = options.maxOutputTokens || 2048;
    this.customGenerator = customGenerator;

    const resolvedApiKey = options.apiKey || process.env.GEMINI_API_KEY || process.env.GOOGLE_GENAI_API_KEY;
    this.apiKey = resolvedApiKey?.trim();

    if (this.apiKey && this.apiKey.length > 0) {
      this.client = new GoogleGenAI({
        apiKey: this.apiKey,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          },
        },
      });
    }
  }

  /**
   * Returns the currently configured model identifier.
   */
  public getModelName(): string {
    return this.modelName;
  }

  /**
   * Checks if the Gemini service has a configured API key or test generator.
   */
  public isConfigured(): boolean {
    const hasKey = Boolean(this.apiKey && this.apiKey.length > 0);
    return Boolean(this.customGenerator || (this.client && hasKey));
  }

  /**
   * Generates advisory response from Gemini model.
   */
  public async generateAdvisory(
    systemInstruction: string,
    assembledContent: string,
    signal?: AbortSignal
  ): Promise<CopilotGenerationResult> {
    // 1. Fail safely if neither custom generator nor client is configured
    if (!this.customGenerator && (!this.client || !this.apiKey || this.apiKey === '')) {
      throw new GeminiUnavailableError(
        'AI Copilot service is unavailable: Server GEMINI_API_KEY is not configured in process.env.'
      );
    }

    if (signal?.aborted) {
      throw new ClientDisconnectedError();
    }

    const abortController = new AbortController();
    let timedOut = false;
    let timeoutId: NodeJS.Timeout | null = null;
    let onCallerAbort: (() => void) | null = null;

    const racePromises: Promise<never>[] = [];

    const timeoutPromise = new Promise<never>((_, reject) => {
      timeoutId = setTimeout(() => {
        timedOut = true;
        abortController.abort();
        reject(new GeminiTimeoutError());
      }, this.timeoutMs);
    });
    racePromises.push(timeoutPromise);

    if (signal) {
      const callerAbortPromise = new Promise<never>((_, reject) => {
        onCallerAbort = () => {
          abortController.abort();
          reject(new ClientDisconnectedError());
        };
        if (signal.aborted) {
          onCallerAbort();
        } else {
          signal.addEventListener('abort', onCallerAbort, { once: true });
        }
      });
      callerAbortPromise.catch(() => {});
      racePromises.push(callerAbortPromise);
    }

    const callPromise = (async (): Promise<string> => {
      try {
        if (this.customGenerator) {
          return await this.customGenerator(systemInstruction, assembledContent, abortController.signal);
        }

        const response = await this.client!.models.generateContent({
          model: this.modelName,
          contents: assembledContent,
          config: {
            systemInstruction,
            maxOutputTokens: this.maxOutputTokens,
            temperature: 0.2, // Low temperature for high-precision analytical answers
            abortSignal: abortController.signal,
          },
        });

        // Detect safety filter blocks
        const firstCandidate = response.candidates?.[0];
        if (firstCandidate?.finishReason === 'SAFETY') {
          throw new GeminiUnavailableError(
            'Model output was filtered by safety policies for the requested security telemetry. Please rephrase your query.',
            422,
            'CONTENT_FILTERED'
          );
        }

        const extracted = extractGeneratedText(response);
        if (!extracted || extracted.trim().length === 0) {
          throw new GeminiUnavailableError(
            'The AI model completed the request but returned an empty response. Please retry your query.',
            502,
            'EMPTY_MODEL_RESPONSE'
          );
        }

        return extracted;
      } catch (err: unknown) {
        if (signal?.aborted && !timedOut) {
          throw new ClientDisconnectedError();
        }
        if (timedOut || abortController.signal.aborted) {
          throw new GeminiTimeoutError();
        }
        throw err;
      }
    })();

    try {
      const rawText = await Promise.race([callPromise, ...racePromises]);
      const sanitizedText = this.redactSensitiveData(rawText);

      if (!sanitizedText || sanitizedText.trim().length === 0) {
        throw new GeminiUnavailableError(
          'The AI model completed the request but returned an empty response. Please retry your query.',
          502,
          'EMPTY_MODEL_RESPONSE'
        );
      }

      return {
        text: sanitizedText,
        model: this.modelName,
        disclaimer:
          'AI Copilot analysis is strictly advisory and requires human verification before operational action.',
      };
    } catch (err: unknown) {
      if (
        err instanceof ClientDisconnectedError ||
        err instanceof GeminiTimeoutError ||
        err instanceof GeminiUnavailableError ||
        err instanceof GeminiRateLimitError ||
        err instanceof GeminiAuthError ||
        err instanceof GeminiPermissionError ||
        err instanceof GeminiNotFoundError ||
        err instanceof GeminiBadGatewayError
      ) {
        throw err;
      }

      const message = err instanceof Error ? err.message : String(err);
      const status = (err as any)?.status || (err as any)?.statusCode || (err as any)?.response?.status;
      const { rawHeader: retryAfterHeader, retryAfterSeconds } = extractRetryAfterFromProviderError(
        err,
        message
      );

      // Classify 401 / Authentication / Invalid API Key
      if (
        status === 401 ||
        /\b(401|UNAUTHENTICATED|API_KEY_INVALID|invalid\s+api\s+key)\b/i.test(message)
      ) {
        throw new GeminiAuthError();
      }

      // Classify 403 / Permission Denied vs Provider-Specific 403 Rate-Limit Throttling
      if (status === 403 || /\b(403|PERMISSION_DENIED)\b/i.test(message)) {
        if (isProviderThrottling403(message, retryAfterHeader)) {
          if (isQuotaExhaustionText(message)) {
            throw new GeminiRateLimitError(
              'AI Copilot upstream quota or billing limit has been exhausted. Please try again later or contact your administrator.',
              retryAfterSeconds,
              'QUOTA_EXHAUSTED',
              false
            );
          }
          throw new GeminiRateLimitError(
            'AI Copilot upstream provider is temporarily throttling requests. Please wait a moment before retrying.',
            retryAfterSeconds,
            'RATE_LIMIT_EXCEEDED',
            true
          );
        }
        throw new GeminiPermissionError();
      }

      // Classify 404 / Model or Resource Not Found
      if (status === 404 || /\b(404|NOT_FOUND)\b/i.test(message)) {
        throw new GeminiNotFoundError();
      }

      // Classify 429 / RESOURCE_EXHAUSTED / Rate Limit vs Non-Retryable Quota Exhaustion
      if (
        status === 429 ||
        message.includes('429') ||
        message.includes('RESOURCE_EXHAUSTED') ||
        /rate\s*limit/i.test(message) ||
        /too\s+many\s+requests/i.test(message)
      ) {
        if (isQuotaExhaustionText(message)) {
          throw new GeminiRateLimitError(
            'AI Copilot upstream quota or billing limit has been reached. Please contact your administrator or try again later.',
            retryAfterSeconds,
            'QUOTA_EXHAUSTED',
            false
          );
        }
        throw new GeminiRateLimitError(
          'AI Copilot service rate limit reached. Please wait a moment before sending another query.',
          retryAfterSeconds,
          'RATE_LIMIT_EXCEEDED',
          true
        );
      }

      // Classify 504 / Gateway Timeout / Deadline Exceeded
      if (
        status === 504 ||
        message.includes('504') ||
        message.includes('DEADLINE_EXCEEDED')
      ) {
        throw new GeminiTimeoutError('Gemini model request timed out after 30 seconds.');
      }

      // Classify 502 / Bad Gateway
      if (status === 502 || /\b(502|Bad Gateway)\b/i.test(message)) {
        throw new GeminiBadGatewayError();
      }

      // Classify 503 / Service Unavailable / High Demand
      if (
        status === 503 ||
        message.includes('503') ||
        message.includes('UNAVAILABLE') ||
        message.includes('high demand') ||
        message.includes('overloaded') ||
        message.includes('Service Unavailable')
      ) {
        throw new GeminiUnavailableError(
          'AI Copilot service is temporarily unavailable: The upstream model is experiencing high demand. Please retry shortly.'
        );
      }

      // Classify transient network/transport failures
      if (isTransientNetworkError(err)) {
        throw new GeminiUnavailableError(
          'AI Copilot service experienced a temporary network error reaching the upstream model. Please retry shortly.',
          503,
          'UPSTREAM_NETWORK_ERROR'
        );
      }

      const sanitized = this.redactSensitiveData(message);
      throw new Error(`Gemini generation failed: ${sanitized}`);
    } finally {
      // Clean up timer and caller abort listener immediately when callPromise completes or errors
      if (timeoutId !== null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      if (signal && onCallerAbort) {
        signal.removeEventListener('abort', onCallerAbort);
      }
      // Attach no-op error handler to callPromise to suppress unhandled rejections if provider errors after timeout/abort
      callPromise.catch(() => {});
    }
  }

  /**
   * Redacts accidental reflections of secrets, tokens, or credentials from output.
   */
  public redactSensitiveData(text: string): string {
    if (!text) return '';

    return text
      // Redact Bearer authorization tokens
      .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED_TOKEN]')
      // Redact JWT tokens (header.payload.signature)
      .replace(/eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g, '[REDACTED_JWT_TOKEN]')
      // Redact Supabase publishable & secret keys
      .replace(/sb_publishable_[a-zA-Z0-9_-]{20,}/g, '[REDACTED_SUPABASE_KEY]')
      .replace(/sb_secret_[a-zA-Z0-9_-]{20,}/g, '[REDACTED_SUPABASE_KEY]')
      // Redact Google / Gemini API keys (AIza...)
      .replace(/AIza[0-9A-Za-z-_]{35}/g, '[REDACTED_API_KEY]')
      // Redact key=... query or config secrets
      .replace(/([?&]key=)[^&\s"']+/gi, '$1[REDACTED]')
      .replace(/(?<![A-Za-z0-9_])key=[^&\s"']+/gi, 'key=[REDACTED]')
      // Redact connection strings with passwords
      .replace(/postgres(?:ql)?:\/\/[^:]+:[^@]+@/g, 'postgresql://[REDACTED_CREDENTIALS]@');
  }
}
