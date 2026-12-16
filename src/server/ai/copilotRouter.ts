/**
 * CyberOps SOC — Server-Side Copilot API Router
 *
 * Exposes POST /api/copilot/chat and GET /api/copilot/status with strict authentication,
 * rate-limiting, input validation, role isolation, automatic intent detection, RAG retrieval,
 * and safe error handling.
 */

import crypto from 'node:crypto';
import { Router, Response } from 'express';
import {
  authenticateCopilotRequest,
  AuthenticatedRequest,
  isSupabaseAuthConfigured,
  TokenVerifier,
} from './copilotAuth';
import { CopilotContextAssembler } from './copilotContextAssembler';
import {
  GeminiAuthError,
  GeminiBadGatewayError,
  GeminiCopilotService,
  GeminiNotFoundError,
  GeminiPermissionError,
  GeminiRateLimitError,
  GeminiTimeoutError,
  GeminiUnavailableError,
} from './geminiClient';
import {
  IUsageController,
  defaultUsageController,
  InMemoryUsageController,
} from './copilotUsageControl';
import {
  CopilotChatRequest,
  CopilotChatResponse,
  CopilotContextType,
  CopilotBaseStatusResponse,
  CopilotAdminStatusResponse,
  ExternalRagSource,
} from './types';
import {
  DEFAULT_RAG_READY_QUICK_PROBE_TIMEOUT_MS,
  ExternalRagClient,
  IRagClient,
  RagAuthError,
  RagClientError,
  RagMalformedResponseError,
  RagNotFoundError,
  RagPermissionError,
  RagRateLimitError,
  RagTimeoutError,
  RagUnavailableError,
  RagWarmingUpError,
  redactRagSensitiveData,
} from './ragClient';
import {
  CircuitBreakerConfig,
  CircuitBreakerState,
  CircuitOpenError,
  ClientDisconnectedError,
  ClassifiedUpstreamError,
  CopilotDiagnosticLogger,
  CopilotErrorCategory,
  CopilotProviderName,
  ProviderCircuitBreaker,
  RetryPolicyConfig,
  emitCopilotDiagnostic,
  executeWithResilience,
  isQuotaExhaustionText,
  isTransientNetworkError,
  resolveCorrelationId,
} from './copilotResilience';
import {
  APPLICATION_OR_LIVE_DATA_PATTERNS,
  CopilotIntentDetector,
  DetectedIntentResult,
  extractHostNameFromPrompt,
  isGeneralKnowledgeQuestion,
  isUserDirectoryQuestion,
} from './copilotIntentDetector';
import {
  deduplicateCitations,
  formatAndGroundCopilotResponse,
  maskEmailAddresses,
} from './copilotResponseFormatter';
import { AccessDeniedError, UserRole } from '../../types/auth';
import {
  createRequestScopedRepositories,
  getRepositories,
  RepositoryBundle,
} from '../../repositories';
import { isSupabaseConfigured } from '../../lib/supabaseClient';

const ALLOWED_CONTEXT_TYPES: CopilotContextType[] = [
  'alert_triage',
  'mitre_analysis',
  'remediation_task',
  'platform_health',
  'general_soc',
];

const ENTITY_ID_REGEX = /^[A-Za-z0-9_.-]{1,64}$/;

const COPILOT_ADVISORY_DISCLAIMER =
  'AI Copilot analysis is strictly advisory and requires human verification before operational action.';

export const RAG_ZERO_RETRIEVAL_ABSTENTION =
  'No matching verified evidence was found in the KRYPTRION cybersecurity knowledge base to answer this question. Please rephrase your query or consult an authorized security reference.';

export const RAG_INSUFFICIENT_EVIDENCE_ABSTENTION =
  'Insufficient verified source evidence was returned by the KRYPTRION cybersecurity knowledge base to confirm an answer. To avoid unsupported claims, please rephrase your query or consult an approved security reference document.';

const NON_KNOWLEDGE_CONVERSATIONAL_REGEX =
  /^(?:hi|hello|hey|good\s+(?:morning|afternoon|evening)|thanks?(?:\s+you)?(?:\s+(?:very\s+)?much)?|please\s+help(?:\s+me)?|can\s+you\s+help(?:\s+me)?|what\s+can\s+you\s+do|who\s+are\s+you|tell\s+me\s+more|go\s+on|continue|never\s+mind|nothing\s+else|test(?:ing)?(?:\s+only)?)[!?.]*$/i;

export interface HybridRagRoutingInput {
  ragClientConfigured: boolean;
  resolvedContextType: CopilotContextType;
  explicitEntityId?: string;
  resolvedEntityId?: string;
  prompt: string;
  userRole: UserRole;
  detectedIntent?: DetectedIntentResult;
}

/**
 * Conservative hybrid routing predicate (Approach B):
 * Routes to the external Render RAG backend ONLY when RAG is configured/valid,
 * the query is an unambiguous general cybersecurity knowledge question under `general_soc`,
 * no explicit or resolved entity ID exists, and no live/workspace/account/operational data is requested.
 */
export function shouldRouteToExternalRag(input: HybridRagRoutingInput): boolean {
  if (!input.ragClientConfigured) {
    return false;
  }

  if (input.resolvedContextType !== 'general_soc') {
    return false;
  }

  if (input.explicitEntityId || input.resolvedEntityId) {
    return false;
  }

  const cleanPrompt = (input.prompt || '').trim();
  const isConceptualKnowledge = isGeneralKnowledgeQuestion(cleanPrompt);
  const minLength = isConceptualKnowledge ? 8 : 10;
  if (cleanPrompt.length < minLength) {
    return false;
  }

  const words = cleanPrompt.split(/\s+/).filter(Boolean);
  if (words.length < 3 && !isConceptualKnowledge) {
    return false;
  }

  if (NON_KNOWLEDGE_CONVERSATIONAL_REGEX.test(cleanPrompt)) {
    return false;
  }

  // Run read-only intent verification even when explicit contextType='general_soc' was supplied
  const intent =
    input.detectedIntent ??
    CopilotIntentDetector.detectIntent({
      prompt: cleanPrompt,
      userRole: input.userRole,
      activeEntityId: input.resolvedEntityId,
    });

  if (
    intent.category !== 'general_soc' ||
    intent.isAmbiguous ||
    intent.needsClarification ||
    Boolean(intent.extractedEntityId) ||
    Boolean(intent.extractedHostName) ||
    Boolean(extractHostNameFromPrompt(cleanPrompt))
  ) {
    return false;
  }

  if (APPLICATION_OR_LIVE_DATA_PATTERNS.some((pattern) => pattern.test(cleanPrompt))) {
    return false;
  }

  return true;
}

/**
 * Formats external RAG sources into sanitized, deduplicated citation labels (e.g. `incident-response.pdf (p. 2)`).
 */
export function formatExternalRagCitations(sources: ExternalRagSource[]): string[] {
  const seen = new Set<string>();
  const citations: string[] = [];

  for (const item of sources) {
    const cleanSource = redactRagSensitiveData(item.source)
      .replace(/[\x00-\x1f\x7f]+/g, ' ')
      .trim();
    const cleanPage = redactRagSensitiveData(String(item.page))
      .replace(/[\x00-\x1f\x7f]+/g, ' ')
      .trim();

    if (!cleanSource || !cleanPage) {
      continue;
    }

    const label = `${cleanSource} (p. ${cleanPage})`;
    if (!seen.has(label)) {
      seen.add(label);
      citations.push(label);
    }
  }

  return citations;
}

function buildRequestFingerprint(params: {
  prompt: string;
  contextType: CopilotContextType;
  entityId?: string;
  hostName?: string;
}): string {
  const normalized = [
    params.contextType,
    (params.entityId || '').trim().toUpperCase(),
    (params.hostName || '').trim().toUpperCase(),
    params.prompt.trim().replace(/\s+/g, ' ').toLowerCase(),
  ].join('|');
  return crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 32);
}

function classifyRagError(err: unknown): ClassifiedUpstreamError {
  if (err instanceof RagAuthError) {
    return {
      status: 401,
      code: err.code,
      errorCategory: 'authentication',
      message: err.message,
      retryable: false,
      countsTowardCircuitBreaker: false,
    };
  }
  if (err instanceof RagPermissionError) {
    return {
      status: 403,
      code: err.code,
      errorCategory: 'authorization',
      message: err.message,
      retryable: false,
      countsTowardCircuitBreaker: false,
    };
  }
  if (err instanceof RagNotFoundError) {
    return {
      status: 404,
      code: err.code,
      errorCategory: 'not_found',
      message: err.message,
      retryable: false,
      countsTowardCircuitBreaker: false,
    };
  }
  if (err instanceof RagRateLimitError) {
    const isQuota = err.code === 'QUOTA_EXHAUSTED' || err.retryable === false;
    return {
      status: 429,
      code: err.code,
      errorCategory: isQuota ? 'quota_exhausted' : 'rate_limit',
      message: err.message,
      retryable: !isQuota,
      countsTowardCircuitBreaker: !isQuota,
      retryAfterSeconds: err.retryAfterSeconds,
    };
  }
  if (err instanceof RagMalformedResponseError) {
    return {
      status: 502,
      code: err.code,
      errorCategory: 'bad_gateway',
      message: err.message,
      retryable: true,
      countsTowardCircuitBreaker: true,
    };
  }
  if (err instanceof RagWarmingUpError) {
    return {
      status: 503,
      code: err.code,
      errorCategory: 'service_unavailable',
      message: err.message,
      retryable: false,
      countsTowardCircuitBreaker: false,
      retryAfterSeconds: err.retryAfterSeconds ?? 15,
    };
  }
  if (err instanceof RagTimeoutError) {
    return {
      status: 504,
      code: err.code,
      errorCategory: 'timeout',
      message: err.message,
      // Never auto-retry timed-out POST /api/v1/chat calls (prevents retry-stacking)
      retryable: false,
      countsTowardCircuitBreaker: true,
    };
  }
  if (err instanceof RagUnavailableError) {
    const isConfigError = /not configured|invalid server URL/i.test(err.message);
    return {
      status: 503,
      code: err.code,
      errorCategory: 'service_unavailable',
      message: err.message,
      retryable: !isConfigError,
      countsTowardCircuitBreaker: !isConfigError,
    };
  }
  if (err instanceof RagClientError) {
    return {
      status: err.status,
      code: err.code,
      errorCategory: err.status >= 500 ? 'service_unavailable' : 'internal',
      message: err.message,
      retryable: err.retryable ?? err.status >= 500,
      countsTowardCircuitBreaker: err.status >= 500,
      retryAfterSeconds: err.retryAfterSeconds,
    };
  }
  if (isTransientNetworkError(err)) {
    return {
      status: 503,
      code: 'RAG_UNAVAILABLE',
      errorCategory: 'network',
      message: 'Knowledge service is temporarily unreachable due to a network interruption. Please retry shortly.',
      retryable: true,
      countsTowardCircuitBreaker: true,
    };
  }
  return {
    status: 500,
    code: 'INTERNAL_COPILOT_ERROR',
    errorCategory: 'internal',
    message: 'An internal error occurred while querying the knowledge service.',
    retryable: false,
    countsTowardCircuitBreaker: false,
  };
}

function classifyGeminiError(err: unknown): ClassifiedUpstreamError {
  if (err instanceof GeminiAuthError) {
    return {
      status: 401,
      code: err.code,
      errorCategory: 'authentication',
      message: err.message,
      retryable: false,
      countsTowardCircuitBreaker: false,
    };
  }
  if (err instanceof GeminiPermissionError) {
    return {
      status: 403,
      code: err.code,
      errorCategory: 'authorization',
      message: err.message,
      retryable: false,
      countsTowardCircuitBreaker: false,
    };
  }
  if (err instanceof GeminiNotFoundError) {
    return {
      status: 404,
      code: err.code,
      errorCategory: 'not_found',
      message: err.message,
      retryable: false,
      countsTowardCircuitBreaker: false,
    };
  }
  if (err instanceof GeminiRateLimitError) {
    const isQuota = err.code === 'QUOTA_EXHAUSTED' || !err.retryable;
    return {
      status: 429,
      code: err.code || 'RATE_LIMIT_EXCEEDED',
      errorCategory: isQuota ? 'quota_exhausted' : 'rate_limit',
      message: err.message,
      retryable: !isQuota,
      countsTowardCircuitBreaker: !isQuota,
      retryAfterSeconds: err.retryAfterSeconds,
    };
  }
  if (err instanceof GeminiBadGatewayError) {
    return {
      status: 502,
      code: err.code,
      errorCategory: 'bad_gateway',
      message: err.message,
      retryable: true,
      countsTowardCircuitBreaker: true,
    };
  }
  if (err instanceof GeminiTimeoutError) {
    return {
      status: 504,
      code: err.code || 'MODEL_TIMEOUT',
      errorCategory: 'timeout',
      message: err.message,
      retryable: true,
      countsTowardCircuitBreaker: true,
    };
  }
  if (err instanceof GeminiUnavailableError) {
    const statusCode =
      typeof err.status === 'number' && err.status >= 400 && err.status < 600
        ? err.status
        : 503;
    const isContentFiltered = statusCode === 422 || err.code === 'CONTENT_FILTERED';
    const isConfigMissing = /GEMINI_API_KEY is not configured/i.test(err.message);
    if (isContentFiltered) {
      return {
        status: 422,
        code: err.code || 'CONTENT_FILTERED',
        errorCategory: 'validation',
        message: err.message,
        retryable: false,
        countsTowardCircuitBreaker: false,
      };
    }
    if (statusCode === 502) {
      return {
        status: 502,
        code: err.code || 'EMPTY_MODEL_RESPONSE',
        errorCategory: 'bad_gateway',
        message: err.message,
        retryable: true,
        countsTowardCircuitBreaker: true,
      };
    }
    return {
      status: statusCode,
      code: err.code || 'COPILOT_UNAVAILABLE',
      errorCategory: err.code === 'UPSTREAM_NETWORK_ERROR' ? 'network' : 'service_unavailable',
      message: err.message,
      retryable: !isConfigMissing,
      countsTowardCircuitBreaker: !isConfigMissing,
    };
  }

  const message = err instanceof Error ? err.message : String(err);

  if (
    message.includes('503') ||
    message.includes('UNAVAILABLE') ||
    message.includes('high demand') ||
    message.includes('overloaded')
  ) {
    return {
      status: 503,
      code: 'COPILOT_UNAVAILABLE',
      errorCategory: 'service_unavailable',
      message:
        'AI Copilot service is temporarily unavailable: The upstream model is experiencing high demand. Please retry shortly.',
      retryable: true,
      countsTowardCircuitBreaker: true,
    };
  }

  if (
    message.includes('429') ||
    message.includes('RESOURCE_EXHAUSTED') ||
    /rate\s*limit/i.test(message) ||
    /too\s+many\s+requests/i.test(message)
  ) {
    const isQuota = isQuotaExhaustionText(message);
    return {
      status: 429,
      code: isQuota ? 'QUOTA_EXHAUSTED' : 'RATE_LIMIT_EXCEEDED',
      errorCategory: isQuota ? 'quota_exhausted' : 'rate_limit',
      message: isQuota
        ? 'AI Copilot upstream quota or billing limit has been reached. Please contact your administrator or try again later.'
        : 'AI Copilot service rate limit or quota exceeded. Please wait a moment before sending another query.',
      retryable: !isQuota,
      countsTowardCircuitBreaker: !isQuota,
    };
  }

  if (
    message.includes('504') ||
    message.includes('DEADLINE_EXCEEDED') ||
    /\btimeout\b/i.test(message)
  ) {
    return {
      status: 504,
      code: 'MODEL_TIMEOUT',
      errorCategory: 'timeout',
      message: 'Gemini model request timed out after 30 seconds.',
      retryable: true,
      countsTowardCircuitBreaker: true,
    };
  }

  if (isTransientNetworkError(err)) {
    return {
      status: 503,
      code: 'UPSTREAM_NETWORK_ERROR',
      errorCategory: 'network',
      message:
        'AI Copilot service experienced a temporary network error reaching the upstream model. Please retry shortly.',
      retryable: true,
      countsTowardCircuitBreaker: true,
    };
  }

  return {
    status: 500,
    code: 'INTERNAL_COPILOT_ERROR',
    errorCategory: 'internal',
    message: 'An internal error occurred while processing the AI Copilot request.',
    retryable: false,
    countsTowardCircuitBreaker: false,
  };
}

export interface CopilotRouterResilienceOptions {
  retryPolicy?: Partial<RetryPolicyConfig>;
  circuitBreaker?: Partial<CircuitBreakerConfig>;
  diagnosticLogger?: CopilotDiagnosticLogger;
  sleepFn?: (ms: number) => Promise<void>;
  nowFn?: () => number;
  randomFn?: () => number;
}

export interface CopilotRouterOptions {
  geminiService?: GeminiCopilotService;
  ragClient?: IRagClient;
  tokenVerifier?: TokenVerifier;
  usageController?: IUsageController;
  repositoryBundle?: RepositoryBundle;
  resilienceConfig?: CopilotRouterResilienceOptions;
}

export function createCopilotRouter(options: CopilotRouterOptions = {}): Router {
  if (
    process.env.NODE_ENV === 'production' &&
    (options.tokenVerifier || options.repositoryBundle || options.ragClient)
  ) {
    throw new Error(
      '[CyberOps SOC Security Error] Test dependency injection (tokenVerifier / repositoryBundle / ragClient) is strictly forbidden in production.'
    );
  }

  const router = Router();
  const gemini = options.geminiService || new GeminiCopilotService();
  const ragClient: IRagClient = options.ragClient || new ExternalRagClient();
  const usage = options.usageController || defaultUsageController;
  const resilience = options.resilienceConfig || {};
  const nowFn = resilience.nowFn ?? (() => Date.now());
  const ragCircuitBreaker = new ProviderCircuitBreaker(resilience.circuitBreaker, nowFn);
  const geminiCircuitBreaker = new ProviderCircuitBreaker(resilience.circuitBreaker, nowFn);

  // Apply cryptographic session authentication
  router.use(authenticateCopilotRequest(options.tokenVerifier));

  // Diagnostic status endpoint for copilot configuration
  router.get('/status', (req: AuthenticatedRequest, res: Response) => {
    try {
      const user = req.user;
      if (!user) {
        res.status(401).json({ error: 'Unauthenticated caller.', code: 'UNAUTHENTICATED' });
        return;
      }

      const activeModel =
        typeof gemini.getModelName === 'function'
          ? gemini.getModelName()
          : process.env.COPILOT_MODEL || 'gemini-3.1-flash-lite';

      const baseStatus: CopilotBaseStatusResponse = {
        status: 'online',
        modelConfigured: gemini.isConfigured(),
        role: user.role,
        model: activeModel,
      };

      // Detailed metrics are exposed ONLY to super_admin in alignment with platform administration scope.
      // Operational roles (soc_analyst, security_engineer, it_operations) strictly receive minimal status fields.
      if (user.role === 'super_admin') {
        const adminStatus: CopilotAdminStatusResponse = {
          ...baseStatus,
          metrics: usage.getMetrics(),
        };
        res.status(200).json(adminStatus);
        return;
      }

      res.status(200).json(baseStatus);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Unknown status check error';
      const geminiRedacted =
        typeof gemini.redactSensitiveData === 'function'
          ? gemini.redactSensitiveData(message)
          : message;
      const sanitizedStatusErr = maskEmailAddresses(
        redactRagSensitiveData(geminiRedacted)
      ).replace(/key=[A-Za-z0-9_-]+/g, 'key=[REDACTED]');
      const userIdForLog = req.user?.id || 'anonymous';
      console.error(
        `[KRYPTRION Copilot Status Error] [userId=${userIdForLog}]:`,
        sanitizedStatusErr
      );
      res.status(500).json({
        error: 'An internal error occurred while retrieving Copilot status.',
        code: 'COPILOT_STATUS_ERROR',
      });
    }
  });

  // Authenticated RAG readiness check endpoint (supports quick check and ?wait=1 cold-start wait).
  // Never forwards user JWTs to the Render /health/ready endpoint and never exposes RAG_API_BASE_URL.
  router.get('/rag-ready', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
    const requestId = resolveCorrelationId(req.headers['x-request-id']);
    res.setHeader('X-Request-Id', requestId);

    const user = req.user;
    if (!user) {
      res.status(401).json({ error: 'Unauthenticated caller.', code: 'UNAUTHENTICATED', requestId });
      return;
    }

    if (!ragClient.isConfigured()) {
      res.status(200).json({ configured: false, ready: false, requestId });
      return;
    }

    const waitMode = req.query?.wait === '1' || req.query?.wait === 'true';
    const openStatus = ragCircuitBreaker.getOpenBlockStatus();
    if (openStatus.blocked) {
      if (waitMode) {
        const retryAfter = openStatus.retryAfterSeconds ?? 15;
        res.setHeader('Retry-After', String(retryAfter));
        res.status(503).json({
          error:
            'The knowledge service is temporarily in cooldown after repeated failures. Please retry shortly.',
          code: 'CIRCUIT_OPEN',
          errorCategory: 'service_unavailable',
          retryAfterSeconds: retryAfter,
          requestId,
        });
        return;
      }
      res.status(200).json({ configured: true, ready: false, requestId });
      return;
    }

    const disconnectController = new AbortController();
    const handleResponseClose = () => {
      if (!res.writableEnded) {
        disconnectController.abort();
      }
    };
    res.on('close', handleResponseClose);

    try {
      if (waitMode) {
        if (typeof ragClient.ensureReady === 'function') {
          await ragClient.ensureReady({ signal: disconnectController.signal });
        } else if (typeof ragClient.probeReadyOnce === 'function') {
          const ok = await ragClient.probeReadyOnce({ signal: disconnectController.signal });
          if (!ok) {
            throw new RagWarmingUpError();
          }
        }
        if (!res.writableEnded && !res.headersSent) {
          res.status(200).json({ configured: true, ready: true, requestId });
        }
        return;
      }

      const ready =
        typeof ragClient.checkQuickReady === 'function'
          ? await ragClient.checkQuickReady({
              signal: disconnectController.signal,
              timeoutMs: DEFAULT_RAG_READY_QUICK_PROBE_TIMEOUT_MS,
            })
          : typeof ragClient.probeReadyOnce === 'function'
            ? await ragClient.probeReadyOnce({
                signal: disconnectController.signal,
                timeoutMs: DEFAULT_RAG_READY_QUICK_PROBE_TIMEOUT_MS,
              })
            : true;

      if (!res.writableEnded && !res.headersSent) {
        res.status(200).json({ configured: true, ready, requestId });
      }
    } catch (err: unknown) {
      if (err instanceof ClientDisconnectedError || disconnectController.signal.aborted) {
        return;
      }
      if (err instanceof RagWarmingUpError) {
        const retryAfter = err.retryAfterSeconds ?? 15;
        if (!res.writableEnded && !res.headersSent) {
          res.setHeader('Retry-After', String(retryAfter));
          res.status(503).json({
            error: err.message,
            code: err.code,
            errorCategory: 'service_unavailable',
            retryAfterSeconds: retryAfter,
            requestId,
          });
        }
        return;
      }
      if (!res.writableEnded && !res.headersSent) {
        res.status(200).json({ configured: true, ready: false, requestId });
      }
    } finally {
      res.off('close', handleResponseClose);
    }
  });

  // Main Copilot chat query endpoint
  router.post('/chat', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
    const requestStartedAt = nowFn();
    const requestId = resolveCorrelationId(req.headers['x-request-id']);
    res.setHeader('X-Request-Id', requestId);

    const user = req.user;
    const roleForDiag: UserRole | 'anonymous' = user?.role ?? 'anonymous';

    // Track premature client disconnection so upstream calls abort cleanly and slots are released
    const disconnectController = new AbortController();
    const handleResponseClose = () => {
      if (!res.writableEnded) {
        disconnectController.abort();
      }
    };
    let closeListenerAttached = false;

    const cleanupCloseListener = () => {
      if (!closeListenerAttached) return;
      closeListenerAttached = false;
      if (typeof res.off === 'function') {
        res.off('close', handleResponseClose);
      } else if (typeof res.removeListener === 'function') {
        res.removeListener('close', handleResponseClose);
      }
    };

    const canWriteResponse = () => !res.writableEnded && !res.destroyed && !res.headersSent;

    const respondWithError = (params: {
      status: number;
      code: string;
      errorCategory: CopilotErrorCategory;
      error: string;
      provider: CopilotProviderName;
      retryCount?: number;
      circuitState?: CircuitBreakerState;
      retryAfterSeconds?: number;
      requiredPermission?: string;
    }) => {
      emitCopilotDiagnostic(
        {
          event: 'copilot_request',
          timestamp: new Date(nowFn()).toISOString(),
          requestId,
          role: roleForDiag,
          provider: params.provider,
          status: params.status,
          errorCategory: params.errorCategory,
          code: params.code,
          latencyMs: Math.max(0, nowFn() - requestStartedAt),
          retryCount: params.retryCount ?? 0,
          circuitState: params.circuitState ?? 'closed',
          outcome: 'error',
        },
        resilience.diagnosticLogger
      );

      if (!canWriteResponse()) {
        return;
      }

      if (params.retryAfterSeconds && params.retryAfterSeconds > 0) {
        res.setHeader('Retry-After', params.retryAfterSeconds);
      }

      res.status(params.status).json({
        error: params.error,
        code: params.code,
        errorCategory: params.errorCategory,
        requestId,
        ...(params.retryAfterSeconds ? { retryAfterSeconds: params.retryAfterSeconds } : {}),
        ...(params.requiredPermission ? { requiredPermission: params.requiredPermission } : {}),
      });
    };

    if (!user) {
      respondWithError({
        status: 401,
        code: 'UNAUTHENTICATED',
        errorCategory: 'authentication',
        error: 'Unauthenticated caller.',
        provider: 'router',
      });
      return;
    }

    // 1. Validate request body
    const body = req.body as Partial<CopilotChatRequest>;
    if (!body || typeof body !== 'object') {
      respondWithError({
        status: 400,
        code: 'INVALID_BODY',
        errorCategory: 'validation',
        error: 'Invalid request body: Expected JSON object with prompt and contextType.',
        provider: 'router',
      });
      return;
    }

    const { prompt, contextType, entityId, hostName } = body;

    // Validate prompt
    if (typeof prompt !== 'string' || prompt.trim().length === 0) {
      respondWithError({
        status: 400,
        code: 'EMPTY_PROMPT',
        errorCategory: 'validation',
        error: 'Validation error: "prompt" must be a non-empty string.',
        provider: 'router',
      });
      return;
    }

    if (prompt.length > 2000) {
      respondWithError({
        status: 400,
        code: 'PROMPT_TOO_LONG',
        errorCategory: 'validation',
        error: 'Validation error: "prompt" exceeds maximum allowed length of 2000 characters.',
        provider: 'router',
      });
      return;
    }

    // Resolve contextType (explicit valid type OR automatic intent detection)
    let resolvedContextType: CopilotContextType;
    let resolvedEntityId = entityId;
    let effectiveExplicitEntityId = entityId;
    let resolvedHostName = typeof hostName === 'string' && hostName.trim() ? hostName.trim() : undefined;
    let detectedIntent: DetectedIntentResult | undefined;

    if (contextType !== undefined && contextType !== null && (contextType as any) !== 'auto') {
      if (!ALLOWED_CONTEXT_TYPES.includes(contextType as CopilotContextType)) {
        respondWithError({
          status: 400,
          code: 'INVALID_CONTEXT_TYPE',
          errorCategory: 'validation',
          error: `Validation error: "contextType" must be one of: ${ALLOWED_CONTEXT_TYPES.join(', ')}.`,
          provider: 'router',
        });
        return;
      }
      resolvedContextType = contextType as CopilotContextType;
      if (!resolvedHostName) {
        resolvedHostName = extractHostNameFromPrompt(prompt);
      }
    } else {
      // Automatic intent and context detection from prompt & active context
      detectedIntent = CopilotIntentDetector.detectIntent({
        prompt,
        userRole: user.role,
        activeEntityId: entityId,
      });
      resolvedContextType = detectedIntent.category;
      if (detectedIntent.extractedEntityId) {
        resolvedEntityId = detectedIntent.extractedEntityId;
      }
      if (!resolvedHostName && detectedIntent.extractedHostName) {
        resolvedHostName = detectedIntent.extractedHostName;
      }

      // Prevent a stale workspace selection (e.g., an open ALT-* alert in the drawer) from blocking
      // an unambiguous general cybersecurity question or causing a bogus lookup in another category.
      // Never strip operational entity IDs for super_admin so isolation checks remain strictly enforced.
      if (user.role !== 'super_admin' && resolvedEntityId) {
        const isTaskEntity = /^TSK-/i.test(resolvedEntityId);
        const isAlertEntity = /^ALT-/i.test(resolvedEntityId);
        const isMitreEntity = /^(?:T\d{4}(?:\.\d{3})?|TA\d{4})$/i.test(resolvedEntityId);

        if (resolvedContextType === 'general_soc' && isGeneralKnowledgeQuestion(prompt)) {
          resolvedEntityId = undefined;
          effectiveExplicitEntityId = undefined;
        } else if (resolvedContextType === 'remediation_task' && !isTaskEntity) {
          resolvedEntityId = undefined;
        } else if (resolvedContextType === 'alert_triage' && (isTaskEntity || isMitreEntity)) {
          resolvedEntityId = undefined;
        } else if (resolvedContextType === 'mitre_analysis' && (isAlertEntity || isTaskEntity)) {
          resolvedEntityId = undefined;
        }
      }
    }

    // Validate entityId format if provided or extracted
    if (resolvedEntityId !== undefined) {
      if (typeof resolvedEntityId !== 'string' || !ENTITY_ID_REGEX.test(resolvedEntityId)) {
        respondWithError({
          status: 400,
          code: 'INVALID_ENTITY_ID',
          errorCategory: 'validation',
          error: 'Validation error: "entityId" must be an alphanumeric identifier of 1-64 characters.',
          provider: 'router',
        });
        return;
      }
    }

    // Validate hostName format if provided or extracted
    if (resolvedHostName !== undefined && !ENTITY_ID_REGEX.test(resolvedHostName)) {
      resolvedHostName = undefined;
    }

    const requestFingerprint = buildRequestFingerprint({
      prompt,
      contextType: resolvedContextType,
      entityId: resolvedEntityId,
      hostName: resolvedHostName,
    });

    // 2a. Duplicate In-Flight Submission & Per-User Concurrency Protection
    let inFlightAcquired = false;
    if (typeof usage.acquireInFlightRequest === 'function') {
      const inFlightCheck = usage.acquireInFlightRequest(user.id, requestFingerprint);
      if (!inFlightCheck.allowed) {
        respondWithError({
          status: inFlightCheck.status ?? 429,
          code: inFlightCheck.code || 'DUPLICATE_REQUEST_IN_FLIGHT',
          errorCategory: 'rate_limit',
          error:
            inFlightCheck.reason ||
            'An identical Copilot request is already in progress. Please wait for it to finish.',
          provider: 'router',
          retryAfterSeconds: inFlightCheck.retryAfterSeconds ?? 2,
        });
        return;
      }
      inFlightAcquired = true;
    }

    let slotAcquired = false;
    let activeProvider: CopilotProviderName = 'router';

    try {
      if (typeof res.on === 'function') {
        res.on('close', handleResponseClose);
        closeListenerAttached = true;
      }

      // 2b. Evaluate Per-User Sliding-Window Rate Limits
      const limitCheck = usage.evaluateUserLimits(user.id);
      if (!limitCheck.allowed) {
        respondWithError({
          status: 429,
          code: limitCheck.code || 'RATE_LIMIT_EXCEEDED',
          errorCategory: 'rate_limit',
          error: limitCheck.reason || 'Too many requests.',
          provider: 'router',
          retryAfterSeconds: limitCheck.retryAfterSeconds,
        });
        return;
      }

      // 3. Acquire Global Concurrency Slot
      slotAcquired = usage.acquireConcurrency();
      if (!slotAcquired) {
        respondWithError({
          status: 503,
          code: 'CONCURRENCY_LIMIT_REACHED',
          errorCategory: 'service_unavailable',
          error:
            'AI Copilot service is currently processing maximum concurrent requests. Please retry shortly.',
          provider: 'router',
          retryAfterSeconds: 3,
        });
        return;
      }

      // 4. Hybrid Approach B: Conservative routing for general cybersecurity knowledge -> Render RAG
      const useExternalRag = shouldRouteToExternalRag({
        ragClientConfigured: ragClient.isConfigured(),
        resolvedContextType,
        explicitEntityId: effectiveExplicitEntityId,
        resolvedEntityId,
        prompt,
        userRole: user.role,
        detectedIntent,
      });

      if (useExternalRag) {
        activeProvider = 'rag';
        if (!req.accessToken) {
          throw new RagAuthError('Authentication token is required to query the knowledge service.');
        }

        // Short-circuit immediately when the RAG circuit breaker is open (0 upstream calls)
        const openStatus = ragCircuitBreaker.getOpenBlockStatus();
        if (openStatus.blocked) {
          throw new CircuitOpenError('rag', openStatus.retryAfterSeconds ?? 15);
        }

        // Render cold-start readiness gate (90s separate budget, single-flight coalesced, no JWT forwarded).
        // Guarantees POST /api/v1/chat is never sent while the RAG backend is waking up.
        if (typeof ragClient.ensureReady === 'function') {
          await ragClient.ensureReady({ signal: disconnectController.signal });
        }

        const cleanQuestion = prompt.trim();
        const {
          value: ragResult,
          retryCount,
          circuitState,
        } = await executeWithResilience({
          provider: 'rag',
          circuitBreaker: ragCircuitBreaker,
          retryPolicy: resilience.retryPolicy,
          signal: disconnectController.signal,
          operation: () =>
            ragClient.query({
              question: cleanQuestion,
              accessToken: req.accessToken!,
              signal: disconnectController.signal,
            }),
          classifyError: classifyRagError,
          sleepFn: resilience.sleepFn,
          nowFn,
          randomFn: resilience.randomFn,
        });

        const formattedRagCitations = deduplicateCitations(
          formatExternalRagCitations(ragResult.sources)
        );
        const isZeroRetrieval = ragResult.retrieved_chunks === 0;
        const isInsufficientSources =
          !isZeroRetrieval && formattedRagCitations.length === 0;

        let answerText: string;
        let retrievedCitations: string[];
        let retrievedKnowledgeCount: number;
        let evidenceStatus: CopilotChatResponse['evidenceStatus'];

        if (isZeroRetrieval) {
          answerText = RAG_ZERO_RETRIEVAL_ABSTENTION;
          retrievedCitations = [];
          retrievedKnowledgeCount = 0;
          evidenceStatus = 'no_rag_knowledge';
        } else if (isInsufficientSources) {
          answerText = RAG_INSUFFICIENT_EVIDENCE_ABSTENTION;
          retrievedCitations = [];
          retrievedKnowledgeCount = 0;
          evidenceStatus = 'insufficient_or_conflicting';
        } else {
          const groundedRagText = formatAndGroundCopilotResponse(
            ragResult.answer,
            formattedRagCitations
          );
          answerText =
            groundedRagText.length > 0 ? groundedRagText : RAG_INSUFFICIENT_EVIDENCE_ABSTENTION;
          retrievedCitations =
            groundedRagText.length > 0 ? formattedRagCitations : [];
          retrievedKnowledgeCount =
            groundedRagText.length > 0 ? ragResult.retrieved_chunks : 0;
          evidenceStatus =
            groundedRagText.length > 0 ? 'sufficient' : 'insufficient_or_conflicting';
        }

        // Record server-calculated token usage for RAG branch
        const promptTokens = InMemoryUsageController.estimateTokens(cleanQuestion);
        const responseTokens = InMemoryUsageController.estimateTokens(answerText);
        usage.recordTokens(user.id, promptTokens, responseTokens);

        const ragResponsePayload: CopilotChatResponse = {
          response: answerText,
          text: answerText,
          role: user.role,
          contextType: 'general_soc',
          entityId: undefined,
          isAdvisory: true,
          disclaimer: COPILOT_ADVISORY_DISCLAIMER,
          timestamp: new Date(nowFn()).toISOString(),
          model: ragClient.getModelName(),
          requestId,
          detectedIntent: detectedIntent
            ? {
                category: detectedIntent.category,
                confidence: detectedIntent.confidence,
                extractedEntityId: detectedIntent.extractedEntityId,
                reason: detectedIntent.reason,
              }
            : undefined,
          retrievedKnowledgeCount,
          retrievedCitations,
          evidenceStatus,
        };

        emitCopilotDiagnostic(
          {
            event: 'copilot_request',
            timestamp: new Date(nowFn()).toISOString(),
            requestId,
            role: user.role,
            provider: 'rag',
            status: 200,
            errorCategory: 'none',
            code: 'OK',
            latencyMs: Math.max(0, nowFn() - requestStartedAt),
            retryCount,
            circuitState,
            outcome: 'success',
          },
          resilience.diagnosticLogger
        );

        if (canWriteResponse()) {
          res.status(200).json(ragResponsePayload);
        }
        return;
      }

      // 5. Resolve per-request RepositoryBundle (request-scoped caller JWT client in live mode)
      const isLiveAuthenticated = !options.tokenVerifier;
      const requestRepositories: RepositoryBundle = isLiveAuthenticated
        ? (() => {
            if (!req.accessToken || !req.supabaseClient) {
              throw new Error(
                'Request-scoped Supabase client and caller JWT are required for live Copilot requests.'
              );
            }
            return createRequestScopedRepositories(req.accessToken, {
              supabaseClient: req.supabaseClient,
            });
          })()
        : options.repositoryBundle
          ? options.repositoryBundle
          : req.supabaseClient && req.accessToken
            ? createRequestScopedRepositories(req.accessToken, {
                supabaseClient: req.supabaseClient,
              })
            : getRepositories();

      // 6. Assemble Role-Scoped Context with RAG retrieval & injection boundaries
      // Authorization errors (AccessDeniedError) are raised here BEFORE any model call or retry.
      const assembled = await CopilotContextAssembler.assembleContext(
        user,
        {
          prompt,
          contextType: resolvedContextType,
          entityId: resolvedEntityId,
          hostName: resolvedHostName,
        },
        requestRepositories
      );

      // 7. Execute model advisory generation through single-layer resilience wrapper
      activeProvider = 'gemini';
      const {
        value: generationResult,
        retryCount,
        circuitState,
      } = await executeWithResilience({
        provider: 'gemini',
        circuitBreaker: geminiCircuitBreaker,
        retryPolicy: resilience.retryPolicy,
        signal: disconnectController.signal,
        operation: async () => {
          const result = await gemini.generateAdvisory(
            assembled.systemInstruction,
            assembled.assembledContent,
            disconnectController.signal
          );
          if (!result.text || result.text.trim().length === 0) {
            throw new GeminiUnavailableError(
              'The AI Copilot model returned an empty advisory response. Please retry your query.',
              502,
              'EMPTY_MODEL_RESPONSE'
            );
          }
          return result;
        },
        classifyError: classifyGeminiError,
        sleepFn: resilience.sleepFn,
        nowFn,
        randomFn: resilience.randomFn,
      });

      const retrievedCitations = deduplicateCitations(
        assembled.retrievedRecords?.map((r) => r.citationId) || []
      );

      // Deterministic cleanup: remove malformed Markdown artifacts (e.g. stray `*\`),
      // separate concatenated citations, strip citations for unretrieved records,
      // and mask full user email addresses in audit/governance summaries.
      const formattedResponseText = formatAndGroundCopilotResponse(
        generationResult.text,
        retrievedCitations
      );
      const rawFinalText =
        formattedResponseText.length > 0 ? formattedResponseText : generationResult.text.trim();
      const finalResponseText =
        resolvedContextType === 'platform_health' || isUserDirectoryQuestion(prompt)
          ? maskEmailAddresses(rawFinalText)
          : rawFinalText;

      // Record server-calculated token usage
      const promptTokens = InMemoryUsageController.estimateTokens(
        assembled.systemInstruction + assembled.assembledContent
      );
      const responseTokens = InMemoryUsageController.estimateTokens(finalResponseText);
      usage.recordTokens(user.id, promptTokens, responseTokens);

      // 8. Return structured safe response envelope
      const responsePayload: CopilotChatResponse = {
        response: finalResponseText,
        text: finalResponseText,
        role: user.role,
        contextType: resolvedContextType,
        entityId: resolvedEntityId,
        isAdvisory: true,
        disclaimer: generationResult.disclaimer,
        timestamp: new Date(nowFn()).toISOString(),
        model: generationResult.model,
        requestId,
        detectedIntent: detectedIntent
          ? {
              category: detectedIntent.category,
              confidence: detectedIntent.confidence,
              extractedEntityId: detectedIntent.extractedEntityId,
              extractedHostName: detectedIntent.extractedHostName,
              reason: detectedIntent.reason,
            }
          : undefined,
        retrievedKnowledgeCount: retrievedCitations.length,
        retrievedCitations,
        evidenceStatus: assembled.evidenceStatus || 'sufficient',
      };

      emitCopilotDiagnostic(
        {
          event: 'copilot_request',
          timestamp: new Date(nowFn()).toISOString(),
          requestId,
          role: user.role,
          provider: 'gemini',
          status: 200,
          errorCategory: 'none',
          code: 'OK',
          latencyMs: Math.max(0, nowFn() - requestStartedAt),
          retryCount,
          circuitState,
          outcome: 'success',
        },
        resilience.diagnosticLogger
      );

      if (canWriteResponse()) {
        res.status(200).json(responsePayload);
      }
    } catch (err: unknown) {
      const retryCount =
        typeof (err as any)?.__copilotRetryCount === 'number'
          ? (err as any).__copilotRetryCount
          : 0;
      const activeCircuitState: CircuitBreakerState =
        activeProvider === 'rag'
          ? ragCircuitBreaker.getState()
          : activeProvider === 'gemini'
            ? geminiCircuitBreaker.getState()
            : 'closed';

      if (err instanceof ClientDisconnectedError || disconnectController.signal.aborted) {
        emitCopilotDiagnostic(
          {
            event: 'copilot_request',
            timestamp: new Date(nowFn()).toISOString(),
            requestId,
            role: roleForDiag,
            provider: activeProvider,
            status: 499,
            errorCategory: 'network',
            code: 'CLIENT_DISCONNECTED',
            latencyMs: Math.max(0, nowFn() - requestStartedAt),
            retryCount,
            circuitState: activeCircuitState,
            outcome: 'error',
          },
          resilience.diagnosticLogger
        );
        return;
      }

      if (err instanceof AccessDeniedError) {
        respondWithError({
          status: 403,
          code: 'ACCESS_DENIED',
          errorCategory: 'authorization',
          error: err.message,
          provider: 'router',
          retryCount: 0,
          circuitState: 'closed',
          requiredPermission: err.requiredPermission,
        });
        return;
      }

      if (err instanceof CircuitOpenError) {
        respondWithError({
          status: 503,
          code: err.code,
          errorCategory: err.errorCategory,
          error: err.message,
          provider: err.provider,
          retryCount: 0,
          circuitState:
            err.provider === 'rag'
              ? ragCircuitBreaker.getState()
              : geminiCircuitBreaker.getState(),
          retryAfterSeconds: err.retryAfterSeconds,
        });
        return;
      }

      const preClassified = (err as any)?.__copilotClassified as
        | ClassifiedUpstreamError
        | undefined;

      if (preClassified && preClassified.status !== 500) {
        respondWithError({
          status: preClassified.status,
          code: preClassified.code,
          errorCategory: preClassified.errorCategory,
          error: preClassified.message,
          provider: activeProvider,
          retryCount,
          circuitState: activeCircuitState,
          retryAfterSeconds: preClassified.retryAfterSeconds,
          requiredPermission: preClassified.requiredPermission,
        });
        return;
      }

      if (err instanceof RagClientError) {
        const classified = classifyRagError(err);
        respondWithError({
          status: classified.status,
          code: classified.code,
          errorCategory: classified.errorCategory,
          error: classified.message,
          provider: 'rag',
          retryCount,
          circuitState: ragCircuitBreaker.getState(),
          retryAfterSeconds: classified.retryAfterSeconds,
        });
        return;
      }

      if (
        err instanceof GeminiAuthError ||
        err instanceof GeminiPermissionError ||
        err instanceof GeminiNotFoundError ||
        err instanceof GeminiRateLimitError ||
        err instanceof GeminiBadGatewayError ||
        err instanceof GeminiUnavailableError ||
        err instanceof GeminiTimeoutError
      ) {
        const classified = classifyGeminiError(err);
        respondWithError({
          status: classified.status,
          code: classified.code,
          errorCategory: classified.errorCategory,
          error: classified.message,
          provider: 'gemini',
          retryCount,
          circuitState: geminiCircuitBreaker.getState(),
          retryAfterSeconds: classified.retryAfterSeconds,
        });
        return;
      }

      // Defense-in-depth classification for unexpected upstream errors (e.g., Supabase or SDK errors)
      const classifiedFallback = classifyGeminiError(err);
      if (classifiedFallback.status !== 500) {
        respondWithError({
          status: classifiedFallback.status,
          code: classifiedFallback.code,
          errorCategory: classifiedFallback.errorCategory,
          error: classifiedFallback.message,
          provider: activeProvider,
          retryCount,
          circuitState: activeCircuitState,
          retryAfterSeconds: classifiedFallback.retryAfterSeconds,
        });
        return;
      }

      // Sanitize logged message to prevent credential, secret, or email leaks; identify by requestId and internal userId only
      const message = err instanceof Error ? err.message : String(err);
      const geminiRedacted =
        typeof gemini.redactSensitiveData === 'function'
          ? gemini.redactSensitiveData(message)
          : message;
      const sanitized = maskEmailAddresses(
        redactRagSensitiveData(geminiRedacted)
      ).replace(/key=[A-Za-z0-9_-]+/g, 'key=[REDACTED]');
      console.error(
        `[KRYPTRION Copilot Error] [${requestId}] [userId=${user.id}]:`,
        sanitized
      );

      respondWithError({
        status: 500,
        code: 'INTERNAL_COPILOT_ERROR',
        errorCategory: 'internal',
        error: 'An internal error occurred while processing the AI Copilot request.',
        provider: activeProvider,
        retryCount,
        circuitState: activeCircuitState,
      });
    } finally {
      cleanupCloseListener();
      if (slotAcquired) {
        usage.releaseConcurrency();
      }
      if (inFlightAcquired && typeof usage.releaseInFlightRequest === 'function') {
        usage.releaseInFlightRequest(user.id, requestFingerprint);
      }
    }
  });

  return router;
}
