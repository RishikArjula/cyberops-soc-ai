/**
 * CyberOps SOC — Server-Side Copilot Concurrency & Usage Controls
 *
 * Architecture for request concurrency bounding, rate limiting, and token accounting.
 *
 * DESIGN & AUDIT DISCLOSURES:
 * - Concurrency bounding and sliding-window rate tracking are implemented in-process (in-memory).
 * - Full multi-instance atomic rate-limiting, daily quotas, and persistent token accounting require
 *   an external transactional datastore (such as Redis or PostgreSQL usage tables).
 * - Token estimations are calculated server-side; client-reported token counts are NEVER trusted.
 */

export interface UsageEvaluation {
  allowed: boolean;
  reason?: string;
  retryAfterSeconds?: number;
  code?: string;
  status?: number;
}

export interface IUsageController {
  acquireConcurrency(): boolean;
  releaseConcurrency(): void;
  evaluateUserLimits(userId: string): UsageEvaluation;
  acquireInFlightRequest?(userId: string, fingerprint: string): UsageEvaluation;
  releaseInFlightRequest?(userId: string, fingerprint: string): void;
  recordTokens(userId: string, estimatedPromptTokens: number, estimatedResponseTokens: number): void;
  getMetrics(): {
    activeRequests: number;
    maxConcurrency: number;
    trackedUsers: number;
  };
}

export interface UsageControllerConfig {
  maxConcurrentRequests: number;
  maxConcurrentPerUser: number;
  maxRequestsPerMinutePerUser: number;
  requestTimeoutMs: number;
}

export const DEFAULT_USAGE_CONTROLLER_CONFIG: UsageControllerConfig = {
  maxConcurrentRequests: 5,
  maxConcurrentPerUser: 2,
  maxRequestsPerMinutePerUser: 20,
  requestTimeoutMs: 30000,
};

export class InMemoryUsageController implements IUsageController {
  private activeRequests = 0;
  private readonly config: UsageControllerConfig;
  private userRequestTimestamps: Map<string, number[]> = new Map();
  private userTokenUsage: Map<string, { promptTokens: number; responseTokens: number }> = new Map();
  private activeRequestsPerUser: Map<string, number> = new Map();
  private inFlightFingerprints: Map<string, number> = new Map();

  constructor(config: Partial<UsageControllerConfig> = {}) {
    this.config = { ...DEFAULT_USAGE_CONTROLLER_CONFIG, ...config };
  }

  /**
   * Attempts to acquire a global concurrency slot for an in-flight model request.
   */
  public acquireConcurrency(): boolean {
    if (this.activeRequests >= this.config.maxConcurrentRequests) {
      return false;
    }
    this.activeRequests++;
    return true;
  }

  /**
   * Releases an acquired global concurrency slot upon request completion or error.
   */
  public releaseConcurrency(): void {
    if (this.activeRequests > 0) {
      this.activeRequests--;
    }
  }

  /**
   * Prevents duplicate simultaneous submissions of the same prompt by the same user
   * and bounds concurrent in-flight AI calls per user.
   */
  public acquireInFlightRequest(userId: string, fingerprint: string): UsageEvaluation {
    const dedupeKey = `${userId}:${fingerprint}`;
    if ((this.inFlightFingerprints.get(dedupeKey) || 0) > 0) {
      return {
        allowed: false,
        status: 429,
        code: 'DUPLICATE_REQUEST_IN_FLIGHT',
        retryAfterSeconds: 2,
        reason:
          'An identical Copilot request is already being processed. Please wait for it to complete.',
      };
    }

    const userActive = this.activeRequestsPerUser.get(userId) || 0;
    if (userActive >= this.config.maxConcurrentPerUser) {
      return {
        allowed: false,
        status: 429,
        code: 'USER_CONCURRENCY_LIMIT_REACHED',
        retryAfterSeconds: 3,
        reason: `You already have ${this.config.maxConcurrentPerUser} active Copilot requests in progress. Please wait for one to finish before sending another.`,
      };
    }

    this.activeRequestsPerUser.set(userId, userActive + 1);
    this.inFlightFingerprints.set(dedupeKey, 1);
    return { allowed: true };
  }

  /**
   * Releases per-user in-flight and duplicate-submission tracking upon request settlement.
   */
  public releaseInFlightRequest(userId: string, fingerprint: string): void {
    const dedupeKey = `${userId}:${fingerprint}`;
    const currentFp = this.inFlightFingerprints.get(dedupeKey) || 0;
    if (currentFp <= 1) {
      this.inFlightFingerprints.delete(dedupeKey);
    } else {
      this.inFlightFingerprints.set(dedupeKey, currentFp - 1);
    }

    const currentUserActive = this.activeRequestsPerUser.get(userId) || 0;
    if (currentUserActive <= 1) {
      this.activeRequestsPerUser.delete(userId);
    } else {
      this.activeRequestsPerUser.set(userId, currentUserActive - 1);
    }
  }

  /**
   * Evaluates user sliding-window rate limits.
   */
  public evaluateUserLimits(userId: string): UsageEvaluation {
    const now = Date.now();
    const windowMs = 60 * 1000; // 1 minute sliding window
    const cutoff = now - windowMs;

    const timestamps = this.userRequestTimestamps.get(userId) || [];
    const validTimestamps = timestamps.filter((t) => t > cutoff);

    if (validTimestamps.length >= this.config.maxRequestsPerMinutePerUser) {
      const oldestInWindow = validTimestamps[0];
      const retryAfter = Math.ceil((oldestInWindow + windowMs - now) / 1000);
      return {
        allowed: false,
        status: 429,
        code: 'RATE_LIMIT_EXCEEDED',
        reason: `Rate limit exceeded. Maximum ${this.config.maxRequestsPerMinutePerUser} requests per minute allowed.`,
        retryAfterSeconds: Math.max(1, retryAfter),
      };
    }

    validTimestamps.push(now);
    this.userRequestTimestamps.set(userId, validTimestamps);

    return { allowed: true };
  }

  /**
   * Records server-estimated token consumption.
   * Client-reported values are never accepted.
   */
  public recordTokens(
    userId: string,
    estimatedPromptTokens: number,
    estimatedResponseTokens: number
  ): void {
    const current = this.userTokenUsage.get(userId) || { promptTokens: 0, responseTokens: 0 };
    this.userTokenUsage.set(userId, {
      promptTokens: current.promptTokens + Math.max(0, estimatedPromptTokens),
      responseTokens: current.responseTokens + Math.max(0, estimatedResponseTokens),
    });
  }

  /**
   * Estimates token count based on standard English/code heuristic (approx 4 characters per token).
   */
  public static estimateTokens(text: string): number {
    if (!text) return 0;
    return Math.ceil(text.length / 4);
  }

  public getMetrics() {
    return {
      activeRequests: this.activeRequests,
      maxConcurrency: this.config.maxConcurrentRequests,
      trackedUsers: this.userRequestTimestamps.size,
    };
  }
}

export const defaultUsageController = new InMemoryUsageController();
