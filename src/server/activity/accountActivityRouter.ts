/**
 * KRYPTRION — Server-Side Account Activity API Router
 *
 * Exposes verified endpoints under /api/account-activity/*:
 * - POST /sessions/login
 * - POST /sessions/logout
 * - POST /sessions/revoke-others
 * - POST /sessions/revoke-all
 * - POST /security/change-password
 * - POST /security/complete-recovery
 *
 * Security Guarantees:
 * 1. Requires valid "Authorization: Bearer <token>" header.
 * 2. Explicitly rejects any client attempt to spoof actor identity or role in the request body
 *    (userId, user_id, actorId, actor_id, actorRole, actor_role, role) with HTTP 403.
 * 3. Completely ignores x-user-role, x-user-id, or query-string identity parameters.
 * 4. All sensitive writes happen ONLY after server-side cryptographic verification & action execution.
 */

import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'node:crypto';
import {
  AccountActivityService,
  AccountActivityServiceDeps,
  ServiceOperationResult,
} from './accountActivityService';

export interface SecurityEndpointRateLimitOptions {
  maxAttempts?: number;
  windowMs?: number;
}

export interface AccountActivityRouterOptions {
  service?: AccountActivityService;
  deps?: Partial<AccountActivityServiceDeps>;
  securityRateLimit?: SecurityEndpointRateLimitOptions;
}

const DEFAULT_SECURITY_RATE_LIMIT_MAX = 15;
const DEFAULT_SECURITY_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

class SlidingWindowRateLimiter {
  private readonly maxAttempts: number;
  private readonly windowMs: number;
  private readonly buckets = new Map<string, number[]>();

  constructor(options?: SecurityEndpointRateLimitOptions) {
    this.maxAttempts =
      typeof options?.maxAttempts === 'number' && options.maxAttempts > 0
        ? options.maxAttempts
        : DEFAULT_SECURITY_RATE_LIMIT_MAX;
    this.windowMs =
      typeof options?.windowMs === 'number' && options.windowMs > 0
        ? options.windowMs
        : DEFAULT_SECURITY_RATE_LIMIT_WINDOW_MS;
  }

  public consume(key: string): boolean {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const existing = this.buckets.get(key) || [];
    const recent = existing.filter((ts) => ts > cutoff);

    if (recent.length >= this.maxAttempts) {
      this.buckets.set(key, recent);
      return false;
    }

    recent.push(now);
    this.buckets.set(key, recent);

    // Opportunistic bound to avoid unbounded memory growth under churn
    if (this.buckets.size > 2000) {
      for (const [bucketKey, timestamps] of this.buckets.entries()) {
        if (timestamps.length === 0 || timestamps[timestamps.length - 1] <= cutoff) {
          this.buckets.delete(bucketKey);
        }
      }
    }

    return true;
  }
}

const SPOOFED_IDENTITY_KEYS = [
  'userId',
  'user_id',
  'actorId',
  'actor_id',
  'actorRole',
  'actor_role',
  'role',
  'email',
  'eventStatus',
  'event_status',
  'eventType',
  'event_type',
];

function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  return token.length > 0 ? token : null;
}

function buildRateLimitKey(scope: string, req: Request, token: string): string {
  const ip =
    (typeof req.ip === 'string' && req.ip) ||
    req.socket?.remoteAddress ||
    'unknown';
  const digest = crypto
    .createHash('sha256')
    .update(`${scope}:${ip}:${token}`)
    .digest('hex');
  return `${scope}:${digest}`;
}

function detectSpoofingFields(body: unknown): string | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return null;
  }
  const record = body as Record<string, unknown>;
  for (const key of SPOOFED_IDENTITY_KEYS) {
    if (key in record && record[key] !== undefined) {
      return key;
    }
  }
  return null;
}

function sendServiceResult(res: Response, result: ServiceOperationResult): void {
  if (!result.ok) {
    res.status(result.status).json({
      error: result.error || 'Account activity operation failed.',
      code: result.code || 'ACTIVITY_OPERATION_FAILED',
      activityRecorded: result.activityRecorded,
    });
    return;
  }

  res.status(result.status).json({
    success: true,
    activityRecorded: result.activityRecorded,
    duplicate: Boolean(result.duplicate),
    ...(result.accountStatus ? { accountStatus: result.accountStatus } : {}),
  });
}

export function createAccountActivityRouter(
  options: AccountActivityRouterOptions = {}
): Router {
  const router = Router();
  const service = options.service || new AccountActivityService(options.deps);
  const securityLimiter = new SlidingWindowRateLimiter(options.securityRateLimit);

  const guardRequest = (req: Request, res: Response): string | null => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({
        error: 'Authentication required: Missing or malformed Bearer token.',
        code: 'UNAUTHENTICATED',
        activityRecorded: false,
      });
      return null;
    }

    const spoofField = detectSpoofingFields(req.body);
    if (spoofField) {
      res.status(403).json({
        error: `Security policy violation: Client-supplied field "${spoofField}" is forbidden. Identity is derived strictly from the verified session token.`,
        code: 'IDENTITY_SPOOFING_REJECTED',
        activityRecorded: false,
      });
      return null;
    }

    return token;
  };

  router.post(
    '/sessions/login',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = guardRequest(req, res);
        if (!token) return;
        const result = await service.recordVerifiedLogin(token);
        sendServiceResult(res, result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/sessions/logout',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = guardRequest(req, res);
        if (!token) return;
        const result = await service.executeVerifiedLogout(token);
        sendServiceResult(res, result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/sessions/revoke-others',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = guardRequest(req, res);
        if (!token) return;
        const result = await service.executeRevokeOtherSessions(token);
        sendServiceResult(res, result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/sessions/revoke-all',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = guardRequest(req, res);
        if (!token) return;
        const result = await service.executeRevokeAllSessions(token);
        sendServiceResult(res, result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/security/change-password',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = guardRequest(req, res);
        if (!token) return;
        if (!securityLimiter.consume(buildRateLimitKey('change_password', req, token))) {
          res.status(429).json({
            error: 'Too many password change attempts. Please wait a few minutes and try again.',
            code: 'RATE_LIMITED',
            activityRecorded: false,
          });
          return;
        }
        const body = (req.body && typeof req.body === 'object' ? req.body : {}) as {
          currentPassword?: unknown;
          newPassword?: unknown;
          confirmNewPassword?: unknown;
        };
        const result = await service.executeVerifiedPasswordChange(token, body);
        sendServiceResult(res, result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/security/complete-recovery',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = guardRequest(req, res);
        if (!token) return;
        if (!securityLimiter.consume(buildRateLimitKey('complete_recovery', req, token))) {
          res.status(429).json({
            error: 'Too many password reset attempts. Please wait a few minutes and try again.',
            code: 'RATE_LIMITED',
            activityRecorded: false,
          });
          return;
        }
        const body = (req.body && typeof req.body === 'object' ? req.body : {}) as {
          newPassword?: unknown;
          confirmNewPassword?: unknown;
        };
        const result = await service.executeVerifiedPasswordRecovery(token, body);
        sendServiceResult(res, result);
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
