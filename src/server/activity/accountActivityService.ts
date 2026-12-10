/**
 * KRYPTRION — Server-Side Verified Account Activity Service
 *
 * Executes sensitive security/session operations via Supabase Admin/Auth APIs
 * using SUPABASE_SERVICE_ROLE_KEY and writes immutable records to
 * public.account_activity ONLY when verified server-side.
 *
 * Security Invariants:
 * 1. Derives actor identity strictly from cryptographically verified Supabase JWTs.
 * 2. Never logs or stores passwords, JWT tokens, recovery links, signed URLs, or secrets.
 * 3. Fails closed with ACTIVITY_SERVICE_UNCONFIGURED (HTTP 503) if SUPABASE_SERVICE_ROLE_KEY
 *    is missing rather than trusting client-supplied claims.
 * 4. Supports dependency injection for deterministic testing.
 */

import { createClient } from '@supabase/supabase-js';
import {
  isSupabaseConfigured,
  isSupabaseKeyCompatibleWithUrl,
  resolveSupabaseKey,
  resolveSupabaseKeyForUrl,
} from '../../lib/supabaseClient';
import { validatePasswordStrength } from '../../types/auth';
import {
  AccountActivityCategory,
  AccountActivityEventType,
  AccountActivityStatus,
  sanitizeActivityMetadata,
} from '../../types/accountActivity';

export interface VerifiedJwtClaims {
  sub?: string;
  sessionId?: string;
  amrMethods: string[];
  amrTimestamps?: Record<string, number>;
  iat?: number;
}

export interface VerifiedTokenIdentity {
  userId: string;
  email: string;
  accountStatus: string;
  role: string | null;
  recoverySentAt?: string | null;
  claims: VerifiedJwtClaims;
}

export interface AccountActivityInsertRow {
  userId: string;
  eventType: AccountActivityEventType;
  eventCategory: AccountActivityCategory;
  eventDescription: string;
  eventStatus: AccountActivityStatus;
  metadata?: Record<string, unknown>;
}

export interface AccountActivityServiceDeps {
  isServiceRoleConfigured: () => boolean;
  verifyToken: (token: string) => Promise<VerifiedTokenIdentity | null>;
  reauthWithPassword: (
    email: string,
    password: string
  ) => Promise<{ userId?: string; error?: string; status?: number }>;
  updatePasswordById: (
    userId: string,
    newPassword: string
  ) => Promise<{ success: boolean; error?: string; status?: number }>;
  updatePasswordWithRecoveryJwt: (
    token: string,
    expectedUserId: string,
    newPassword: string
  ) => Promise<{ success: boolean; error?: string; status?: number }>;
  signOutJwt: (
    token: string,
    scope: 'global' | 'others' | 'local'
  ) => Promise<{ success: boolean; error?: string; status?: number }>;
  insertActivityRow: (
    row: AccountActivityInsertRow
  ) => Promise<{ inserted: boolean; duplicate?: boolean; error?: string; code?: string }>;
}

export interface ServiceOperationResult {
  ok: boolean;
  status: number;
  code?: string;
  error?: string;
  activityRecorded: boolean;
  duplicate?: boolean;
  accountStatus?: string;
}

/**
 * Extracts non-authoritative token metadata (sub, session_id, amr, iat) strictly AFTER
 * Supabase Auth has cryptographically verified the JWT signature via getUser(token).
 */
export function extractVerifiedJwtClaims(token: string): VerifiedJwtClaims {
  try {
    const parts = token.split('.');
    if (parts.length !== 3 || !parts[1]) {
      return { amrMethods: [] };
    }

    const decoded = Buffer.from(parts[1], 'base64url').toString('utf8');
    const payload = JSON.parse(decoded) as Record<string, unknown>;

    const sub =
      typeof payload.sub === 'string' && payload.sub.trim()
        ? payload.sub.trim()
        : undefined;

    const sessionId =
      typeof payload.session_id === 'string' && payload.session_id.trim()
        ? payload.session_id.trim()
        : undefined;

    const iat =
      typeof payload.iat === 'number' && Number.isFinite(payload.iat)
        ? payload.iat
        : undefined;

    const amrMethods: string[] = [];
    const amrTimestamps: Record<string, number> = {};
    if (Array.isArray(payload.amr)) {
      for (const item of payload.amr) {
        if (typeof item === 'string' && item.trim()) {
          amrMethods.push(item.trim().toLowerCase());
        } else if (
          item &&
          typeof item === 'object' &&
          typeof (item as { method?: unknown }).method === 'string'
        ) {
          const method = String((item as { method: string }).method).trim().toLowerCase();
          amrMethods.push(method);
          const ts = (item as { timestamp?: unknown }).timestamp;
          if (typeof ts === 'number' && Number.isFinite(ts)) {
            amrTimestamps[method] = ts;
          }
        }
      }
    }

    return {
      sub,
      sessionId,
      amrMethods,
      ...(Object.keys(amrTimestamps).length > 0 ? { amrTimestamps } : {}),
      iat,
    };
  } catch {
    return { amrMethods: [] };
  }
}

const RECOVERY_MAX_WINDOW_MS = 24 * 60 * 60 * 1000;
const RECOVERY_CLOCK_SKEW_MS = 60 * 1000;
const NON_RECOVERY_AMR_METHODS = new Set([
  'password',
  'magiclink',
  'oauth',
  'anonymous',
  'sso/saml',
  'web3',
]);

/**
 * Validates whether a cryptographically verified Supabase Auth identity represents
 * a genuine password recovery session.
 *
 * Supabase GoTrue's verify handler issues recovery sessions with `amr: [{ method: "otp", timestamp }]`
 * alongside `user.recovery_sent_at` (while custom/mocked or future GoTrue builds may emit
 * `amr: [{ method: "recovery" }]`). Normal password logins, magiclink logins, OAuth logins,
 * empty-AMR tokens, and unrelated OTP logins without a fresh matching `recovery_sent_at`
 * are strictly rejected.
 */
export function hasVerifiedRecoveryProvenance(
  identity: Pick<VerifiedTokenIdentity, 'claims' | 'recoverySentAt'>,
  nowMs: number = Date.now()
): boolean {
  const methods = identity.claims.amrMethods || [];
  if (methods.includes('recovery')) {
    return true;
  }

  if (!methods.includes('otp')) {
    return false;
  }

  if (methods.some((method) => NON_RECOVERY_AMR_METHODS.has(method))) {
    return false;
  }

  if (typeof identity.recoverySentAt !== 'string' || !identity.recoverySentAt.trim()) {
    return false;
  }

  const recoverySentMs = Date.parse(identity.recoverySentAt);
  if (!Number.isFinite(recoverySentMs)) {
    return false;
  }

  // Recovery email must have been dispatched recently (within 24h, allowing minor clock skew)
  if (nowMs - recoverySentMs > RECOVERY_MAX_WINDOW_MS || recoverySentMs > nowMs + 5 * 60 * 1000) {
    return false;
  }

  // Ensure the OTP session was actually minted after the recovery email was sent,
  // blocking pre-existing unrelated OTP sessions even if a recovery email is triggered later.
  const otpTimestampSec = identity.claims.amrTimestamps?.otp ?? identity.claims.iat;
  if (typeof otpTimestampSec === 'number' && Number.isFinite(otpTimestampSec)) {
    const tokenIssuedMs = otpTimestampSec * 1000;
    if (recoverySentMs > tokenIssuedMs + RECOVERY_CLOCK_SKEW_MS) {
      return false;
    }
    if (tokenIssuedMs - recoverySentMs > RECOVERY_MAX_WINDOW_MS) {
      return false;
    }
  }

  return true;
}

function sanitizeServerAuthError(message: string | undefined, fallback: string): string {
  const lower = (message || '').toLowerCase();
  if (lower.includes('rate limit') || lower.includes('too many requests')) {
    return 'Too many requests. Please wait a few moments and try again.';
  }
  if (lower.includes('invalid login credentials') || lower.includes('wrong password')) {
    return 'Current password is incorrect.';
  }
  if (lower.includes('same password') || lower.includes('different from the old')) {
    return 'New password must differ from your current password.';
  }
  if (
    lower.includes('weak') ||
    lower.includes('complexity') ||
    lower.includes('character') ||
    lower.includes('short') ||
    lower.includes('length') ||
    lower.includes('at least')
  ) {
    return 'New password does not meet security complexity requirements.';
  }
  if (lower.includes('jwt') || lower.includes('session') || lower.includes('expired')) {
    return 'Your authentication session has expired or is invalid. Please sign in again.';
  }
  if (lower.includes('network') || lower.includes('fetch') || lower.includes('timeout')) {
    return 'Unable to reach the authentication service. Please try again shortly.';
  }
  return fallback;
}

export interface BackendSupabaseUrlResolution {
  ok: boolean;
  url?: string;
  source?: 'SUPABASE_URL' | 'VITE_SUPABASE_URL';
  reason?: 'missing' | 'invalid' | 'conflict';
  error?: string;
}

function normalizeAndValidateSupabaseUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.toLowerCase().includes('your-project-id')) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }

  if (!parsed.hostname || parsed.username || parsed.password || parsed.search || parsed.hash) {
    return null;
  }

  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${normalizedPath}`;
}

export function resolveServerSupabaseUrl(
  env: Record<string, string | undefined> = process.env
): BackendSupabaseUrlResolution {
  const rawPrimary = env.SUPABASE_URL?.trim() || '';
  const rawFallback = env.VITE_SUPABASE_URL?.trim() || '';

  if (!rawPrimary && !rawFallback) {
    return {
      ok: false,
      reason: 'missing',
      error: 'Supabase URL is missing: configure SUPABASE_URL (or VITE_SUPABASE_URL as fallback).',
    };
  }

  const normalizedPrimary = rawPrimary ? normalizeAndValidateSupabaseUrl(rawPrimary) : null;
  const normalizedFallback = rawFallback ? normalizeAndValidateSupabaseUrl(rawFallback) : null;

  if (rawPrimary && !normalizedPrimary) {
    return {
      ok: false,
      reason: 'invalid',
      error: 'Configured SUPABASE_URL is invalid.',
    };
  }

  if (rawFallback && !normalizedFallback) {
    return {
      ok: false,
      reason: 'invalid',
      error: 'Configured VITE_SUPABASE_URL is invalid.',
    };
  }

  if (normalizedPrimary && normalizedFallback) {
    if (normalizedPrimary !== normalizedFallback) {
      return {
        ok: false,
        reason: 'conflict',
        error: 'Conflicting Supabase URLs: SUPABASE_URL and VITE_SUPABASE_URL point to different Supabase project hosts.',
      };
    }
    return {
      ok: true,
      url: normalizedPrimary,
      source: 'SUPABASE_URL',
    };
  }

  if (normalizedPrimary) {
    return {
      ok: true,
      url: normalizedPrimary,
      source: 'SUPABASE_URL',
    };
  }

  return {
    ok: true,
    url: normalizedFallback!,
    source: 'VITE_SUPABASE_URL',
  };
}

export function resolveServerSupabaseEnv(
  env: Record<string, string | undefined> = process.env
): {
  supabaseUrl?: string;
  urlSource?: 'SUPABASE_URL' | 'VITE_SUPABASE_URL';
  urlReason?: 'missing' | 'invalid' | 'conflict';
  urlError?: string;
  serviceRoleKey?: string;
  clientKey?: string;
} {
  const urlResolution = resolveServerSupabaseUrl(env);
  const resolvedUrl = urlResolution.ok ? urlResolution.url : undefined;

  const rawServiceRoleKey = env.SUPABASE_SERVICE_ROLE_KEY?.trim() || undefined;
  const serviceRoleKey =
    rawServiceRoleKey && (!resolvedUrl || isSupabaseKeyCompatibleWithUrl(resolvedUrl, rawServiceRoleKey))
      ? rawServiceRoleKey
      : undefined;

  const compatKey = (candidate?: string): string | undefined => {
    const clean = candidate?.trim();
    if (!clean) return undefined;
    if (resolvedUrl && !isSupabaseKeyCompatibleWithUrl(resolvedUrl, clean)) {
      return undefined;
    }
    return clean;
  };

  const anonKey = compatKey(env.VITE_SUPABASE_ANON_KEY) || compatKey(env.SUPABASE_ANON_KEY);
  const publishableKey = resolveSupabaseKey(
    compatKey(env.VITE_SUPABASE_PUBLISHABLE_KEY),
    compatKey(env.SUPABASE_PUBLISHABLE_KEY)
  );
  const clientKey = resolveSupabaseKeyForUrl(resolvedUrl, anonKey, publishableKey);

  return {
    supabaseUrl: resolvedUrl,
    urlSource: urlResolution.source,
    urlReason: urlResolution.reason,
    urlError: urlResolution.error,
    serviceRoleKey,
    clientKey,
  };
}

function redactDiagnosticText(message?: string): string {
  if (!message || typeof message !== 'string') return '';
  let clean = message;
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim();
  if (serviceRoleKey && serviceRoleKey.length >= 8) {
    clean = clean.split(serviceRoleKey).join('[REDACTED_KEY]');
  }
  clean = clean
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[REDACTED_TOKEN]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(/\bsb_(?:secret|publishable)_[A-Za-z0-9_-]+\b/gi, '[REDACTED_KEY]')
    .replace(/https?:\/\/\S+/gi, '[REDACTED_URL]')
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED_EMAIL]')
    .replace(/\s+/g, ' ')
    .trim();
  return clean.length > 200 ? `${clean.slice(0, 197)}...` : clean;
}

export function createDefaultAccountActivityDeps(): AccountActivityServiceDeps {
  const isServiceRoleConfigured = (): boolean => {
    const { supabaseUrl, serviceRoleKey } = resolveServerSupabaseEnv();
    return Boolean(
      supabaseUrl &&
        serviceRoleKey &&
        serviceRoleKey.trim() !== '' &&
        isSupabaseConfigured(supabaseUrl, serviceRoleKey)
    );
  };

  const getAdminClient = () => {
    const { supabaseUrl, urlError, serviceRoleKey } = resolveServerSupabaseEnv();
    if (urlError || !supabaseUrl) {
      throw new Error(urlError || 'SUPABASE_URL is not configured');
    }
    if (!serviceRoleKey) {
      throw new Error('SUPABASE_SERVICE_ROLE_KEY is not configured');
    }
    return createClient(supabaseUrl, serviceRoleKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    });
  };

  const verifyToken = async (token: string): Promise<VerifiedTokenIdentity | null> => {
    if (!isServiceRoleConfigured()) {
      const { supabaseUrl, urlReason, serviceRoleKey } = resolveServerSupabaseEnv();
      console.warn(
        '[KRYPTRION AccountActivity] SUPABASE_SERVICE_ROLE_KEY or SUPABASE_URL is missing or invalid; token verification skipped.',
        {
          hasSupabaseUrl: Boolean(supabaseUrl),
          hasServiceRoleKey: Boolean(serviceRoleKey),
          ...(urlReason ? { urlReason } : {}),
        }
      );
      return null;
    }
    try {
      const adminClient = getAdminClient();
      const { data: authData, error: authError } = await adminClient.auth.getUser(token);
      if (authError || !authData?.user) {
        const authStatus = (authError as { status?: number } | null)?.status ?? null;
        const authCode = (authError as { code?: string } | null)?.code ?? null;
        const detail = redactDiagnosticText(authError?.message);
        const isInvalidApiKey = detail.toLowerCase().includes('api key');
        console.warn('[KRYPTRION AccountActivity] JWT verification failed.', {
          reason: isInvalidApiKey ? 'invalid_service_role_key' : 'auth_get_user_failed',
          status: authStatus,
          code: authCode,
          ...(detail ? { detail } : {}),
        });
        return null;
      }

      const { data: profile, error: profileError } = await adminClient
        .from('user_profiles')
        .select('id, email, role, account_status')
        .eq('id', authData.user.id)
        .single();

      if (profileError || !profile || profile.id !== authData.user.id) {
        const profileCode = (profileError as { code?: string } | null)?.code ?? null;
        const detail = redactDiagnosticText(profileError?.message);
        console.warn('[KRYPTRION AccountActivity] Approved-profile verification failed.', {
          reason: !profile
            ? 'profile_not_found'
            : profileError
              ? 'profile_query_failed'
              : 'profile_id_mismatch',
          code: profileCode,
          ...(detail ? { detail } : {}),
        });
        return null;
      }

      const claims = extractVerifiedJwtClaims(token);
      if (claims.sub && claims.sub !== profile.id) {
        console.warn('[KRYPTRION AccountActivity] JWT verification rejected due to subject mismatch.', {
          reason: 'jwt_sub_mismatch',
        });
        return null;
      }

      return {
        userId: profile.id,
        email: profile.email || authData.user.email || '',
        accountStatus: profile.account_status || 'pending',
        role: profile.role || null,
        recoverySentAt:
          typeof authData.user.recovery_sent_at === 'string'
            ? authData.user.recovery_sent_at
            : null,
        claims,
      };
    } catch (err) {
      console.error('[KRYPTRION AccountActivity] Token verification threw an unexpected error.', {
        errorName: err instanceof Error ? err.name : 'UnknownError',
        detail: redactDiagnosticText(err instanceof Error ? err.message : undefined),
      });
      return null;
    }
  };

  const reauthWithPassword = async (
    email: string,
    password: string
  ): Promise<{ userId?: string; error?: string; status?: number }> => {
    const { supabaseUrl, urlError, clientKey } = resolveServerSupabaseEnv();
    if (urlError || !supabaseUrl || !clientKey || !isSupabaseConfigured(supabaseUrl, clientKey)) {
      return {
        error: urlError || 'Public Supabase client key is not configured for password verification.',
        status: 503,
      };
    }

    try {
      const ephemeralClient = createClient(supabaseUrl, clientKey, {
        auth: {
          autoRefreshToken: false,
          persistSession: false,
        },
      });
      const { data, error } = await ephemeralClient.auth.signInWithPassword({
        email: email.trim().toLowerCase(),
        password,
      });

      if (error || !data?.user) {
        return {
          error: error?.message || 'Invalid login credentials.',
          status: (error as { status?: number } | null)?.status || 400,
        };
      }

      const verifiedUserId = data.user.id;
      // Cleanly revoke only the temporary server-side verification session so auth.sessions stays clean
      await ephemeralClient.auth.signOut({ scope: 'local' }).catch(() => {});

      return { userId: verifiedUserId };
    } catch (err) {
      return {
        error: err instanceof Error ? err.message : 'Reauthentication failed.',
        status: 500,
      };
    }
  };

  const updatePasswordById = async (
    userId: string,
    newPassword: string
  ): Promise<{ success: boolean; error?: string; status?: number }> => {
    try {
      const adminClient = getAdminClient();
      const { error } = await adminClient.auth.admin.updateUserById(userId, {
        password: newPassword,
      });

      if (error) {
        return {
          success: false,
          error: error.message,
          status: (error as { status?: number } | null)?.status || 400,
        };
      }

      return { success: true };
    } catch (err) {
      return {
        success: false,
        error: err instanceof Error ? err.message : 'Failed to update password.',
        status: 500,
      };
    }
  };

  const signOutJwt = async (
    token: string,
    scope: 'global' | 'others' | 'local'
  ): Promise<{ success: boolean; error?: string; status?: number }> => {
    try {
      const adminClient = getAdminClient();
      const { error } = await adminClient.auth.admin.signOut(token, scope);
      if (error) {
        return {
          success: false,
          error: error.message,
          status: (error as { status?: number } | null)?.status || 400,
        };
      }
      return { success: true };
    } catch (err) {
      return {
        success: false,
        error: err instanceof Error ? err.message : 'Session revocation failed.',
        status: 500,
      };
    }
  };

  const insertActivityRow = async (
    row: AccountActivityInsertRow
  ): Promise<{ inserted: boolean; duplicate?: boolean; error?: string; code?: string }> => {
    try {
      const adminClient = getAdminClient();
      const safeMetadata = sanitizeActivityMetadata(row.metadata);

      const { error } = await adminClient.from('account_activity').insert({
        user_id: row.userId,
        event_type: row.eventType,
        event_category: row.eventCategory,
        event_description: row.eventDescription,
        event_status: row.eventStatus,
        metadata: safeMetadata,
      });

      if (error) {
        if (error.code === '23505') {
          return { inserted: false, duplicate: true, code: '23505' };
        }
        return {
          inserted: false,
          error: redactDiagnosticText(error.message),
          code: error.code,
        };
      }

      return { inserted: true };
    } catch (err) {
      return {
        inserted: false,
        error: redactDiagnosticText(
          err instanceof Error ? err.message : 'Failed to persist account activity.'
        ),
      };
    }
  };

  const updatePasswordWithRecoveryJwt = async (
    token: string,
    expectedUserId: string,
    newPassword: string
  ): Promise<{ success: boolean; error?: string; status?: number }> => {
    const { supabaseUrl, urlError, clientKey } = resolveServerSupabaseEnv();
    if (urlError || !supabaseUrl || !clientKey || !isSupabaseConfigured(supabaseUrl, clientKey)) {
      return {
        success: false,
        error: urlError || 'Public Supabase client key is not configured for password recovery.',
        status: 503,
      };
    }

    try {
      // User-scoped Supabase Auth client configured strictly with the public anon/publishable key
      // and the caller's verified recovery JWT (never SUPABASE_SERVICE_ROLE_KEY).
      const userClient = createClient(supabaseUrl, clientKey, {
        global: {
          headers: {
            Authorization: `Bearer ${token}`,
          },
        },
        auth: {
          autoRefreshToken: false,
          persistSession: false,
        },
      });

      const { data: userData, error: userErr } = await userClient.auth.getUser(token);
      if (userErr || !userData?.user) {
        return {
          success: false,
          error: userErr?.message || 'Password reset session is invalid or has expired.',
          status: (userErr as { status?: number } | null)?.status || 401,
        };
      }

      if (userData.user.id !== expectedUserId) {
        return {
          success: false,
          error: 'Recovery token subject does not match authenticated user.',
          status: 403,
        };
      }

      const cleanBaseUrl = supabaseUrl.trim().replace(/\/+$/, '');
      const response = await fetch(`${cleanBaseUrl}/auth/v1/user`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json;charset=UTF-8',
          apikey: clientKey,
          Authorization: `Bearer ${token}`,
          'X-Supabase-Api-Version': '2024-01-01',
        },
        body: JSON.stringify({ password: newPassword }),
      });

      const payload = (await response.json().catch(() => ({}))) as {
        id?: unknown;
        user?: { id?: unknown };
        msg?: string;
        message?: string;
        error_description?: string;
        error?: string;
      };

      if (!response.ok) {
        return {
          success: false,
          error:
            payload.msg ||
            payload.message ||
            payload.error_description ||
            payload.error ||
            'Password update failed.',
          status: response.status,
        };
      }

      const updatedUserId =
        typeof payload.user?.id === 'string'
          ? payload.user.id
          : typeof payload.id === 'string'
            ? payload.id
            : undefined;

      if (!updatedUserId || updatedUserId !== expectedUserId) {
        return {
          success: false,
          error: 'Password recovery confirmation returned a mismatched user identity.',
          status: 403,
        };
      }

      return { success: true };
    } catch (err) {
      return {
        success: false,
        error: err instanceof Error ? err.message : 'Password update failed.',
        status: 500,
      };
    }
  };

  return {
    isServiceRoleConfigured,
    verifyToken,
    reauthWithPassword,
    updatePasswordById,
    updatePasswordWithRecoveryJwt,
    signOutJwt,
    insertActivityRow,
  };
}

export class AccountActivityService {
  private readonly deps: AccountActivityServiceDeps;

  constructor(deps?: Partial<AccountActivityServiceDeps>) {
    const defaults = createDefaultAccountActivityDeps();
    this.deps = {
      ...defaults,
      ...deps,
    };
  }

  private unconfiguredResult(operation: string = 'unknown'): ServiceOperationResult {
    console.warn(
      '[KRYPTRION AccountActivity] SUPABASE_SERVICE_ROLE_KEY is missing or invalid; activity operation unavailable.',
      {
        operation,
        code: 'ACTIVITY_SERVICE_UNCONFIGURED',
        status: 503,
      }
    );
    return {
      ok: false,
      status: 503,
      code: 'ACTIVITY_SERVICE_UNCONFIGURED',
      error:
        'Server-side account activity recording requires SUPABASE_SERVICE_ROLE_KEY to be configured.',
      activityRecorded: false,
    };
  }

  private async authenticateApprovedCaller(
    token: string,
    operation: string = 'unknown'
  ): Promise<{ identity?: VerifiedTokenIdentity; failure?: ServiceOperationResult }> {
    const identity = await this.deps.verifyToken(token);
    if (!identity) {
      console.warn('[KRYPTRION AccountActivity] Caller JWT or approved-profile verification failed.', {
        operation,
        code: 'INVALID_TOKEN',
        status: 401,
      });
      return {
        failure: {
          ok: false,
          status: 401,
          code: 'INVALID_TOKEN',
          error: 'Authentication failed: Invalid or expired session token.',
          activityRecorded: false,
        },
      };
    }

    if (identity.accountStatus !== 'approved') {
      console.warn('[KRYPTRION AccountActivity] Caller account is not approved for activity action.', {
        operation,
        code: 'ACCOUNT_NOT_APPROVED',
        accountStatus: identity.accountStatus,
        status: 403,
      });
      return {
        failure: {
          ok: false,
          status: 403,
          code: 'ACCOUNT_NOT_APPROVED',
          error: 'Access denied: Operator account is not approved for workspace actions.',
          activityRecorded: false,
        },
      };
    }

    return { identity };
  }

  private async recordSafe(row: AccountActivityInsertRow): Promise<{
    recorded: boolean;
    duplicate?: boolean;
  }> {
    try {
      const res = await this.deps.insertActivityRow({
        ...row,
        metadata: sanitizeActivityMetadata(row.metadata),
      });

      if (res.duplicate) {
        console.info('[KRYPTRION AccountActivity] Duplicate activity event detected; skipping insert.', {
          eventType: row.eventType,
          eventCategory: row.eventCategory,
          duplicate: true,
        });
        return {
          recorded: true,
          duplicate: true,
        };
      }

      if (!res.inserted) {
        const sanitizedError = redactDiagnosticText(res.error || 'Activity database insert rejected');
        const isInvalidKey = sanitizedError.toLowerCase().includes('api key');
        console.error('[KRYPTRION AccountActivity] Failed to insert account_activity record.', {
          eventType: row.eventType,
          eventCategory: row.eventCategory,
          eventStatus: row.eventStatus,
          code: res.code ?? null,
          reason: isInvalidKey ? 'invalid_service_role_key' : sanitizedError,
        });
        return { recorded: false };
      }

      return {
        recorded: true,
        duplicate: false,
      };
    } catch (err) {
      console.error('[KRYPTRION AccountActivity] Unexpected exception inserting account_activity record.', {
        eventType: row.eventType,
        eventCategory: row.eventCategory,
        eventStatus: row.eventStatus,
        errorName: err instanceof Error ? err.name : 'UnknownError',
        reason: redactDiagnosticText(
          err instanceof Error ? err.message : 'Unexpected insert exception'
        ),
      });
      return { recorded: false };
    }
  }

  public async recordVerifiedLogin(token: string): Promise<ServiceOperationResult> {
    if (!this.deps.isServiceRoleConfigured()) {
      return this.unconfiguredResult('record_login');
    }

    const { identity, failure } = await this.authenticateApprovedCaller(token, 'record_login');
    if (failure || !identity) {
      return failure!;
    }

    const sessionId = identity.claims.sessionId;
    const eventKey = sessionId
      ? `session:${sessionId}`
      : identity.claims.iat
        ? `iat:${identity.userId}:${identity.claims.iat}`
        : undefined;

    const authMethod =
      identity.claims.amrMethods.find((m) => m.length > 0) || 'password';

    const recorded = await this.recordSafe({
      userId: identity.userId,
      eventType: 'login_succeeded',
      eventCategory: 'session',
      eventDescription: 'Authenticated operator session established.',
      eventStatus: 'success',
      metadata: {
        authMethod,
        ...(eventKey ? { eventKey } : {}),
      },
    });

    if (!recorded.recorded) {
      console.warn(
        '[KRYPTRION AccountActivity] Login verified, but login_succeeded activity row was not persisted.',
        {
          eventType: 'login_succeeded',
          activityRecorded: false,
        }
      );
    }

    return {
      ok: true,
      status: 200,
      activityRecorded: recorded.recorded,
      duplicate: recorded.duplicate,
    };
  }

  public async executeVerifiedLogout(token: string): Promise<ServiceOperationResult> {
    if (!this.deps.isServiceRoleConfigured()) {
      return this.unconfiguredResult('logout');
    }

    const { identity, failure } = await this.authenticateApprovedCaller(token, 'logout');
    if (failure || !identity) {
      return failure!;
    }

    const signOutRes = await this.deps.signOutJwt(token, 'global');
    if (!signOutRes.success) {
      const recorded = await this.recordSafe({
        userId: identity.userId,
        eventType: 'logout_succeeded',
        eventCategory: 'session',
        eventDescription: 'Workspace sign-out request could not be completed by auth service.',
        eventStatus: 'failure',
        metadata: { scope: 'global' },
      });

      return {
        ok: false,
        status: signOutRes.status && signOutRes.status >= 400 ? signOutRes.status : 502,
        code: 'SIGNOUT_FAILED',
        error: sanitizeServerAuthError(
          signOutRes.error,
          'Unable to complete remote session sign-out.'
        ),
        activityRecorded: recorded.recorded,
      };
    }

    const recorded = await this.recordSafe({
      userId: identity.userId,
      eventType: 'logout_succeeded',
      eventCategory: 'session',
      eventDescription: 'Signed out of active workspace session.',
      eventStatus: 'success',
      metadata: { scope: 'global' },
    });

    return {
      ok: true,
      status: 200,
      activityRecorded: recorded.recorded,
    };
  }

  public async executeRevokeOtherSessions(token: string): Promise<ServiceOperationResult> {
    if (!this.deps.isServiceRoleConfigured()) {
      return this.unconfiguredResult('revoke_other_sessions');
    }

    const { identity, failure } = await this.authenticateApprovedCaller(
      token,
      'revoke_other_sessions'
    );
    if (failure || !identity) {
      return failure!;
    }

    const signOutRes = await this.deps.signOutJwt(token, 'others');
    if (!signOutRes.success) {
      const recorded = await this.recordSafe({
        userId: identity.userId,
        eventType: 'other_sessions_revoked',
        eventCategory: 'session',
        eventDescription: 'Attempt to sign out other active devices failed.',
        eventStatus: 'failure',
        metadata: { scope: 'others' },
      });

      return {
        ok: false,
        status: signOutRes.status && signOutRes.status >= 400 ? signOutRes.status : 502,
        code: 'REVOKE_OTHERS_FAILED',
        error: sanitizeServerAuthError(
          signOutRes.error,
          'Unable to revoke other active sessions. Please try again.'
        ),
        activityRecorded: recorded.recorded,
      };
    }

    const recorded = await this.recordSafe({
      userId: identity.userId,
      eventType: 'other_sessions_revoked',
      eventCategory: 'session',
      eventDescription:
        'Signed out all other active sessions and devices while preserving this session.',
      eventStatus: 'success',
      metadata: { scope: 'others' },
    });

    return {
      ok: true,
      status: 200,
      activityRecorded: recorded.recorded,
    };
  }

  public async executeRevokeAllSessions(token: string): Promise<ServiceOperationResult> {
    if (!this.deps.isServiceRoleConfigured()) {
      return this.unconfiguredResult('revoke_all_sessions');
    }

    const { identity, failure } = await this.authenticateApprovedCaller(
      token,
      'revoke_all_sessions'
    );
    if (failure || !identity) {
      return failure!;
    }

    const signOutRes = await this.deps.signOutJwt(token, 'global');
    if (!signOutRes.success) {
      const recorded = await this.recordSafe({
        userId: identity.userId,
        eventType: 'all_sessions_signed_out',
        eventCategory: 'session',
        eventDescription: 'Global sign-out across all sessions failed.',
        eventStatus: 'failure',
        metadata: { scope: 'global' },
      });

      return {
        ok: false,
        status: signOutRes.status && signOutRes.status >= 400 ? signOutRes.status : 502,
        code: 'REVOKE_ALL_FAILED',
        error: sanitizeServerAuthError(
          signOutRes.error,
          'Unable to sign out globally across all sessions.'
        ),
        activityRecorded: recorded.recorded,
      };
    }

    const recorded = await this.recordSafe({
      userId: identity.userId,
      eventType: 'all_sessions_signed_out',
      eventCategory: 'session',
      eventDescription: 'Signed out globally from all active sessions including this browser.',
      eventStatus: 'success',
      metadata: { scope: 'global' },
    });

    return {
      ok: true,
      status: 200,
      activityRecorded: recorded.recorded,
    };
  }

  public async executeVerifiedPasswordChange(
    token: string,
    input: { currentPassword?: unknown; newPassword?: unknown; confirmNewPassword?: unknown }
  ): Promise<ServiceOperationResult> {
    if (!this.deps.isServiceRoleConfigured()) {
      return this.unconfiguredResult('change_password');
    }

    const { identity, failure } = await this.authenticateApprovedCaller(token, 'change_password');
    if (failure || !identity) {
      return failure!;
    }

    if (typeof input.currentPassword !== 'string' || !input.currentPassword) {
      return {
        ok: false,
        status: 400,
        code: 'CURRENT_PASSWORD_REQUIRED',
        error: 'Current password is required.',
        activityRecorded: false,
      };
    }

    if (typeof input.newPassword !== 'string' || !input.newPassword) {
      return {
        ok: false,
        status: 400,
        code: 'NEW_PASSWORD_REQUIRED',
        error: 'New password is required.',
        activityRecorded: false,
      };
    }

    if (
      input.confirmNewPassword !== undefined &&
      (typeof input.confirmNewPassword !== 'string' || input.confirmNewPassword !== input.newPassword)
    ) {
      return {
        ok: false,
        status: 400,
        code: 'PASSWORD_MISMATCH',
        error: 'New password and confirmation password do not match.',
        activityRecorded: false,
      };
    }

    const validation = validatePasswordStrength(input.newPassword, input.currentPassword);
    if (!validation.valid) {
      return {
        ok: false,
        status: 400,
        code: 'WEAK_PASSWORD',
        error: validation.error || 'New password does not meet security requirements.',
        activityRecorded: false,
      };
    }

    if (!identity.email) {
      return {
        ok: false,
        status: 400,
        code: 'MISSING_EMAIL',
        error: 'Authenticated operator email could not be verified.',
        activityRecorded: false,
      };
    }

    // Step 1: Reauthenticate with current password
    const reauthRes = await this.deps.reauthWithPassword(
      identity.email,
      input.currentPassword
    );
    if (reauthRes.status === 503) {
      return {
        ok: false,
        status: 503,
        code: 'AUTH_CLIENT_UNCONFIGURED',
        error:
          reauthRes.error ||
          'Public Supabase client key is not configured for password verification.',
        activityRecorded: false,
      };
    }
    if (!reauthRes.userId || reauthRes.userId !== identity.userId) {
      const recorded = await this.recordSafe({
        userId: identity.userId,
        eventType: 'password_changed',
        eventCategory: 'security',
        eventDescription: 'Password change attempt failed during current-password verification.',
        eventStatus: 'failure',
        metadata: { phase: 'reauth' },
      });

      return {
        ok: false,
        status: reauthRes.status === 429 ? 429 : 400,
        code: 'REAUTH_FAILED',
        error: sanitizeServerAuthError(
          reauthRes.error,
          'Current password is incorrect.'
        ),
        activityRecorded: recorded.recorded,
      };
    }

    // Step 2: Update password via Admin API without destroying active browser session tokens
    const updateRes = await this.deps.updatePasswordById(
      identity.userId,
      input.newPassword
    );
    if (!updateRes.success) {
      const recorded = await this.recordSafe({
        userId: identity.userId,
        eventType: 'password_changed',
        eventCategory: 'security',
        eventDescription: 'Password change failed during credential rotation.',
        eventStatus: 'failure',
        metadata: { phase: 'update' },
      });

      return {
        ok: false,
        status: updateRes.status && updateRes.status >= 400 ? updateRes.status : 400,
        code: 'PASSWORD_UPDATE_FAILED',
        error: sanitizeServerAuthError(
          updateRes.error,
          'Unable to update password. Please try again.'
        ),
        activityRecorded: recorded.recorded,
      };
    }

    // Step 3: Record confirmed success
    const recorded = await this.recordSafe({
      userId: identity.userId,
      eventType: 'password_changed',
      eventCategory: 'security',
      eventDescription: 'Account password changed after current-password verification.',
      eventStatus: 'success',
      metadata: { sessionPreserved: true },
    });

    return {
      ok: true,
      status: 200,
      activityRecorded: recorded.recorded,
    };
  }

  public async executeVerifiedPasswordRecovery(
    token: string,
    input: { newPassword?: unknown; confirmNewPassword?: unknown }
  ): Promise<ServiceOperationResult> {
    if (!this.deps.isServiceRoleConfigured()) {
      return this.unconfiguredResult('complete_recovery');
    }

    const identity = await this.deps.verifyToken(token);
    if (!identity) {
      console.warn('[KRYPTRION AccountActivity] Recovery caller JWT verification failed.', {
        operation: 'complete_recovery',
        code: 'INVALID_TOKEN',
        status: 401,
      });
      return {
        ok: false,
        status: 401,
        code: 'INVALID_TOKEN',
        error: 'Password reset session is invalid or has expired. Please request a new recovery link.',
        activityRecorded: false,
      };
    }

    if (identity.claims.sub && identity.claims.sub !== identity.userId) {
      return {
        ok: false,
        status: 403,
        code: 'RECOVERY_USER_MISMATCH',
        error: 'Password recovery verification failed: token subject mismatch.',
        activityRecorded: false,
      };
    }

    // Strictly require genuine Supabase recovery provenance from the verified recovery JWT.
    // Supports both explicit `amr: recovery` and real Supabase GoTrue `amr: otp` paired with
    // a server-verified fresh `user.recovery_sent_at` timestamp, while rejecting password,
    // magiclink, oauth, empty AMR, and unrelated OTP sessions.
    if (!hasVerifiedRecoveryProvenance(identity)) {
      return {
        ok: false,
        status: 403,
        code: 'RECOVERY_CLAIM_REQUIRED',
        error: 'Password recovery verification failed: active recovery session claim is required.',
        activityRecorded: false,
      };
    }

    if (typeof input.newPassword !== 'string' || !input.newPassword) {
      return {
        ok: false,
        status: 400,
        code: 'NEW_PASSWORD_REQUIRED',
        error: 'New password is required.',
        activityRecorded: false,
      };
    }

    if (
      input.confirmNewPassword !== undefined &&
      (typeof input.confirmNewPassword !== 'string' || input.confirmNewPassword !== input.newPassword)
    ) {
      return {
        ok: false,
        status: 400,
        code: 'PASSWORD_MISMATCH',
        error: 'Passwords do not match. Please re-enter your confirmation password.',
        activityRecorded: false,
      };
    }

    const validation = validatePasswordStrength(input.newPassword);
    if (!validation.valid) {
      return {
        ok: false,
        status: 400,
        code: 'WEAK_PASSWORD',
        error: validation.error || 'Password does not meet security requirements.',
        activityRecorded: false,
      };
    }

    const updateRes = await this.deps.updatePasswordWithRecoveryJwt(
      token,
      identity.userId,
      input.newPassword
    );
    if (updateRes.status === 503) {
      return {
        ok: false,
        status: 503,
        code: 'AUTH_CLIENT_UNCONFIGURED',
        error:
          updateRes.error ||
          'Public Supabase client key is not configured for password recovery.',
        activityRecorded: false,
      };
    }
    if (!updateRes.success) {
      const recorded = await this.recordSafe({
        userId: identity.userId,
        eventType: 'password_recovery_completed',
        eventCategory: 'security',
        eventDescription: 'Password recovery completion attempt failed.',
        eventStatus: 'failure',
        metadata: { phase: 'recovery_update' },
      });

      return {
        ok: false,
        status: updateRes.status && updateRes.status >= 400 ? updateRes.status : 400,
        code: 'RECOVERY_UPDATE_FAILED',
        error: sanitizeServerAuthError(
          updateRes.error,
          'Password update failed. Please try again.'
        ),
        activityRecorded: recorded.recorded,
      };
    }

    // Revoke recovery session globally so user cleanly logs in with updated credentials
    await this.deps.signOutJwt(token, 'global').catch(() => {});

    const eventKey = identity.claims.sessionId
      ? `recovery:${identity.claims.sessionId}`
      : undefined;

    const recorded = await this.recordSafe({
      userId: identity.userId,
      eventType: 'password_recovery_completed',
      eventCategory: 'security',
      eventDescription: 'Password updated via verified account recovery flow.',
      eventStatus: 'success',
      metadata: {
        recoveryCompleted: true,
        ...(eventKey ? { eventKey } : {}),
      },
    });

    return {
      ok: true,
      status: 200,
      accountStatus: identity.accountStatus || 'pending',
      activityRecorded: recorded.recorded,
      duplicate: recorded.duplicate,
    };
  }
}
