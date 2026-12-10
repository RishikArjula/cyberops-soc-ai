import React, {
  createContext,
  useContext,
  useState,
  useEffect,
  useRef,
  useCallback,
  ReactNode,
} from 'react';
import {
  UserProfile,
  UserRole,
  DEMO_PERSONAS,
  UpdateProfileInput,
  UpdateProfileResult,
  AvatarUploadResult,
  AvatarRemoveResult,
  ChangePasswordResult,
  SessionMetadata,
  SessionActionResult,
  validateProfileInput,
  validatePasswordStrength,
} from '../types/auth';
import {
  AVATAR_SIGNED_URL_EXPIRY_SECONDS,
  AVATAR_REFRESH_INTERVAL_MS,
  validateAvatarFile,
  constructAvatarPath,
  createAvatarSignedUrl,
  uploadAvatarObject,
  deleteAvatarObject,
} from '../services/avatarStorageService';
import {
  supabase,
  isSupabaseConfigured,
  getSupabaseConfigurationStatus,
  getStorageMode,
  setStorageMode,
  migrateStorageMode,
  clearAllAuthStorage,
  extractInitialAuthCallbackSnapshot,
  getInitialAuthCallbackSnapshot,
  InitialAuthCallbackSnapshot,
  AUTH_STORAGE_KEY,
  StorageMode,
} from '../lib/supabaseClient';

export interface LoginResult {
  success: boolean;
  error?: string;
}

export interface RegisterResult {
  success: boolean;
  requiresEmailConfirmation?: boolean;
  error?: string;
}

export interface PasswordResetResult {
  success: boolean;
  error?: string;
  accountStatus?: string;
}

export interface AuthContextType {
  currentUser: UserProfile | null;
  isAuthenticated: boolean;
  isAuthReady: boolean;
  loginAs: (role: UserRole, rememberMe?: boolean) => void;
  loginWithCredentials: (email: string, password: string, rememberMe?: boolean) => Promise<LoginResult>;
  register: (email: string, password: string, fullName: string) => Promise<RegisterResult>;
  requestPasswordReset: (email: string) => Promise<{ success: boolean; error?: string }>;
  updatePassword: (
    newPassword: string,
    confirmNewPassword?: string
  ) => Promise<PasswordResetResult>;
  changePassword: (
    currentPassword: string,
    newPassword: string,
    confirmNewPassword?: string
  ) => Promise<ChangePasswordResult>;
  updateProfile: (input: UpdateProfileInput) => Promise<UpdateProfileResult>;
  uploadAvatar: (file: File) => Promise<AvatarUploadResult>;
  removeAvatar: () => Promise<AvatarRemoveResult>;
  isPasswordRecovery: boolean;
  setIsPasswordRecovery: (val: boolean) => void;
  cancelPasswordRecovery: () => Promise<void>;
  verifyRecoveryOtp: (tokenHash: string) => Promise<{ success: boolean; error?: string }>;
  exchangeRecoveryCode: (code: string) => Promise<{ success: boolean; error?: string }>;
  sessionMetadata: SessionMetadata | null;
  signOutOtherSessions: () => Promise<SessionActionResult>;
  signOutAllSessions: () => Promise<void>;
  logout: () => Promise<void>;
  switchRoleDemo: (role: UserRole) => void;
  rememberMe: boolean;
  setRememberMe: (val: boolean) => void;
  verifyEmailOtp: (tokenHash: string, type?: 'signup' | 'email') => Promise<{ success: boolean; error?: string }>;
}

const isProd = Boolean(import.meta.env?.PROD);
const configStatus = getSupabaseConfigurationStatus();
const isOfflineDemoMode = !configStatus.configured && !isProd;

/**
 * Resolves a canonical application redirect URL.
 * Prefers VITE_APP_URL if defined, falling back safely to the active window.location.origin.
 */
export function getCanonicalRedirectUrl(route: string): string | undefined {
  if (typeof window === 'undefined') return undefined;
  const explicitAppUrl = (import.meta.env?.VITE_APP_URL as string | undefined)?.trim();
  let baseOrigin = window.location.origin;
  if (explicitAppUrl) {
    try {
      baseOrigin = new URL(explicitAppUrl).origin;
    } catch {
      baseOrigin = window.location.origin;
    }
  }
  const cleanRoute = route.replace(/^[#/]+/, '');
  return `${baseOrigin}/#${cleanRoute}`;
}

/**
 * Resolves the clean path-based password reset redirect URL (`${origin}/reset-password`)
 * so Supabase Auth can append `#access_token=...&type=recovery` or `?code=...` without
 * hash-fragment collisions (`/#reset-password#access_token=...`).
 */
export function getPasswordResetRedirectUrl(): string | undefined {
  if (typeof window === 'undefined') return undefined;
  const explicitAppUrl = (import.meta.env?.VITE_APP_URL as string | undefined)?.trim();
  let baseOrigin = window.location.origin;
  if (explicitAppUrl) {
    try {
      baseOrigin = new URL(explicitAppUrl).origin;
    } catch {
      baseOrigin = window.location.origin;
    }
  }
  return `${baseOrigin}/reset-password`;
}

export const ACCOUNT_ACTIVITY_REQUEST_TIMEOUT_MS = 5000;

export interface AccountActivityApiResponse {
  ok: boolean;
  status: number;
  code?: string;
  error?: string;
  accountStatus?: string;
  activityRecorded?: boolean;
  duplicate?: boolean;
  timedOut?: boolean;
}

/**
 * Calls server-side /api/account-activity endpoints using the caller's Bearer token.
 * Fails gracefully with code='ACTIVITY_SERVICE_UNCONFIGURED' (503) or 'ENDPOINT_UNREACHABLE'
 * so existing client Supabase Auth flows continue operating in partial dev setups without
 * fabricating unverified activity records.
 */
export async function callAccountActivityEndpoint(
  endpointPath: string,
  accessToken: string | undefined,
  body?: Record<string, unknown>,
  options?: { timeoutMs?: number; baseUrl?: string }
): Promise<AccountActivityApiResponse> {
  if (!accessToken || typeof fetch !== 'function') {
    return {
      ok: false,
      status: 0,
      code: 'ENDPOINT_UNREACHABLE',
      activityRecorded: false,
    };
  }

  const timeoutMs =
    typeof options?.timeoutMs === 'number' && options.timeoutMs > 0
      ? options.timeoutMs
      : ACCOUNT_ACTIVITY_REQUEST_TIMEOUT_MS;
  const baseUrl = options?.baseUrl || '/api/account-activity';

  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timeoutId = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

  try {
    const response = await fetch(`${baseUrl}${endpointPath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify(body ?? {}),
      signal: controller?.signal,
    });

    let payload: any = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }

    if (response.status === 404) {
      return {
        ok: false,
        status: 404,
        code: 'ENDPOINT_UNREACHABLE',
        activityRecorded: false,
      };
    }

    return {
      ok: response.ok,
      status: response.status,
      code: typeof payload?.code === 'string' ? payload.code : undefined,
      error: typeof payload?.error === 'string' ? payload.error : undefined,
      accountStatus: typeof payload?.accountStatus === 'string' ? payload.accountStatus : undefined,
      activityRecorded:
        typeof payload?.activityRecorded === 'boolean' ? payload.activityRecorded : undefined,
      duplicate: typeof payload?.duplicate === 'boolean' ? payload.duplicate : undefined,
    };
  } catch (err) {
    const isAbortTimeout =
      err instanceof Error &&
      (err.name === 'AbortError' || err.message.toLowerCase().includes('aborted'));
    return {
      ok: false,
      status: 0,
      code: 'ENDPOINT_UNREACHABLE',
      timedOut: isAbortTimeout || undefined,
      activityRecorded: false,
    };
  } finally {
    if (timeoutId) {
      clearTimeout(timeoutId);
    }
  }
}

/**
 * Dispatches verified login activity recording to /api/account-activity/sessions/login
 * and inspects non-OK responses, HTTP 200 with activityRecorded=false, network errors,
 * and timeouts without leaking tokens or blocking user authentication.
 */
export async function recordLoginActivity(
  accessToken: string | undefined,
  options?: { timeoutMs?: number; baseUrl?: string }
): Promise<AccountActivityApiResponse> {
  const endpoint = '/api/account-activity/sessions/login';

  if (!accessToken) {
    console.warn('[KRYPTRION Auth] Login activity skipped: missing session access token.', {
      endpoint,
      activityRecorded: false,
    });
    return {
      ok: false,
      status: 0,
      code: 'ENDPOINT_UNREACHABLE',
      activityRecorded: false,
    };
  }

  try {
    const res = await callAccountActivityEndpoint('/sessions/login', accessToken, undefined, options);

    if (res.timedOut) {
      console.warn('[KRYPTRION Auth] Login activity request timed out; authentication continues.', {
        endpoint,
        status: res.status,
        code: res.code ?? 'ENDPOINT_UNREACHABLE',
        timedOut: true,
        activityRecorded: false,
      });
    } else if (!res.ok) {
      console.warn(
        '[KRYPTRION Auth] Login activity endpoint returned non-OK response; authentication continues.',
        {
          endpoint,
          status: res.status,
          code: res.code ?? null,
          activityRecorded: res.activityRecorded ?? false,
        }
      );
    } else if (res.activityRecorded !== true) {
      console.warn(
        '[KRYPTRION Auth] Login activity endpoint returned HTTP 200 without recording event; authentication continues.',
        {
          endpoint,
          status: res.status,
          activityRecorded: Boolean(res.activityRecorded),
        }
      );
    }

    return res;
  } catch (err) {
    console.warn(
      '[KRYPTRION Auth] Login activity dispatch threw an unexpected error; authentication continues.',
      {
        endpoint,
        errorName: err instanceof Error ? err.name : 'UnknownError',
        activityRecorded: false,
      }
    );
    return {
      ok: false,
      status: 0,
      code: 'ENDPOINT_UNREACHABLE',
      activityRecorded: false,
    };
  }
}

export async function finalizeLoginWithActivity(params: {
  accessToken?: string;
  onAuthenticated: () => void;
  timeoutMs?: number;
  baseUrl?: string;
}): Promise<LoginResult> {
  params.onAuthenticated();
  if (params.accessToken) {
    await recordLoginActivity(params.accessToken, {
      timeoutMs: params.timeoutMs,
      baseUrl: params.baseUrl,
    });
  }
  return { success: true };
}

function safeStoreDemo(profile: UserProfile | null, rememberMe?: boolean): void {
  if (typeof window === 'undefined') return;
  try {
    if (!profile) {
      window.sessionStorage?.removeItem(AUTH_STORAGE_KEY);
      window.localStorage?.removeItem(AUTH_STORAGE_KEY);
      return;
    }

    // Security invariant: never persist temporary signed URLs or in-memory blob URLs in web storage
    const { avatarUrl: _omit, ...safeProfile } = profile;

    const mode = rememberMe !== undefined ? (rememberMe ? 'local' : 'session') : getStorageMode();
    if (mode === 'session') {
      window.sessionStorage?.setItem(AUTH_STORAGE_KEY, JSON.stringify(safeProfile));
      window.localStorage?.removeItem(AUTH_STORAGE_KEY);
    } else {
      window.localStorage?.setItem(AUTH_STORAGE_KEY, JSON.stringify(safeProfile));
      window.sessionStorage?.removeItem(AUTH_STORAGE_KEY);
    }
  } catch {
    // Ignore storage restrictions in private browsing or sandboxed iframes
  }
}

function safeRemoveStoredDemo(): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage?.removeItem(AUTH_STORAGE_KEY);
    window.localStorage?.removeItem(AUTH_STORAGE_KEY);
  } catch {
    // Ignore storage restrictions
  }
}

function getInitialUser(): UserProfile | null {
  if (typeof window === 'undefined') return null;

  // In production, never restore unverified demo personas from storage
  if (isProd) {
    safeRemoveStoredDemo();
    return null;
  }

  // In offline demo mode, restore stored persona according to active storage mode
  if (isOfflineDemoMode) {
    try {
      const mode = getStorageMode();
      const stored =
        mode === 'session'
          ? window.sessionStorage?.getItem(AUTH_STORAGE_KEY)
          : window.localStorage?.getItem(AUTH_STORAGE_KEY);

      // Defensively purge localStorage token when in session mode
      if (mode === 'session') {
        window.localStorage?.removeItem(AUTH_STORAGE_KEY);
      }

      if (stored) {
        const parsed = JSON.parse(stored) as UserProfile;
        if (parsed && parsed.id && parsed.role && parsed.accountStatus === 'approved') {
          return parsed;
        }
      }
    } catch {
      // Ignore parse failure
    }
    return DEMO_PERSONAS.soc_analyst;
  }

  return null;
}

export interface SessionSignOutClient {
  signOut: (options?: { scope?: 'global' | 'local' | 'others' }) => Promise<{ error: any }>;
}

/**
 * Converts a Supabase UNIX-epoch expires_at timestamp (seconds) to an ISO-8601 string
 * only when genuinely present and finite.
 */
export function extractSessionExpiresAtIso(expiresAtUnix?: number | null): string | undefined {
  if (typeof expiresAtUnix === 'number' && Number.isFinite(expiresAtUnix) && expiresAtUnix > 0) {
    return new Date(expiresAtUnix * 1000).toISOString();
  }
  return undefined;
}

/**
 * Builds safe, token-free session metadata for UI inspection.
 * Never includes access tokens, refresh tokens, passwords, or fabricated device/IP data.
 */
export function buildSessionMetadata(params: {
  currentUser: UserProfile | null;
  isLiveConfigured: boolean;
  persistenceMode: StorageMode;
  sessionExpiresAt?: string;
}): SessionMetadata | null {
  const { currentUser, isLiveConfigured, persistenceMode, sessionExpiresAt } = params;
  if (!currentUser) return null;

  return {
    mode: isLiveConfigured ? 'live_supabase' : 'offline_demo',
    persistenceMode,
    expiresAt: isLiveConfigured ? sessionExpiresAt : undefined,
    userId: currentUser.id,
    userEmail: currentUser.email,
  };
}

export function sanitizeSessionActionError(error: unknown): string {
  const rawMsg = (
    typeof error === 'object' && error !== null && 'message' in error
      ? String((error as { message?: unknown }).message ?? '')
      : String(error ?? '')
  ).toLowerCase();

  const status =
    typeof error === 'object' && error !== null && 'status' in error
      ? Number((error as { status?: unknown }).status)
      : undefined;

  if (status === 429 || rawMsg.includes('rate limit') || rawMsg.includes('too many requests')) {
    return 'Too many session management requests. Please wait a few moments and try again.';
  }

  if (
    rawMsg.includes('failed to fetch') ||
    rawMsg.includes('network') ||
    rawMsg.includes('timeout') ||
    rawMsg.includes('fetch')
  ) {
    return 'Unable to reach the authentication service. Remote sessions could not be verified or revoked.';
  }

  if (
    status === 401 ||
    status === 403 ||
    rawMsg.includes('jwt') ||
    rawMsg.includes('session') ||
    rawMsg.includes('not authenticated')
  ) {
    return 'Your authentication session has expired or is invalid. Please sign in again.';
  }

  return 'Unable to revoke other active sessions. Please try again.';
}

/**
 * Revokes all OTHER active sessions for the authenticated user via Supabase Auth scope: 'others'
 * while preserving the current browser session. Fails honestly in offline demo mode or on error.
 */
export async function executeSignOutOtherSessions(params: {
  currentUser: UserProfile | null;
  authClient: SessionSignOutClient | null;
  isConfigured: boolean;
  isOfflineDemoMode: boolean;
}): Promise<SessionActionResult> {
  const { currentUser, authClient, isConfigured, isOfflineDemoMode } = params;

  if (!currentUser) {
    return {
      success: false,
      error: 'Authenticated operator session not found. Please sign in again.',
    };
  }

  if (!isConfigured || !authClient) {
    if (isOfflineDemoMode) {
      return {
        success: false,
        isDemo: true,
        error:
          'Signing out other devices requires live Supabase authentication and is unavailable in offline demo mode.',
      };
    }
    return {
      success: false,
      error: 'Authentication service is unavailable in unconfigured mode.',
    };
  }

  try {
    const { error } = await authClient.signOut({ scope: 'others' });
    if (error) {
      return {
        success: false,
        error: sanitizeSessionActionError(error),
      };
    }
    return { success: true };
  } catch (err) {
    return {
      success: false,
      error: sanitizeSessionActionError(err),
    };
  }
}

function decodeJwtPayloadSegment(token: string): Record<string, unknown> | null {
  try {
    const parts = token.trim().split('.');
    if (parts.length !== 3 || !parts[1]) return null;
    const normalized = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
    let jsonStr: string | null = null;
    if (typeof atob === 'function') {
      jsonStr = atob(padded);
    } else if (typeof Buffer !== 'undefined') {
      jsonStr = Buffer.from(padded, 'base64').toString('utf8');
    }
    if (!jsonStr) return null;
    const parsed = JSON.parse(jsonStr);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

const RECOVERY_SESSION_MARKER_KEY = 'cyberops_soc_recovery_session_v1';
const NON_RECOVERY_AMR_METHODS = new Set([
  'password',
  'magiclink',
  'oauth',
  'anonymous',
  'sso/saml',
  'web3',
]);

interface VerifiedRecoverySessionMarker {
  userId?: string;
  sessionId?: string;
  expiresAt?: number;
}

/**
 * Extracts normalized `amr` authentication methods from a Supabase JWT payload
 * (client routing/isolation helper only; server verifies JWT cryptographically).
 */
export function extractAccessTokenAmrMethods(accessToken?: string | null): string[] {
  if (!accessToken || typeof accessToken !== 'string') return [];
  const payload = decodeJwtPayloadSegment(accessToken);
  if (!payload || !Array.isArray(payload.amr)) return [];

  const methods: string[] = [];
  for (const entry of payload.amr) {
    if (typeof entry === 'string' && entry.trim()) {
      methods.push(entry.trim().toLowerCase());
    } else if (entry && typeof entry === 'object' && 'method' in entry) {
      const m = String((entry as { method?: unknown }).method ?? '').trim().toLowerCase();
      if (m) methods.push(m);
    }
  }
  return methods;
}

function extractRecoverySessionFingerprint(
  session: { access_token?: string; expires_at?: number; user?: { id?: string } } | null | undefined
): VerifiedRecoverySessionMarker | null {
  if (!session?.access_token) return null;
  const payload = decodeJwtPayloadSegment(session.access_token);
  const sub = typeof payload?.sub === 'string' ? payload.sub.trim() : undefined;
  const sessionId =
    typeof payload?.session_id === 'string' && payload.session_id.trim()
      ? payload.session_id.trim()
      : undefined;
  const userId = session.user?.id || sub;
  const expiresAt = typeof session.expires_at === 'number' ? session.expires_at : undefined;
  if (!userId && !sessionId) return null;
  return { userId, sessionId, expiresAt };
}

/**
 * Records non-secret metadata (userId/sessionId/expiresAt — NEVER raw tokens) in
 * tab-scoped sessionStorage once Supabase confirms a genuine recovery callback
 * (`PASSWORD_RECOVERY`, `verifyOtp({ type: 'recovery' })`, or recovery PKCE/implicit boot).
 */
export function recordVerifiedRecoverySession(
  session: { access_token?: string; expires_at?: number; user?: { id?: string } } | null | undefined
): void {
  if (typeof window === 'undefined') return;
  const fingerprint = extractRecoverySessionFingerprint(session);
  if (!fingerprint) return;
  try {
    window.sessionStorage?.setItem(RECOVERY_SESSION_MARKER_KEY, JSON.stringify(fingerprint));
  } catch {
    // Ignore storage restrictions
  }
}

export function clearVerifiedRecoverySession(): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage?.removeItem(RECOVERY_SESSION_MARKER_KEY);
  } catch {
    // Ignore storage restrictions
  }
}

export function matchesVerifiedRecoverySession(
  session: { access_token?: string; expires_at?: number; user?: { id?: string } } | null | undefined
): boolean {
  if (typeof window === 'undefined' || !session?.access_token) return false;
  try {
    const raw = window.sessionStorage?.getItem(RECOVERY_SESSION_MARKER_KEY);
    if (!raw) return false;
    const marker = JSON.parse(raw) as VerifiedRecoverySessionMarker;
    if (!marker || typeof marker !== 'object') return false;
    const current = extractRecoverySessionFingerprint(session);
    if (!current) return false;
    if (marker.sessionId && current.sessionId) {
      return marker.sessionId === current.sessionId;
    }
    if (marker.userId && current.userId) {
      return marker.userId === current.userId;
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Returns true only when the initial URL snapshot carries an actual recovery callback
 * (not merely navigating manually to `/reset-password` with no token/code).
 */
export function isBootRecoveryCallbackContext(
  snapshot?: InitialAuthCallbackSnapshot | null
): boolean {
  if (!snapshot || snapshot.hasAuthError) return false;
  return Boolean(
    snapshot.hasRecoveryType ||
      (snapshot.hasRecoveryRoute &&
        (snapshot.hasAccessToken || Boolean(snapshot.tokenHash) || Boolean(snapshot.code)))
  );
}

/**
 * Inspects a Supabase JWT payload's `amr` claim for explicit `'recovery'` method
 * (client routing safeguard only; cryptographic verification is enforced server-side).
 */
export function isRecoveryAccessToken(accessToken?: string | null): boolean {
  return extractAccessTokenAmrMethods(accessToken).includes('recovery');
}

export function isRecoverySession(session: { access_token?: string } | null | undefined): boolean {
  return Boolean(session?.access_token && isRecoveryAccessToken(session.access_token));
}

/**
 * Full client-side recovery session verification supporting both explicit `amr: "recovery"`
 * and real Supabase GoTrue recovery JWTs (`amr: [{ method: "otp" }]`) when backed by
 * confirmed recovery callback provenance (`PASSWORD_RECOVERY`, `verifyOtp`, PKCE/implicit
 * recovery callback, or tab-scoped verified recovery marker).
 *
 * Security invariant: normal `password`, `magiclink`, `oauth`, `anonymous`, `sso/saml`,
 * and `web3` sessions are ALWAYS rejected, and expired sessions are ALWAYS rejected.
 */
export function isVerifiedRecoverySession(
  session: { access_token?: string; expires_at?: number; user?: { id?: string } } | null | undefined,
  options?: { confirmedRecoveryContext?: boolean; nowMs?: number }
): boolean {
  if (!session?.access_token) return false;
  const nowMs = typeof options?.nowMs === 'number' ? options.nowMs : Date.now();
  if (typeof session.expires_at === 'number' && session.expires_at * 1000 <= nowMs) {
    return false;
  }

  if (isRecoverySession(session)) {
    return true;
  }

  const amrMethods = extractAccessTokenAmrMethods(session.access_token);
  if (amrMethods.some((method) => NON_RECOVERY_AMR_METHODS.has(method))) {
    return false;
  }

  const confirmedContext = Boolean(options?.confirmedRecoveryContext);
  const matchesMarker = matchesVerifiedRecoverySession(session);
  if (!confirmedContext && !matchesMarker) {
    return false;
  }

  if (amrMethods.includes('otp')) {
    return true;
  }

  return amrMethods.length === 0 && confirmedContext;
}

export interface RecoveryOtpClient {
  verifyOtp: (params: {
    token_hash: string;
    type: 'recovery';
  }) => Promise<{ data?: { session?: any } | null; error?: any }>;
  signOut: (options?: { scope?: 'local' | 'global' | 'others' }) => Promise<{ error?: any }>;
}

export interface RecoveryCodeExchangeClient {
  getSession: () => Promise<{ data?: { session?: any } | null; error?: any }>;
  getUser: (jwt?: string) => Promise<{ data?: { user?: any } | null; error?: any }>;
  exchangeCodeForSession: (
    code: string
  ) => Promise<{ data?: { session?: any } | null; error?: any }>;
  signOut: (options?: { scope?: 'local' | 'global' | 'others' }) => Promise<{ error?: any }>;
}

/**
 * Verifies a single-use Supabase recovery `token_hash` via `verifyOtp({ type: 'recovery' })`.
 * Accepts genuine Supabase GoTrue recovery sessions (`amr: 'otp'` or `amr: 'recovery'`),
 * rejects non-recovery login sessions, and never clobbers an unrelated existing user session on error.
 */
export async function executeRecoveryOtpVerification(params: {
  tokenHash: string;
  authClient: RecoveryOtpClient | null;
  isConfigured: boolean;
  isOfflineDemoMode: boolean;
  onSessionVerified?: (session: any) => void;
}): Promise<{ success: boolean; error?: string }> {
  const { tokenHash, authClient, isConfigured, isOfflineDemoMode, onSessionVerified } = params;
  const cleanHash = typeof tokenHash === 'string' ? tokenHash.trim() : '';

  if (!cleanHash) {
    return {
      success: false,
      error: 'The password recovery link is invalid or has expired. Please request a new link.',
    };
  }

  if (!isConfigured || !authClient) {
    if (isOfflineDemoMode) {
      return { success: true };
    }
    return {
      success: false,
      error: 'Authentication service unavailable in unconfigured production mode.',
    };
  }

  try {
    const { data, error } = await authClient.verifyOtp({
      token_hash: cleanHash,
      type: 'recovery',
    });

    if (error || !data?.session) {
      return {
        success: false,
        error: error
          ? sanitizePasswordResetError(error)
          : 'The password recovery link is invalid or has expired. Please request a new link.',
      };
    }

    if (!isVerifiedRecoverySession(data.session, { confirmedRecoveryContext: true })) {
      await authClient.signOut({ scope: 'local' }).catch(() => {});
      return {
        success: false,
        error: 'The password recovery link is invalid or has expired. Please request a new link.',
      };
    }

    recordVerifiedRecoverySession(data.session);
    onSessionVerified?.(data.session);
    return { success: true };
  } catch (err) {
    return {
      success: false,
      error: sanitizePasswordResetError(err),
    };
  }
}

/**
 * Exchanges a single-use Supabase PKCE recovery `?code=...` safely, handling the
 * `detectSessionInUrl: true` race where GoTrue may already have exchanged the code on boot.
 * Always verifies token freshness via `getUser(access_token)` when reusing an existing session,
 * accepts genuine GoTrue OTP-AMR recovery sessions, and rejects normal password sessions.
 */
export async function executeRecoveryCodeExchange(params: {
  code: string;
  authClient: RecoveryCodeExchangeClient | null;
  isConfigured: boolean;
  isOfflineDemoMode: boolean;
  onSessionVerified?: (session: any) => void;
}): Promise<{ success: boolean; error?: string }> {
  const { code, authClient, isConfigured, isOfflineDemoMode, onSessionVerified } = params;
  const cleanCode = typeof code === 'string' ? code.trim() : '';

  if (!cleanCode) {
    return {
      success: false,
      error: 'The password recovery link is invalid or has expired. Please request a new link.',
    };
  }

  if (!isConfigured || !authClient) {
    if (isOfflineDemoMode) {
      return { success: true };
    }
    return {
      success: false,
      error: 'Authentication service unavailable in unconfigured production mode.',
    };
  }

  const verifyReusableRecoverySession = async (): Promise<any | null> => {
    try {
      const { data: existingData } = await authClient.getSession();
      const existingSession = existingData?.session;
      if (
        !existingSession?.access_token ||
        !isVerifiedRecoverySession(existingSession, { confirmedRecoveryContext: true })
      ) {
        return null;
      }
      const { data: userData, error: userError } = await authClient.getUser(
        existingSession.access_token
      );
      if (userError || !userData?.user) {
        return null;
      }
      return existingSession;
    } catch {
      return null;
    }
  };

  try {
    // 1. If GoTrue's detectSessionInUrl already exchanged the PKCE code on boot, reuse it
    //    after verifying expiry and live server token validity via getUser().
    const preExchangedSession = await verifyReusableRecoverySession();
    if (preExchangedSession) {
      recordVerifiedRecoverySession(preExchangedSession);
      onSessionVerified?.(preExchangedSession);
      return { success: true };
    }

    // 2. Exchange single-use PKCE authorization code once.
    const { data, error } = await authClient.exchangeCodeForSession(cleanCode);
    if (error || !data?.session) {
      // Handle race where GoTrue's concurrent detectSessionInUrl exchanged the code milliseconds earlier.
      const racedSession = await verifyReusableRecoverySession();
      if (racedSession) {
        recordVerifiedRecoverySession(racedSession);
        onSessionVerified?.(racedSession);
        return { success: true };
      }

      return {
        success: false,
        error: error
          ? sanitizePasswordResetError(error)
          : 'The password recovery link is invalid or has expired. Please request a new link.',
      };
    }

    if (!isVerifiedRecoverySession(data.session, { confirmedRecoveryContext: true })) {
      await authClient.signOut({ scope: 'local' }).catch(() => {});
      return {
        success: false,
        error: 'The password recovery link is invalid or has expired. Please request a new link.',
      };
    }

    recordVerifiedRecoverySession(data.session);
    onSessionVerified?.(data.session);
    return { success: true };
  } catch (err) {
    return {
      success: false,
      error: sanitizePasswordResetError(err),
    };
  }
}

export function sanitizePasswordResetError(error: unknown): string {
  const rawMsg = (
    typeof error === 'object' && error !== null && 'message' in error
      ? String((error as { message?: unknown }).message ?? '')
      : String(error ?? '')
  ).toLowerCase();

  const status =
    typeof error === 'object' && error !== null && 'status' in error
      ? Number((error as { status?: unknown }).status)
      : undefined;

  if (
    status === 429 ||
    rawMsg.includes('rate limit') ||
    rawMsg.includes('too many requests') ||
    rawMsg.includes('over_email_send_rate_limit')
  ) {
    return 'Too many password reset attempts. Please wait a few moments and try again.';
  }

  if (
    rawMsg.includes('failed to fetch') ||
    rawMsg.includes('network') ||
    rawMsg.includes('timeout') ||
    rawMsg.includes('fetch')
  ) {
    return 'Unable to reach the authentication service. Please check your connection and try again.';
  }

  if (
    rawMsg.includes('same password') ||
    rawMsg.includes('different from the old') ||
    rawMsg.includes('new password should be different')
  ) {
    return 'New password must differ from your current password.';
  }

  if (
    rawMsg.includes('weak') ||
    rawMsg.includes('password should') ||
    rawMsg.includes('complexity') ||
    rawMsg.includes('length') ||
    rawMsg.includes('character') ||
    rawMsg.includes('at least')
  ) {
    return 'Password does not meet security complexity requirements.';
  }

  if (
    status === 401 ||
    status === 403 ||
    rawMsg.includes('jwt') ||
    rawMsg.includes('session') ||
    rawMsg.includes('expired') ||
    rawMsg.includes('otp') ||
    rawMsg.includes('token') ||
    rawMsg.includes('not authenticated') ||
    rawMsg.includes('recovery claim')
  ) {
    return 'Password reset session is invalid or has expired. Please request a new recovery link.';
  }

  return 'Password update failed. The recovery session may have expired.';
}

export interface PasswordRecoveryRequestClient {
  resetPasswordForEmail: (
    email: string,
    options?: { redirectTo?: string }
  ) => Promise<{ data?: any; error: any }>;
}

const VALID_EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export async function executePasswordRecoveryRequest(params: {
  email: string;
  redirectTo?: string;
  authClient: PasswordRecoveryRequestClient | null;
  isConfigured: boolean;
  isOfflineDemoMode: boolean;
}): Promise<{ success: boolean; error?: string }> {
  const { email, redirectTo, authClient, isConfigured, isOfflineDemoMode } = params;
  const cleanEmail = (typeof email === 'string' ? email : '').trim().toLowerCase();

  if (!cleanEmail || !VALID_EMAIL_PATTERN.test(cleanEmail)) {
    return { success: false, error: 'Please provide a valid enterprise email address.' };
  }

  if (!isConfigured || !authClient) {
    if (isOfflineDemoMode) {
      return { success: true };
    }
    return {
      success: false,
      error: 'Password recovery service unavailable in unconfigured production mode.',
    };
  }

  try {
    const { error } = await authClient.resetPasswordForEmail(cleanEmail, {
      redirectTo,
    });

    if (error) {
      const msg = String(error.message ?? '').toLowerCase();
      const status = typeof error.status === 'number' ? error.status : undefined;

      if (status === 429 || msg.includes('rate limit') || msg.includes('too many requests')) {
        return {
          success: false,
          error: 'Too many recovery requests. Please wait a few moments before trying again.',
        };
      }

      if (
        msg.includes('failed to fetch') ||
        msg.includes('network') ||
        msg.includes('timeout') ||
        msg.includes('fetch')
      ) {
        return {
          success: false,
          error: 'Unable to reach the authentication service. Please check your connection and try again.',
        };
      }

      if (
        (status !== undefined && status >= 500) ||
        msg.includes('error sending') ||
        msg.includes('smtp') ||
        msg.includes('redirect')
      ) {
        return {
          success: false,
          error: 'Unable to dispatch password recovery email right now. Please try again shortly.',
        };
      }

      // Neutral anti-enumeration confirmation for user-not-found or non-actionable errors
      return { success: true };
    }

    return { success: true };
  } catch (err) {
    const rawMsg =
      err instanceof Error ? err.message.toLowerCase() : String(err ?? '').toLowerCase();
    if (
      rawMsg.includes('failed to fetch') ||
      rawMsg.includes('network') ||
      rawMsg.includes('timeout') ||
      rawMsg.includes('fetch')
    ) {
      return {
        success: false,
        error: 'Unable to reach the authentication service. Please check your connection and try again.',
      };
    }
    return {
      success: false,
      error: 'Unable to dispatch password recovery email right now. Please try again shortly.',
    };
  }
}

export interface PasswordChangeAuthClient {
  getSession: () => Promise<{
    data: { session: { user?: { id: string; email?: string | null } } | null };
    error: any;
  }>;
  signInWithPassword: (credentials: {
    email: string;
    password: string;
  }) => Promise<{ data: { user: { id: string } | null; session?: any }; error: any }>;
  updateUser: (attributes: {
    password: string;
  }) => Promise<{ data: { user: { id: string } | null }; error: any }>;
}

/**
 * Maps Supabase Auth errors or network exceptions to sanitized, user-facing messages
 * without exposing raw backend diagnostics, tokens, or credentials.
 */
export function sanitizePasswordChangeError(
  error: unknown,
  phase: 'session' | 'reauth' | 'update'
): string {
  const rawMsg = (
    typeof error === 'object' && error !== null && 'message' in error
      ? String((error as { message?: unknown }).message ?? '')
      : String(error ?? '')
  ).toLowerCase();

  const status =
    typeof error === 'object' && error !== null && 'status' in error
      ? Number((error as { status?: unknown }).status)
      : undefined;

  if (
    status === 429 ||
    rawMsg.includes('rate limit') ||
    rawMsg.includes('too many requests') ||
    rawMsg.includes('over_email_send_rate_limit')
  ) {
    return 'Too many password change attempts. Please wait a few minutes and try again.';
  }

  if (
    rawMsg.includes('failed to fetch') ||
    rawMsg.includes('network') ||
    rawMsg.includes('timeout') ||
    rawMsg.includes('fetch')
  ) {
    return 'Unable to reach the authentication service. Please check your connection and try again.';
  }

  if (phase === 'session') {
    return 'Your authentication session has expired or is invalid. Please sign in again.';
  }

  if (phase === 'reauth') {
    if (
      rawMsg.includes('invalid login credentials') ||
      rawMsg.includes('invalid credentials') ||
      rawMsg.includes('wrong password') ||
      status === 400
    ) {
      return 'Current password is incorrect.';
    }
    if (rawMsg.includes('email not confirmed')) {
      return 'Your account email must be confirmed before changing your password.';
    }
    if (
      status === 401 ||
      rawMsg.includes('jwt') ||
      rawMsg.includes('session') ||
      rawMsg.includes('not authenticated')
    ) {
      return 'Your authentication session has expired. Please sign in again.';
    }
    return 'Unable to verify your current password. Please try again.';
  }

  // phase === 'update'
  if (
    rawMsg.includes('same password') ||
    rawMsg.includes('different from the old') ||
    rawMsg.includes('new password should be different')
  ) {
    return 'New password must differ from your current password.';
  }

  if (
    rawMsg.includes('weak') ||
    rawMsg.includes('password should') ||
    rawMsg.includes('complexity') ||
    rawMsg.includes('length') ||
    rawMsg.includes('character')
  ) {
    return 'New password does not meet security complexity requirements.';
  }

  if (
    status === 401 ||
    status === 403 ||
    rawMsg.includes('jwt') ||
    rawMsg.includes('session') ||
    rawMsg.includes('reauthentication') ||
    rawMsg.includes('not authenticated')
  ) {
    return 'Your authentication session has expired. Please sign in again.';
  }

  return 'Unable to update password. Please try again.';
}

/**
 * Executes an authenticated in-session password change:
 * 1. Verifies authenticated user & validates current + new password requirements.
 * 2. Fails honestly in offline demo mode without claiming a real password change.
 * 3. Verifies active session user ID matches currentUser.id.
 * 4. Reauthenticates with signInWithPassword using currentUser.email & currentPassword.
 * 5. Confirms reauthenticated user ID matches currentUser.id.
 * 6. Calls updateUser({ password: newPassword }) while preserving active session & Remember Me tier.
 */
export async function executePasswordChange(params: {
  currentUser: UserProfile | null;
  currentPassword: string;
  newPassword: string;
  authClient: PasswordChangeAuthClient | null;
  isConfigured: boolean;
  isOfflineDemoMode: boolean;
}): Promise<ChangePasswordResult> {
  const {
    currentUser,
    currentPassword,
    newPassword,
    authClient,
    isConfigured,
    isOfflineDemoMode,
  } = params;

  if (!currentUser || !currentUser.id || !currentUser.email) {
    return {
      success: false,
      error: 'Authenticated operator session not found. Please sign in again.',
    };
  }

  if (!currentPassword) {
    return {
      success: false,
      error: 'Current password is required.',
    };
  }

  const strengthCheck = validatePasswordStrength(newPassword, currentPassword);
  if (!strengthCheck.valid) {
    return {
      success: false,
      error:
        strengthCheck.error || 'New password does not meet security requirements.',
    };
  }

  if (!isConfigured || !authClient) {
    if (isOfflineDemoMode) {
      return {
        success: false,
        isDemo: true,
        error:
          'Password changes require live Supabase authentication and cannot be persisted in local demo mode.',
      };
    }
    return {
      success: false,
      error: 'Authentication service is unavailable in unconfigured mode.',
    };
  }

  try {
    const { data: sessionData, error: sessionErr } = await authClient.getSession();
    if (sessionErr) {
      return {
        success: false,
        error: sanitizePasswordChangeError(sessionErr, 'session'),
      };
    }

    const sessionUserId = sessionData?.session?.user?.id;
    if (!sessionUserId) {
      return {
        success: false,
        error: 'Your authentication session has expired. Please sign in again.',
      };
    }

    if (sessionUserId !== currentUser.id) {
      return {
        success: false,
        error: 'Active session mismatch detected. Please sign in again.',
      };
    }

    const cleanEmail = currentUser.email.trim().toLowerCase();
    const { data: reauthData, error: reauthError } =
      await authClient.signInWithPassword({
        email: cleanEmail,
        password: currentPassword,
      });

    if (reauthError) {
      return {
        success: false,
        error: sanitizePasswordChangeError(reauthError, 'reauth'),
      };
    }

    if (!reauthData?.user || reauthData.user.id !== currentUser.id) {
      return {
        success: false,
        error: 'Account verification mismatch. Password was not updated.',
      };
    }

    const { data: updateData, error: updateError } = await authClient.updateUser({
      password: newPassword,
    });

    if (updateError) {
      return {
        success: false,
        error: sanitizePasswordChangeError(updateError, 'update'),
      };
    }

    if (!updateData?.user || updateData.user.id !== currentUser.id) {
      return {
        success: false,
        error: 'Password update could not be verified. Please try again.',
      };
    }

    return { success: true };
  } catch (err) {
    return {
      success: false,
      error: sanitizePasswordChangeError(err, 'update'),
    };
  }
}

export const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [currentUser, setCurrentUser] = useState<UserProfile | null>(getInitialUser);
  const [isAuthReady, setIsAuthReady] = useState<boolean>(isOfflineDemoMode);
  const [rememberMe, setRememberMeState] = useState<boolean>(() => getStorageMode() === 'local');
  const [sessionExpiresAt, setSessionExpiresAt] = useState<string | undefined>(undefined);
  const [isPasswordRecovery, setIsPasswordRecovery] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    const liveSnapshot = extractInitialAuthCallbackSnapshot(
      window.location.search || '',
      window.location.hash || '',
      window.location.pathname || ''
    );
    const bootSnapshot = getInitialAuthCallbackSnapshot();
    const snapshot =
      liveSnapshot.hasAuthError ||
      isBootRecoveryCallbackContext(liveSnapshot) ||
      !bootSnapshot
        ? liveSnapshot
        : bootSnapshot;
    return isBootRecoveryCallbackContext(snapshot);
  });
  const sessionGenerationRef = useRef(0);
  const logoutInFlightRef = useRef<Promise<void> | null>(null);
  const inFlightOtpRef = useRef<{
    tokenHash: string;
    promise: Promise<{ success: boolean; error?: string }>;
  } | null>(null);
  const inFlightCodeRef = useRef<{
    code: string;
    promise: Promise<{ success: boolean; error?: string }>;
  } | null>(null);

  const setRememberMe = (val: boolean): void => {
    setRememberMeState(val);
    const targetMode: StorageMode = val ? 'local' : 'session';
    if (currentUser) {
      // User is currently authenticated: migrate persisted session tokens between storage tiers
      // so active in-memory session, reload restoration, and subsequent auto-refreshes remain synchronized
      migrateStorageMode(targetMode);
      safeStoreDemo(currentUser, val);
    } else {
      // Not authenticated: update storage mode preference directly
      setStorageMode(targetMode);
    }
  };

  useEffect(() => {
    if (!isSupabaseConfigured() || !supabase) {
      if (isOfflineDemoMode && !currentUser) {
        const initial = getInitialUser();
        if (initial) setCurrentUser(initial);
      }
      setIsAuthReady(true);
      return;
    }

    return bindSupabaseAuthLifecycle({
      client: supabase,
      sessionGenerationRef,
      setCurrentUser,
      setSessionExpiresAt,
      setIsAuthReady,
      setIsPasswordRecovery,
    });
  }, []);

  // Periodic signed URL auto-refresh (refreshes before 5-minute expiry)
  useEffect(() => {
    if (!isSupabaseConfigured() || !supabase || !currentUser?.avatarPath) return;

    const client = supabase;
    const currentPath = currentUser.avatarPath;
    const currentUserId = currentUser.id;

    const refreshTimer = setInterval(async () => {
      try {
        const res = await createAvatarSignedUrl(client, currentPath, AVATAR_SIGNED_URL_EXPIRY_SECONDS);
        if (res.success && res.signedUrl) {
          setCurrentUser((prev) => {
            if (!prev || prev.id !== currentUserId || prev.avatarPath !== currentPath) return prev;
            return { ...prev, avatarUrl: res.signedUrl };
          });
        } else {
          // Fall back gracefully to initials if signed URL failed to refresh
          console.warn('[KRYPTRION SOC] Avatar signed URL refresh failed. Reverting to initials.');
          setCurrentUser((prev) => {
            if (!prev || prev.id !== currentUserId || prev.avatarPath !== currentPath) return prev;
            return { ...prev, avatarUrl: undefined };
          });
        }
      } catch {
        // Silently preserve initials on network failure
      }
    }, AVATAR_REFRESH_INTERVAL_MS);

    return () => clearInterval(refreshTimer);
  }, [currentUser?.avatarPath, currentUser?.id]);

  const loginAs = (role: UserRole, isRemember: boolean = rememberMe): void => {
    if (!isOfflineDemoMode) {
      console.warn(
        '[CyberOps SOC Security Warning] Fast persona login is available only in offline development mode.'
      );
      return;
    }
    setStorageMode(isRemember ? 'local' : 'session');
    const profile = DEMO_PERSONAS[role];
    if (!profile) return;
    setCurrentUser(profile);
    safeStoreDemo(profile, isRemember);
  };

  const loginWithCredentials = async (
    email: string,
    pass: string,
    isRemember: boolean = rememberMe
  ): Promise<LoginResult> => {
    const cleanEmail = email.trim().toLowerCase();

    if (!cleanEmail || !pass) {
      return { success: false, error: 'Email and password are required.' };
    }

    // Set storage mode before issuing the login request.
    // If isRemember is false, this immediately purges stale persistent tokens from localStorage.
    setStorageMode(isRemember ? 'local' : 'session');

    if (isSupabaseConfigured() && supabase) {
      const client = supabase;
      sessionGenerationRef.current += 1;
      logoutInFlightRef.current = null;
      try {
        // Safely reset any prior in-memory session or refresh timers without revoking external devices
        await client.auth.signOut({ scope: 'local' }).catch(() => {});
        // Re-enforce storage mode after clean local sign out
        setStorageMode(isRemember ? 'local' : 'session');

        const { data, error } = await client.auth.signInWithPassword({
          email: cleanEmail,
          password: pass,
        });

        if (error) {
          return { success: false, error: error.message };
        }

        if (!data?.user) {
          return { success: false, error: 'Authentication failed. Please verify your credentials.' };
        }

        const { data: profile, error: profileErr } = await client
          .from('user_profiles')
          .select('*')
          .eq('id', data.user.id)
          .single();

        if (profileErr || !profile) {
          await client.auth.signOut().catch(() => {});
          setCurrentUser(null);
          safeRemoveStoredDemo();
          return {
            success: false,
            error: 'User profile not found. Please contact a platform administrator.',
          };
        }

        if (profile.account_status !== 'approved') {
          await client.auth.signOut().catch(() => {});
          setCurrentUser(null);
          safeRemoveStoredDemo();

          if (profile.account_status === 'pending') {
            return {
              success: false,
              error: 'Your account registration is pending administrator approval.',
            };
          }
          if (profile.account_status === 'disabled') {
            return {
              success: false,
              error: 'This account has been disabled. Please contact an administrator.',
            };
          }
          if (profile.account_status === 'rejected') {
            return {
              success: false,
              error: 'This account application was rejected. Please contact security operations.',
            };
          }
          return {
            success: false,
            error: 'Account is not approved for operational access.',
          };
        }

        if (!profile.role) {
          await client.auth.signOut().catch(() => {});
          setCurrentUser(null);
          safeRemoveStoredDemo();
          return {
            success: false,
            error: 'Your account does not have an active operational role assigned.',
          };
        }

        let signedUrl: string | undefined;
        if (profile.avatar_url) {
          try {
            const urlRes = await createAvatarSignedUrl(
              client,
              profile.avatar_url,
              AVATAR_SIGNED_URL_EXPIRY_SECONDS
            );
            if (urlRes.success && urlRes.signedUrl) {
              signedUrl = urlRes.signedUrl;
            }
          } catch {
            // Gracefully fall back to initials if storage bucket is missing
          }
        }

        const userProfile: UserProfile = mapProfileRowToUserProfile(profile, signedUrl);

        return finalizeLoginWithActivity({
          accessToken: data.session?.access_token,
          onAuthenticated: () => {
            clearVerifiedRecoverySession();
            setIsPasswordRecovery(false);
            setCurrentUser(userProfile);
            setSessionExpiresAt(extractSessionExpiresAtIso(data.session?.expires_at));
            safeStoreDemo(userProfile);
          },
        });
      } catch (err: any) {
        return {
          success: false,
          error: err?.message || 'Authentication failed due to a network or service error.',
        };
      }
    }

    if (isOfflineDemoMode) {
      const persona = Object.values(DEMO_PERSONAS).find(
        (p) => p.email.toLowerCase() === cleanEmail
      );
      if (persona) {
        setCurrentUser(persona);
        safeStoreDemo(persona);
        return { success: true };
      }
      return {
        success: false,
        error: `User not found in demo personas. Try one of: ${Object.values(DEMO_PERSONAS).map((p) => p.email).join(', ')}`,
      };
    }

    return {
      success: false,
      error: 'Authentication service unavailable in unconfigured production mode.',
    };
  };

  const register = async (
    email: string,
    pass: string,
    fullName: string
  ): Promise<RegisterResult> => {
    const cleanEmail = email.trim().toLowerCase();
    const cleanName = fullName.trim();

    if (!cleanEmail || !cleanName || !pass) {
      return { success: false, error: 'All fields are required.' };
    }

    const passwordValidation = validatePasswordStrength(pass);
    if (!passwordValidation.valid) {
      return {
        success: false,
        error: passwordValidation.error || 'Password does not meet security requirements.',
      };
    }

    if (!isSupabaseConfigured() || !supabase) {
      if (isOfflineDemoMode) {
        return { success: true, requiresEmailConfirmation: false };
      }
      return {
        success: false,
        error: 'Registration service is unavailable in unconfigured production mode.',
      };
    }

    const client = supabase;

    try {
      const emailRedirectTo = getCanonicalRedirectUrl('login');

      const { data, error } = await client.auth.signUp({
        email: cleanEmail,
        password: pass,
        options: {
          emailRedirectTo,
          data: {
            full_name: cleanName,
          },
        },
      });

      if (error) {
        if (error.message.toLowerCase().includes('already registered')) {
          return {
            success: false,
            error: 'An account with this email address already exists. Please sign in or reset your password.',
          };
        }

        return { success: false, error: error.message };
      }

      if (!data?.user) {
        return { success: false, error: 'Registration did not return a user. Please try again.' };
      }

      if (Array.isArray(data.user.identities) && data.user.identities.length === 0) {
        return {
          success: false,
          error: 'An account with this email address already exists. Please sign in or reset your password.',
        };
      }

      if (data.session) {
        // A profile trigger may create this row. This insert is best-effort and
        // must never grant a role or approve the account.
        const callsign =
          cleanName.replace(/[^a-zA-Z0-9]/g, '').slice(0, 8).toUpperCase() || 'OPERATOR';

        const { error: insertError } = await client.from('user_profiles').insert({
          id: data.user.id,
          email: cleanEmail,
          name: cleanName,
          role: null,
          account_status: 'pending',
          callsign,
          title: 'Pending Operator',
        });

        // A duplicate row can mean the database trigger already created it.
        // Other insert errors should be surfaced rather than silently ignored.
        if (insertError && insertError.code !== '23505') {
          await client.auth.signOut().catch(() => {});
          setCurrentUser(null);
          safeRemoveStoredDemo();
          return {
            success: false,
            error: 'Your account was created, but its pending profile could not be verified. Please contact an administrator.',
          };
        }

        setCurrentUser(null);
        safeRemoveStoredDemo();
        await client.auth.signOut().catch(() => {});
        return { success: true, requiresEmailConfirmation: false };
      }

      return { success: true, requiresEmailConfirmation: true };
    } catch {
      return {
        success: false,
        error: 'Registration failed due to a network or service error.',
      };
    }
  };

  const requestPasswordReset = async (
    email: string
  ): Promise<{ success: boolean; error?: string }> => {
    const emailRedirectTo = getPasswordResetRedirectUrl();
    return executePasswordRecoveryRequest({
      email,
      redirectTo: emailRedirectTo,
      authClient: supabase ? supabase.auth : null,
      isConfigured: isSupabaseConfigured(),
      isOfflineDemoMode,
    });
  };

  const updatePassword = async (
    newPassword: string,
    confirmNewPassword?: string
  ): Promise<PasswordResetResult> => {
    const passwordValidation = validatePasswordStrength(newPassword);
    if (!passwordValidation.valid) {
      return {
        success: false,
        error: passwordValidation.error || 'Password does not meet security requirements.',
      };
    }

    if (typeof confirmNewPassword === 'string' && newPassword !== confirmNewPassword) {
      return {
        success: false,
        error: 'Passwords do not match. Please re-enter your confirmation password.',
      };
    }

    if (!isSupabaseConfigured() || !supabase) {
      if (isOfflineDemoMode) {
        setIsPasswordRecovery(false);
        return { success: true, accountStatus: 'approved' };
      }
      return {
        success: false,
        error: 'Authentication service unavailable in unconfigured production mode.',
      };
    }

    const client = supabase;
    try {
      const { data: recoverySessionData } = await client.auth.getSession();
      const recoverySession = recoverySessionData?.session;
      const recoveryAccessToken = recoverySession?.access_token;

      if (
        !recoveryAccessToken ||
        !isVerifiedRecoverySession(recoverySession, {
          confirmedRecoveryContext: isPasswordRecovery,
        })
      ) {
        clearVerifiedRecoverySession();
        setIsPasswordRecovery(false);
        return {
          success: false,
          error: 'Password reset session is invalid or has expired. Please request a new recovery link.',
        };
      }

      // Attempt server-verified recovery execution & activity recording first
      const apiRes = await callAccountActivityEndpoint(
        '/security/complete-recovery',
        recoveryAccessToken,
        typeof confirmNewPassword === 'string'
          ? { newPassword, confirmNewPassword }
          : { newPassword }
      );

      if (
        apiRes.code !== 'ACTIVITY_SERVICE_UNCONFIGURED' &&
        apiRes.code !== 'AUTH_CLIENT_UNCONFIGURED' &&
        apiRes.code !== 'ENDPOINT_UNREACHABLE'
      ) {
        if (!apiRes.ok) {
          if (apiRes.status === 401 || apiRes.code === 'RECOVERY_CLAIM_REQUIRED') {
            clearVerifiedRecoverySession();
            setIsPasswordRecovery(false);
          }
          return {
            success: false,
            error:
              apiRes.error ||
              'Password reset session is invalid or has expired. Please request a new recovery link.',
          };
        }

        sessionGenerationRef.current += 1;
        await client.auth.signOut().catch(() => {});
        setCurrentUser(null);
        setSessionExpiresAt(undefined);
        safeRemoveStoredDemo();
        clearVerifiedRecoverySession();
        clearAllAuthStorage();
        setIsPasswordRecovery(false);

        return { success: true, accountStatus: apiRes.accountStatus || 'pending' };
      }

      const { data, error } = await client.auth.updateUser({
        password: newPassword,
      });

      if (error) {
        return { success: false, error: sanitizePasswordResetError(error) };
      }

      if (!data?.user) {
        clearVerifiedRecoverySession();
        setIsPasswordRecovery(false);
        return {
          success: false,
          error: 'Password reset session is invalid or has expired. Please request a new recovery link.',
        };
      }

      // Check profile status to ensure recovery never grants unauthorized workspace access
      const { data: profile } = await client
        .from('user_profiles')
        .select('account_status, role')
        .eq('id', data.user.id)
        .single();

      const accountStatus = profile?.account_status || 'pending';

      // Always clear recovery session and sign out to force clean login with selected Remember Me settings
      sessionGenerationRef.current += 1;
      await client.auth.signOut().catch(() => {});
      setCurrentUser(null);
      setSessionExpiresAt(undefined);
      safeRemoveStoredDemo();
      clearVerifiedRecoverySession();
      clearAllAuthStorage();
      setIsPasswordRecovery(false);

      return { success: true, accountStatus };
    } catch (err: any) {
      return {
        success: false,
        error: sanitizePasswordResetError(err),
      };
    }
  };

  const changePassword = async (
    currentPassword: string,
    newPassword: string,
    confirmNewPassword?: string
  ): Promise<ChangePasswordResult> => {
    if (!currentUser || !currentUser.id || !currentUser.email) {
      return {
        success: false,
        error: 'Authenticated operator session not found. Please sign in again.',
      };
    }

    if (!currentPassword) {
      return {
        success: false,
        error: 'Current password is required.',
      };
    }

    const strengthCheck = validatePasswordStrength(newPassword, currentPassword);
    if (!strengthCheck.valid) {
      return {
        success: false,
        error: strengthCheck.error || 'New password does not meet security requirements.',
      };
    }

    if (typeof confirmNewPassword === 'string' && newPassword !== confirmNewPassword) {
      return {
        success: false,
        error: 'New password and confirmation password do not match.',
      };
    }

    if (isSupabaseConfigured() && supabase) {
      try {
        const { data: sessionData } = await supabase.auth.getSession();
        const accessToken = sessionData?.session?.access_token;
        if (accessToken) {
          const apiRes = await callAccountActivityEndpoint(
            '/security/change-password',
            accessToken,
            typeof confirmNewPassword === 'string'
              ? { currentPassword, newPassword, confirmNewPassword }
              : { currentPassword, newPassword }
          );

          if (
            apiRes.code !== 'ACTIVITY_SERVICE_UNCONFIGURED' &&
            apiRes.code !== 'AUTH_CLIENT_UNCONFIGURED' &&
            apiRes.code !== 'ENDPOINT_UNREACHABLE'
          ) {
            if (apiRes.ok) {
              return { success: true };
            }
            return {
              success: false,
              error:
                apiRes.error ||
                'Unable to update password. Please verify your entries and try again.',
            };
          }
        }
      } catch {
        // Fall back to direct client reauthentication + updateUser when server route is unavailable
      }
    }

    return executePasswordChange({
      currentUser,
      currentPassword,
      newPassword,
      authClient: supabase ? supabase.auth : null,
      isConfigured: isSupabaseConfigured(),
      isOfflineDemoMode,
    });
  };

  const updateProfile = async (
    input: UpdateProfileInput
  ): Promise<UpdateProfileResult> => {
    if (!currentUser) {
      return { success: false, error: 'User session not found. Please log in.' };
    }

    const validation = validateProfileInput(input);
    if (!validation.valid || !validation.sanitized) {
      return { success: false, error: validation.error || 'Invalid profile information.' };
    }

    const { name, callsign, title } = validation.sanitized;

    if (isSupabaseConfigured() && supabase) {
      const client = supabase;
      try {
        // Enforce strict security boundary: update ONLY permitted columns (name, callsign, title, updated_at).
        // NEVER include role, email, account_status, approved_by, approved_at, or last_audit_id.
        const { data, error } = await client
          .from('user_profiles')
          .update({
            name,
            callsign,
            title,
            updated_at: new Date().toISOString(),
          })
          .eq('id', currentUser.id)
          .select()
          .single();

        if (error) {
          console.error('[KRYPTRION SOC] Profile update failed in database:', error);
          return { success: false, error: error.message || 'Database update failed.' };
        }

        const updatedProfile: UserProfile = {
          ...currentUser,
          name: data?.name || name,
          callsign: data?.callsign || callsign,
          title: data?.title || title,
        };

        setCurrentUser(updatedProfile);
        safeStoreDemo(updatedProfile, rememberMe);
        return { success: true, profile: updatedProfile };
      } catch (err: any) {
        console.error('[KRYPTRION SOC] Profile update error:', err);
        return {
          success: false,
          error: err?.message || 'Profile update failed due to a network or database error.',
        };
      }
    }

    // Offline Demo / Development Mode
    if (isOfflineDemoMode) {
      const updatedProfile: UserProfile = {
        ...currentUser,
        name,
        callsign,
        title,
      };

      setCurrentUser(updatedProfile);
      safeStoreDemo(updatedProfile, rememberMe);
      return { success: true, profile: updatedProfile };
    }

    return {
      success: false,
      error: 'Profile update service unavailable in unconfigured mode.',
    };
  };

  const uploadAvatar = async (file: File): Promise<AvatarUploadResult> => {
    if (!currentUser) {
      return { success: false, error: 'User session not found. Please log in.' };
    }

    // 1. Client-side file validation (MIME, size, magic bytes)
    const validation = await validateAvatarFile(file);
    if (!validation.valid || !validation.extension) {
      return { success: false, error: validation.error || 'Invalid image file.' };
    }

    // 2. Supabase Cloud Storage Mode
    if (isSupabaseConfigured() && supabase) {
      const client = supabase;
      const previousPath = currentUser.avatarPath;

      // Strictly construct isolated path under authenticated user's ID
      let objectPath: string;
      try {
        objectPath = constructAvatarPath(currentUser.id, validation.extension);
      } catch (err: any) {
        return { success: false, error: err?.message || 'Failed to construct secure storage path.' };
      }

      // Upload new avatar file into user's folder
      const uploadRes = await uploadAvatarObject(
        client,
        currentUser.id,
        file,
        objectPath,
        validation.mimeType || file.type
      );

      if (!uploadRes.success) {
        return { success: false, error: uploadRes.error || 'Failed to upload photo to storage.' };
      }

      // Update user_profiles.avatar_url with the object path
      const { error: dbError } = await client
        .from('user_profiles')
        .update({
          avatar_url: objectPath,
          updated_at: new Date().toISOString(),
        })
        .eq('id', currentUser.id);

      // Database persistence failed: rollback newly uploaded storage object
      if (dbError) {
        console.error('[KRYPTRION SOC] Database update failed after avatar upload. Rolling back storage file:', dbError);
        await deleteAvatarObject(client, objectPath, currentUser.id).catch(() => {});
        return {
          success: false,
          error: dbError.message || 'Failed to persist avatar reference in profile database.',
        };
      }

      // Generate short-lived signed URL for display
      const signedRes = await createAvatarSignedUrl(client, objectPath, AVATAR_SIGNED_URL_EXPIRY_SECONDS);
      const signedUrl = signedRes.success ? signedRes.signedUrl : undefined;

      // Clean up previous avatar object from storage if one existed
      if (previousPath && previousPath !== objectPath) {
        deleteAvatarObject(client, previousPath, currentUser.id).catch((err) =>
          console.warn('[KRYPTRION SOC] Failed to clean up prior avatar object:', err)
        );
      }

      // Update in-memory state
      const updatedProfile: UserProfile = {
        ...currentUser,
        avatarUrl: signedUrl,
        avatarPath: objectPath,
      };

      setCurrentUser(updatedProfile);
      safeStoreDemo(updatedProfile, rememberMe);
      return { success: true, avatarUrl: signedUrl, avatarPath: objectPath };
    }

    // 3. Offline Demo Mode (memory-only preview)
    if (isOfflineDemoMode) {
      const memoryPreviewUrl = typeof window !== 'undefined' ? URL.createObjectURL(file) : undefined;
      const updatedProfile: UserProfile = {
        ...currentUser,
        avatarUrl: memoryPreviewUrl,
        avatarPath: undefined,
      };
      setCurrentUser(updatedProfile);
      return {
        success: true,
        avatarUrl: memoryPreviewUrl,
        isDemo: true,
      };
    }

    return {
      success: false,
      error: 'Avatar storage service is unavailable in unconfigured production mode.',
    };
  };

  const removeAvatar = async (): Promise<AvatarRemoveResult> => {
    if (!currentUser) {
      return { success: false, error: 'User session not found. Please log in.' };
    }

    // 1. Supabase Cloud Mode
    if (isSupabaseConfigured() && supabase) {
      const client = supabase;
      const previousPath = currentUser.avatarPath;

      // Update database first: set avatar_url to null
      const { error: dbError } = await client
        .from('user_profiles')
        .update({
          avatar_url: null,
          updated_at: new Date().toISOString(),
        })
        .eq('id', currentUser.id);

      if (dbError) {
        return {
          success: false,
          error: dbError.message || 'Failed to clear avatar from user profile.',
        };
      }

      // Update in-memory state immediately
      const updatedProfile: UserProfile = {
        ...currentUser,
        avatarUrl: undefined,
        avatarPath: undefined,
      };
      setCurrentUser(updatedProfile);
      safeStoreDemo(updatedProfile, rememberMe);

      // Attempt storage deletion of previous object
      let warning: string | undefined;
      if (previousPath) {
        try {
          const delRes = await deleteAvatarObject(client, previousPath, currentUser.id);
          if (!delRes.success) {
            warning = delRes.error;
          }
        } catch (err: any) {
          warning = err?.message;
        }
      }

      return { success: true, warning };
    }

    // 2. Offline Demo Mode
    if (isOfflineDemoMode) {
      if (currentUser.avatarUrl && currentUser.avatarUrl.startsWith('blob:')) {
        try {
          URL.revokeObjectURL(currentUser.avatarUrl);
        } catch {}
      }

      const updatedProfile: UserProfile = {
        ...currentUser,
        avatarUrl: undefined,
        avatarPath: undefined,
      };
      setCurrentUser(updatedProfile);
      safeStoreDemo(updatedProfile, rememberMe);
      return { success: true };
    }

    return {
      success: false,
      error: 'Avatar storage service is unavailable in unconfigured production mode.',
    };
  };

  const performGlobalSignOut = (
    trigger: 'logout' | 'revoke_all'
  ): Promise<void> => {
    return executeGlobalSignOut({
      trigger,
      isConfigured: isSupabaseConfigured(),
      client: supabase,
      sessionGenerationRef,
      inFlightRef: logoutInFlightRef,
      setCurrentUser,
      setSessionExpiresAt,
      setIsAuthReady,
      clearStoredDemo: safeRemoveStoredDemo,
      clearAuthStorage: clearAllAuthStorage,
      clearWorkspaceStorage: () => {
        clearVerifiedRecoverySession();
        if (typeof window !== 'undefined') {
          try {
            sessionStorage.removeItem('cyberops_soc_in_workspace');
            sessionStorage.removeItem('cyberops_soc_workspace_view');
            sessionStorage.removeItem('cyberops_soc_public_route');
          } catch {
            // Ignore storage errors in restricted contexts
          }
        }
      },
      dispatchActivityEndpoint: callAccountActivityEndpoint,
    });
  };

  const logout = async (): Promise<void> => {
    await performGlobalSignOut('logout');
  };

  const signOutOtherSessions = async (): Promise<SessionActionResult> => {
    if (!currentUser) {
      return {
        success: false,
        error: 'Authenticated operator session not found. Please sign in again.',
      };
    }

    if (isSupabaseConfigured() && supabase) {
      try {
        const { data: sessionData } = await supabase.auth.getSession();
        const accessToken = sessionData?.session?.access_token;
        if (accessToken) {
          const apiRes = await callAccountActivityEndpoint(
            '/sessions/revoke-others',
            accessToken
          );
          if (
            apiRes.code !== 'ACTIVITY_SERVICE_UNCONFIGURED' &&
            apiRes.code !== 'ENDPOINT_UNREACHABLE'
          ) {
            if (apiRes.ok) {
              return { success: true };
            }
            return {
              success: false,
              error:
                apiRes.error ||
                'Unable to revoke other active sessions. Please try again.',
            };
          }
        }
      } catch {
        // Fall back to direct Supabase client signOut({ scope: 'others' }) when endpoint unavailable
      }
    }

    return executeSignOutOtherSessions({
      currentUser,
      authClient: supabase ? supabase.auth : null,
      isConfigured: isSupabaseConfigured(),
      isOfflineDemoMode,
    });
  };

  const signOutAllSessions = async (): Promise<void> => {
    await performGlobalSignOut('revoke_all');
  };

  const sessionMetadata = buildSessionMetadata({
    currentUser,
    isLiveConfigured: isSupabaseConfigured() && Boolean(supabase),
    persistenceMode: rememberMe ? 'local' : 'session',
    sessionExpiresAt,
  });

  const switchRoleDemo = (role: UserRole): void => {
    if (!isOfflineDemoMode) {
      console.warn(
        '[CyberOps SOC Security Warning] Demo role switching is available only in offline development mode.'
      );
      return;
    }

    const profile = DEMO_PERSONAS[role];
    if (!profile) return;

    setCurrentUser(profile);
    safeStoreDemo(profile, rememberMe);
  };

  const verifyEmailOtp = async (
    tokenHash: string,
    type: 'signup' | 'email' = 'signup'
  ): Promise<{ success: boolean; error?: string }> => {
    if (!tokenHash || !tokenHash.trim()) {
      return { success: false, error: 'Verification token is missing or malformed.' };
    }

    if (!isSupabaseConfigured() || !supabase) {
      if (isOfflineDemoMode) {
        return { success: true };
      }
      return {
        success: false,
        error: 'Authentication service unavailable in unconfigured production mode.',
      };
    }

    const client = supabase;
    try {
      const { data, error } = await client.auth.verifyOtp({
        token_hash: tokenHash.trim(),
        type: type === 'email' ? 'email' : 'signup',
      });

      if (error) {
        return { success: false, error: error.message };
      }

      // If user profile is not approved, sign out locally so no unauthorized workspace state remains
      if (data?.session?.user) {
        const { data: profile } = await client
          .from('user_profiles')
          .select('account_status, role')
          .eq('id', data.session.user.id)
          .single();

        if (!profile || profile.account_status !== 'approved' || !profile.role) {
          sessionGenerationRef.current += 1;
          await client.auth.signOut().catch(() => {});
          setCurrentUser(null);
          safeRemoveStoredDemo();
        }
      }

      return { success: true };
    } catch (err: any) {
      return {
        success: false,
        error: err?.message || 'Email verification failed due to a network error.',
      };
    }
  };

  const verifyRecoveryOtp = useCallback(
    (tokenHash: string): Promise<{ success: boolean; error?: string }> => {
      const cleanHash = typeof tokenHash === 'string' ? tokenHash.trim() : '';
      if (cleanHash && inFlightOtpRef.current?.tokenHash === cleanHash) {
        return inFlightOtpRef.current.promise;
      }

      const run = (async () => {
        const res = await executeRecoveryOtpVerification({
          tokenHash: cleanHash,
          authClient: supabase ? supabase.auth : null,
          isConfigured: isSupabaseConfigured(),
          isOfflineDemoMode,
          onSessionVerified: (session) => {
            sessionGenerationRef.current += 1;
            setCurrentUser(null);
            setSessionExpiresAt(extractSessionExpiresAtIso(session?.expires_at));
            safeRemoveStoredDemo();
            setIsPasswordRecovery(true);
            setIsAuthReady(true);
          },
        });

        if (res.success && (!isSupabaseConfigured() || !supabase) && isOfflineDemoMode) {
          setIsPasswordRecovery(true);
        } else if (!res.success) {
          setIsPasswordRecovery(false);
        }

        return res;
      })().finally(() => {
        if (inFlightOtpRef.current?.tokenHash === cleanHash) {
          inFlightOtpRef.current = null;
        }
      });

      if (cleanHash) {
        inFlightOtpRef.current = { tokenHash: cleanHash, promise: run };
      }
      return run;
    },
    []
  );

  const exchangeRecoveryCode = useCallback(
    (code: string): Promise<{ success: boolean; error?: string }> => {
      const cleanCode = typeof code === 'string' ? code.trim() : '';
      if (cleanCode && inFlightCodeRef.current?.code === cleanCode) {
        return inFlightCodeRef.current.promise;
      }

      const run = (async () => {
        const res = await executeRecoveryCodeExchange({
          code: cleanCode,
          authClient: supabase ? supabase.auth : null,
          isConfigured: isSupabaseConfigured(),
          isOfflineDemoMode,
          onSessionVerified: (session) => {
            sessionGenerationRef.current += 1;
            setCurrentUser(null);
            setSessionExpiresAt(extractSessionExpiresAtIso(session?.expires_at));
            safeRemoveStoredDemo();
            setIsPasswordRecovery(true);
            setIsAuthReady(true);
          },
        });

        if (res.success && (!isSupabaseConfigured() || !supabase) && isOfflineDemoMode) {
          setIsPasswordRecovery(true);
        } else if (!res.success) {
          setIsPasswordRecovery(false);
        }

        return res;
      })().finally(() => {
        if (inFlightCodeRef.current?.code === cleanCode) {
          inFlightCodeRef.current = null;
        }
      });

      if (cleanCode) {
        inFlightCodeRef.current = { code: cleanCode, promise: run };
      }
      return run;
    },
    []
  );

  const cancelPasswordRecovery = useCallback(async (): Promise<void> => {
    setIsPasswordRecovery(false);
    if (isSupabaseConfigured() && supabase) {
      try {
        const { data } = await supabase.auth.getSession();
        const activeSession = data?.session;
        // Only revoke if the active session is genuinely a recovery session;
        // never clobber an unrelated logged-in operator's session on an expired/invalid link.
        if (isRecoverySession(activeSession) || matchesVerifiedRecoverySession(activeSession)) {
          sessionGenerationRef.current += 1;
          await supabase.auth.signOut({ scope: 'local' }).catch(() => {});
          setCurrentUser(null);
          setSessionExpiresAt(undefined);
          safeRemoveStoredDemo();
          clearAllAuthStorage();
        }
      } catch {
        // Ignore cleanup failures during cancellation
      }
    }
    clearVerifiedRecoverySession();
  }, []);

  return (
    <AuthContext.Provider
      value={{
        currentUser,
        isAuthenticated: !!currentUser,
        isAuthReady,
        loginAs,
        loginWithCredentials,
        register,
        requestPasswordReset,
        updatePassword,
        changePassword,
        updateProfile,
        uploadAvatar,
        removeAvatar,
        isPasswordRecovery,
        setIsPasswordRecovery,
        cancelPasswordRecovery,
        verifyRecoveryOtp,
        exchangeRecoveryCode,
        sessionMetadata,
        signOutOtherSessions,
        signOutAllSessions,
        logout,
        switchRoleDemo,
        rememberMe,
        setRememberMe,
        verifyEmailOtp,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

export function mapProfileRowToUserProfile(row: any, signedUrl?: string): UserProfile {
  return {
    id: row.id,
    name: row.name || row.email,
    email: row.email,
    role: row.role,
    callsign: row.callsign || 'OPERATOR',
    title: row.title || 'Security Operator',
    avatarUrl: signedUrl,
    avatarPath: row.avatar_url || undefined,
    accountStatus: row.account_status,
    approvedBy: row.approved_by,
    approvedAt: row.approved_at,
    createdAt: row.created_at,
    lastAuditId: row.last_audit_id,
    platformUserId: row.platform_user_id ?? null,
    lastLoginAt: row.last_login_at ?? null,
  };
}

export function bindSupabaseAuthLifecycle(params: {
  client: any;
  sessionGenerationRef: { current: number };
  setCurrentUser: (user: UserProfile | null) => void;
  setSessionExpiresAt: (iso: string | undefined) => void;
  setIsAuthReady: (ready: boolean) => void;
  setIsPasswordRecovery: (recovery: boolean) => void;
  confirmedRecoveryContext?: boolean;
  clearStoredDemo?: () => void;
  resolveAvatarSignedUrl?: (
    client: any,
    path: string,
    expiresInSeconds: number
  ) => Promise<{ success: boolean; signedUrl?: string }>;
}): () => void {
  const {
    client,
    sessionGenerationRef,
    setCurrentUser,
    setSessionExpiresAt,
    setIsAuthReady,
    setIsPasswordRecovery,
    confirmedRecoveryContext = isBootRecoveryCallbackContext(getInitialAuthCallbackSnapshot()),
    clearStoredDemo = safeRemoveStoredDemo,
    resolveAvatarSignedUrl = createAvatarSignedUrl,
  } = params;

  let isMounted = true;

  const syncSessionUser = async (userId: string, generation: number) => {
    try {
      const { data: profile, error } = await client
        .from('user_profiles')
        .select('*')
        .eq('id', userId)
        .single();

      // 1. Invalidation checks: component unmounted or newer session generation started
      if (!isMounted || sessionGenerationRef.current !== generation) {
        return;
      }

      // 2. Double-check session is still active and belongs to the same user
      const { data: activeSessionData } = await client.auth.getSession();
      if (!isMounted || sessionGenerationRef.current !== generation) {
        return;
      }
      if (!activeSessionData.session?.user || activeSessionData.session.user.id !== userId) {
        console.warn('[CyberOps SOC] Stale session profile response discarded: user changed or signed out.');
        return;
      }

      if (error || !profile) {
        console.warn('[CyberOps SOC] Profile not found for authenticated user. Failing closed.');
        sessionGenerationRef.current += 1;
        // Defer signOut outside callback to avoid auth lock contention
        setTimeout(() => {
          client.auth.signOut().catch(() => {});
        }, 0);
        if (!isMounted || sessionGenerationRef.current !== generation + 1) return;
        setCurrentUser(null);
        setSessionExpiresAt(undefined);
        clearStoredDemo();
        setIsAuthReady(true);
        return;
      }

      if (profile.account_status !== 'approved' || !profile.role) {
        console.warn(
          `[CyberOps SOC] User ${profile.email} has status "${profile.account_status}" and role "${profile.role}". Workspace access denied.`
        );
        sessionGenerationRef.current += 1;
        setTimeout(() => {
          client.auth.signOut().catch(() => {});
        }, 0);
        if (!isMounted || sessionGenerationRef.current !== generation + 1) return;
        setCurrentUser(null);
        setSessionExpiresAt(undefined);
        clearStoredDemo();
        setIsAuthReady(true);
        return;
      }

      // Resolve private signed URL for avatar object path if present
      let signedUrl: string | undefined;
      if (profile.avatar_url) {
        try {
          const urlRes = await resolveAvatarSignedUrl(
            client,
            profile.avatar_url,
            AVATAR_SIGNED_URL_EXPIRY_SECONDS
          );
          if (urlRes.success && urlRes.signedUrl) {
            signedUrl = urlRes.signedUrl;
          }
        } catch {
          // Gracefully fall back to initials if storage bucket is missing or unprovisioned
        }
      }

      // Re-verify mount and session generation after avatar URL resolution so logout,
      // unmount, or a newer login/session cannot be overwritten by stale restoration.
      if (!isMounted || sessionGenerationRef.current !== generation) {
        return;
      }

      const mapped = mapProfileRowToUserProfile(profile, signedUrl);
      setCurrentUser(mapped);
      setSessionExpiresAt(extractSessionExpiresAtIso(activeSessionData.session?.expires_at));
      setIsAuthReady(true);
    } catch (err) {
      if (!isMounted || sessionGenerationRef.current !== generation) return;
      console.error('[CyberOps SOC] Error syncing session profile:', err);
      setCurrentUser(null);
      setSessionExpiresAt(undefined);
      clearStoredDemo();
      setIsAuthReady(true);
    }
  };

  const initialGen = ++sessionGenerationRef.current;
  client.auth.getSession().then(({ data: { session } }: any) => {
    if (!isMounted || sessionGenerationRef.current !== initialGen) return;
    if (session?.user) {
      if (
        isRecoverySession(session) ||
        isVerifiedRecoverySession(session, { confirmedRecoveryContext })
      ) {
        // Keep recovery-only sessions strictly isolated from workspace authentication
        // (and prevent premature signOut of pending accounts during password recovery).
        recordVerifiedRecoverySession(session);
        setIsPasswordRecovery(true);
        setCurrentUser(null);
        setSessionExpiresAt(extractSessionExpiresAtIso(session.expires_at));
        clearStoredDemo();
        setIsAuthReady(true);
        return;
      }
      setSessionExpiresAt(extractSessionExpiresAtIso(session.expires_at));
      syncSessionUser(session.user.id, initialGen);
    } else {
      setCurrentUser(null);
      setSessionExpiresAt(undefined);
      clearStoredDemo();
      setIsAuthReady(true);
    }
  }).catch((err: any) => {
    if (!isMounted || sessionGenerationRef.current !== initialGen) return;
    console.error('[CyberOps SOC] Error checking initial session:', err);
    setCurrentUser(null);
    setSessionExpiresAt(undefined);
    clearStoredDemo();
    setIsAuthReady(true);
  });

  const {
    data: { subscription },
  } = client.auth.onAuthStateChange((event: string, session: any) => {
    if (!isMounted) return;
    if (
      event === 'PASSWORD_RECOVERY' ||
      (session?.user &&
        (isRecoverySession(session) ||
          isVerifiedRecoverySession(session, { confirmedRecoveryContext })))
    ) {
      sessionGenerationRef.current += 1;
      if (session) {
        recordVerifiedRecoverySession(session);
      }
      setIsPasswordRecovery(true);
      setCurrentUser(null);
      setSessionExpiresAt(extractSessionExpiresAtIso(session?.expires_at));
      clearStoredDemo();
      setIsAuthReady(true);
      // Do not sync as normal workspace session before explicit password reset
      return;
    }
    const currentGen = ++sessionGenerationRef.current;
    if (event === 'SIGNED_OUT' || !session?.user) {
      if (event === 'SIGNED_OUT') {
        clearVerifiedRecoverySession();
        setIsPasswordRecovery(false);
      }
      setCurrentUser(null);
      setSessionExpiresAt(undefined);
      clearStoredDemo();
      setIsAuthReady(true);
    } else if (session?.user) {
      setSessionExpiresAt(extractSessionExpiresAtIso(session.expires_at));
      syncSessionUser(session.user.id, currentGen);
    }
  });

  return () => {
    isMounted = false;
    sessionGenerationRef.current += 1;
    subscription.unsubscribe();
  };
}

export interface GlobalSignOutClient {
  auth: {
    getSession: () => Promise<{
      data: { session: { access_token?: string } | null };
      error?: any;
    }>;
    getUser?: (jwt?: string) => Promise<{
      data: { user: { id: string } | null };
      error: any;
    }>;
    signOut: (options?: { scope?: 'global' | 'others' | 'local' }) => Promise<{ error: any }>;
  };
}

export interface ExecuteGlobalSignOutParams {
  trigger: 'logout' | 'revoke_all';
  isConfigured: boolean;
  client: GlobalSignOutClient | null;
  sessionGenerationRef: { current: number };
  inFlightRef: { current: Promise<void> | null };
  setCurrentUser: (user: UserProfile | null) => void;
  setSessionExpiresAt: (iso: string | undefined) => void;
  setIsAuthReady: (ready: boolean) => void;
  clearStoredDemo?: () => void;
  clearAuthStorage?: () => void;
  clearWorkspaceStorage?: () => void;
  dispatchActivityEndpoint?: (
    endpointPath: string,
    accessToken: string | undefined
  ) => Promise<AccountActivityApiResponse>;
}

function isTerminatedSessionAuthError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const errObj = error as { name?: unknown; code?: unknown; message?: unknown; status?: unknown };
  const name = typeof errObj.name === 'string' ? errObj.name.toLowerCase() : '';
  const code = typeof errObj.code === 'string' ? errObj.code.toLowerCase() : '';
  const message = typeof errObj.message === 'string' ? errObj.message.toLowerCase() : '';
  const status = typeof errObj.status === 'number' ? errObj.status : undefined;

  if (
    name === 'authsessionmissingerror' ||
    code === 'session_not_found' ||
    message.includes('auth session missing') ||
    message.includes('session_not_found') ||
    message.includes('session from session_id claim in jwt does not exist')
  ) {
    return true;
  }

  if ((status === 401 || status === 403) && !message.includes('api key')) {
    return true;
  }

  return false;
}

/**
 * Executes global sign-out with:
 * - In-flight promise deduplication to prevent duplicate logout activity dispatches.
 * - Pre-sign-out access token capture and active session check (skipping server logout
 *   activity dispatch when the server session is already missing/terminated).
 * - Deferred clearAllAuthStorage() in finally so client.auth.signOut({ scope: 'global' })
 *   still retains access to Supabase storage as a fallback before local cleanup completes.
 */
export function executeGlobalSignOut(params: ExecuteGlobalSignOutParams): Promise<void> {
  if (params.inFlightRef.current) {
    return params.inFlightRef.current;
  }

  const {
    trigger,
    isConfigured,
    client,
    sessionGenerationRef,
    inFlightRef,
    setCurrentUser,
    setSessionExpiresAt,
    setIsAuthReady,
    clearStoredDemo = safeRemoveStoredDemo,
    clearAuthStorage = clearAllAuthStorage,
    clearWorkspaceStorage = () => {},
    dispatchActivityEndpoint = callAccountActivityEndpoint,
  } = params;

  let inFlightPromise: Promise<void> | null = null;
  let completedSynchronously = false;

  const run = async (): Promise<void> => {
    try {
      const logoutGen = ++sessionGenerationRef.current;

      let accessToken: string | undefined;
      if (isConfigured && client) {
        try {
          const { data: sessionData } = await client.auth.getSession();
          accessToken = sessionData?.session?.access_token;
        } catch {
          accessToken = undefined;
        }
      }

      // Immediate UI sign-out and workspace/demo cleanup.
      // Intentionally defer clearAuthStorage() to finally so client.auth.signOut({ scope: 'global' })
      // can still read Supabase storage keys as a fallback if needed.
      setCurrentUser(null);
      setSessionExpiresAt(undefined);
      clearStoredDemo();
      setIsAuthReady(true);
      clearWorkspaceStorage();

      try {
        if (isConfigured && client) {
          let sessionAlreadyTerminated = false;

          if (accessToken && typeof client.auth.getUser === 'function') {
            try {
              const { data: userData, error: userError } = await client.auth.getUser(accessToken);
              if (userError) {
                if (isTerminatedSessionAuthError(userError)) {
                  sessionAlreadyTerminated = true;
                }
              } else if (!userData?.user) {
                sessionAlreadyTerminated = true;
              }
            } catch (userCheckErr) {
              if (isTerminatedSessionAuthError(userCheckErr)) {
                sessionAlreadyTerminated = true;
              }
            }
          }

          if (accessToken && !sessionAlreadyTerminated) {
            const endpoint =
              trigger === 'revoke_all' ? '/sessions/revoke-all' : '/sessions/logout';
            await dispatchActivityEndpoint(endpoint, accessToken).catch(() => {});
          } else if (accessToken && sessionAlreadyTerminated) {
            console.info(
              '[KRYPTRION Auth] Skipping server logout activity request: Supabase session is already terminated.'
            );
          }

          await client.auth.signOut({ scope: 'global' });
        }
      } catch (err) {
        // Local UI state remains cleared even if remote sign-out fails.
        console.warn('[CyberOps SOC] Remote signOut threw:', err);
      } finally {
        // Always wipe local Supabase auth storage after remote sign-out attempts complete or fail.
        clearAuthStorage();
        if (sessionGenerationRef.current === logoutGen) {
          setCurrentUser(null);
          setSessionExpiresAt(undefined);
          clearStoredDemo();
        }
      }
    } finally {
      completedSynchronously = true;
      if (inFlightPromise && inFlightRef.current === inFlightPromise) {
        inFlightRef.current = null;
      }
    }
  };

  inFlightPromise = run();
  if (!completedSynchronously) {
    inFlightRef.current = inFlightPromise;
  }

  return inFlightPromise;
}
