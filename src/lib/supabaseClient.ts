/**
 * CyberOps SOC — Supabase Browser Client
 *
 * Provides a typed Supabase client configured strictly with public Vite environment variables.
 *
 * Security & Environment Safeguards:
 * 1. Reads ONLY public VITE_SUPABASE_URL and public client key variables
 *    (VITE_SUPABASE_ANON_KEY or VITE_SUPABASE_PUBLISHABLE_KEY).
 * 2. Deterministic precedence: VITE_SUPABASE_ANON_KEY takes precedence over
 *    VITE_SUPABASE_PUBLISHABLE_KEY if both are configured (preserving backward compatibility).
 * 3. Supports both modern Supabase publishable keys (sb_publishable_...) and legacy anon JWTs (eyJ...).
 * 4. Never accesses or imports server-side secrets (e.g. SUPABASE_SERVICE_ROLE_KEY).
 * 5. In production builds (import.meta.env.PROD), missing or placeholder configuration
 *    fails closed to prevent unauthorized fallback to unauthenticated demo personas.
 * 6. In development builds (import.meta.env.DEV), missing configuration safely indicates
 *    that development/demo mode may be utilized by local repositories.
 */

import { createClient, SupabaseClient } from '@supabase/supabase-js';

const rawEnv = typeof import.meta !== 'undefined' ? (import.meta.env as Record<string, string | boolean | undefined> | undefined) : undefined;
const nodeEnv = typeof process !== 'undefined' ? process.env : undefined;

const rawAnonKey = rawEnv?.VITE_SUPABASE_ANON_KEY as string | undefined;
const rawPublishableKey = rawEnv?.VITE_SUPABASE_PUBLISHABLE_KEY as string | undefined;

const nodeAnonKey = nodeEnv?.VITE_SUPABASE_ANON_KEY;
const nodePublishableKey = nodeEnv?.VITE_SUPABASE_PUBLISHABLE_KEY;

const effectiveAnonKey = rawAnonKey ?? nodeAnonKey;
const effectivePublishableKey = rawPublishableKey ?? nodePublishableKey;

const supabaseUrl = (rawEnv?.VITE_SUPABASE_URL as string | undefined) ?? nodeEnv?.VITE_SUPABASE_URL;

/**
 * Resolves the public Supabase key from provided environment variables using deterministic precedence:
 * 1. Explicit anonKey (or VITE_SUPABASE_ANON_KEY) takes precedence for backward compatibility.
 * 2. Explicit publishableKey (or VITE_SUPABASE_PUBLISHABLE_KEY) is used if anon key is absent/empty.
 */
export function resolveSupabaseKey(
  anonKey?: string,
  publishableKey?: string
): string | undefined {
  if (anonKey && anonKey.trim() !== '') {
    return anonKey.trim();
  }
  if (publishableKey && publishableKey.trim() !== '') {
    return publishableKey.trim();
  }
  return undefined;
}

/**
 * Extracts the Supabase Cloud project reference from a standard *.supabase.{co,in,red} URL.
 * Returns null for non-cloud/local URLs so local or custom test endpoints remain supported.
 */
export function extractSupabaseProjectRefFromUrl(url?: string): string | null {
  if (!url || typeof url !== 'string') return null;
  const cleanUrl = url.trim();
  if (!cleanUrl) return null;
  try {
    const parsed = new URL(cleanUrl);
    const match = parsed.hostname.toLowerCase().match(/^([a-z0-9-]+)\.supabase\.(?:co|in|red)$/);
    return match ? match[1] : null;
  } catch {
    return null;
  }
}

function decodeBase64UrlToUtf8(segment: string): string | null {
  try {
    const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
    if (typeof atob === 'function') {
      return atob(padded);
    }
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(padded, 'base64').toString('utf8');
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Extracts the embedded `ref` claim from a 3-segment Supabase legacy JWT if present.
 * Returns null for opaque `sb_publishable_...` keys or non-JWT test tokens.
 */
export function extractJwtProjectRef(key?: string): string | null {
  if (!key || typeof key !== 'string') return null;
  const cleanKey = key.trim();
  if (!cleanKey || cleanKey.startsWith('sb_publishable_') || cleanKey.startsWith('sb_secret_')) {
    return null;
  }
  const parts = cleanKey.split('.');
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  const decoded = decodeBase64UrlToUtf8(parts[1]);
  if (!decoded) return null;
  try {
    const payload = JSON.parse(decoded) as Record<string, unknown>;
    if (typeof payload?.ref === 'string' && payload.ref.trim()) {
      return payload.ref.trim().toLowerCase();
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Verifies that a key does not explicitly belong to a different Supabase project ref than `url`.
 */
export function isSupabaseKeyCompatibleWithUrl(url?: string, key?: string): boolean {
  if (!key || !key.trim()) return false;
  const urlRef = extractSupabaseProjectRefFromUrl(url);
  if (!urlRef) return true;
  const keyRef = extractJwtProjectRef(key);
  if (!keyRef) return true;
  return keyRef === urlRef;
}

/**
 * Resolves the public Supabase key against a target Supabase URL:
 * - Preserves VITE_SUPABASE_ANON_KEY > VITE_SUPABASE_PUBLISHABLE_KEY precedence when both belong to the target project.
 * - Rejects a cross-project JWT anon key (e.g., stale Staging JWT) so it cannot silently shadow a matching publishable key.
 * - Returns undefined if neither key is present or compatible with the URL.
 */
export function resolveSupabaseKeyForUrl(
  url?: string,
  anonKey?: string,
  publishableKey?: string
): string | undefined {
  const cleanAnon = anonKey?.trim() || undefined;
  const cleanPublishable = publishableKey?.trim() || undefined;

  if (cleanAnon) {
    if (isSupabaseKeyCompatibleWithUrl(url, cleanAnon)) {
      return cleanAnon;
    }
    console.warn(
      '[CyberOps SOC Security Warning] Ignoring anon key whose JWT project ref does not match the configured Supabase URL.'
    );
  }

  if (cleanPublishable) {
    if (isSupabaseKeyCompatibleWithUrl(url, cleanPublishable)) {
      return cleanPublishable;
    }
    console.warn(
      '[CyberOps SOC Security Warning] Ignoring publishable key whose project ref does not match the configured Supabase URL.'
    );
  }

  return undefined;
}

const supabaseKey = resolveSupabaseKeyForUrl(supabaseUrl, effectiveAnonKey, effectivePublishableKey);

const isDev = Boolean(rawEnv?.DEV ?? (nodeEnv?.NODE_ENV !== 'production'));
const isProd = Boolean(rawEnv?.PROD ?? (nodeEnv?.NODE_ENV === 'production'));

/**
 * Checks whether valid, non-placeholder Supabase configuration is present.
 * Accepts both legacy anon JWT keys and modern Supabase publishable keys (sb_publishable_...),
 * while rejecting cross-project JWT keys whose `ref` claim mismatches the configured URL.
 */
export function isSupabaseConfigured(
  ...args: [string | undefined, string | undefined] | [string | undefined] | []
): boolean {
  const url = args.length > 0 ? args[0] : supabaseUrl;
  const key = args.length > 1 ? args[1] : supabaseKey;
  if (!url || !key) {
    return false;
  }

  const cleanUrl = url.trim();
  const cleanKey = key.trim();

  // Validate that default example placeholders were not left unedited
  if (
    cleanUrl.includes('your-project-id') ||
    cleanKey.includes('your-anon-public-key') ||
    cleanKey.includes('your-publishable-key') ||
    cleanUrl === '' ||
    cleanKey === ''
  ) {
    return false;
  }

  try {
    const parsed = new URL(cleanUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
  } catch {
    return false;
  }

  return isSupabaseKeyCompatibleWithUrl(cleanUrl, cleanKey);
}

export type SupabaseRuntimeMode = 'live_supabase' | 'development_demo' | 'production_fail_closed';

export interface SupabaseConfigStatus {
  configured: boolean;
  environment: 'development' | 'production';
  mode: SupabaseRuntimeMode;
  message: string;
}

export interface SupabaseEnvOverrides {
  url?: string;
  key?: string;
  anonKey?: string;
  publishableKey?: string;
  isProd?: boolean;
  isDev?: boolean;
}

/**
 * Evaluates the current configuration status and safe operating mode.
 */
export function getSupabaseConfigurationStatus(overrides?: SupabaseEnvOverrides): SupabaseConfigStatus {
  const targetUrl = overrides && 'url' in overrides ? overrides.url : supabaseUrl;

  let targetKey: string | undefined;
  if (overrides && 'key' in overrides) {
    targetKey = overrides.key;
  } else if (overrides && ('anonKey' in overrides || 'publishableKey' in overrides)) {
    targetKey = resolveSupabaseKeyForUrl(targetUrl, overrides.anonKey, overrides.publishableKey);
  } else {
    targetKey = resolveSupabaseKeyForUrl(targetUrl, effectiveAnonKey, effectivePublishableKey);
  }

  const targetIsProd = overrides && 'isProd' in overrides ? Boolean(overrides.isProd) : isProd;
  const targetIsDev = overrides && 'isDev' in overrides ? Boolean(overrides.isDev) : isDev;

  const configured = isSupabaseConfigured(targetUrl, targetKey);

  if (configured) {
    return {
      configured: true,
      environment: targetIsProd ? 'production' : 'development',
      mode: 'live_supabase',
      message: 'Supabase client is configured for live authentication and data persistence.',
    };
  }

  if (targetIsDev && !targetIsProd) {
    return {
      configured: false,
      environment: 'development',
      mode: 'development_demo',
      message: 'Supabase credentials not detected. Development/demo mode remains active for local testing.',
    };
  }

  return {
    configured: false,
    environment: 'production',
    mode: 'production_fail_closed',
    message: 'SECURITY ERROR: Supabase configuration is missing or invalid in production. Operational access is locked.',
  };
}

// ==============================================================================
// Scoped Storage Management for Remember Me Support
// ==============================================================================

export type StorageMode = 'local' | 'session';

export const STORAGE_MODE_KEY = 'cyberops_soc_auth_mode';
export const AUTH_STORAGE_KEY = 'ai_soc_auth_session_v1';

/**
 * Evaluates the current storage mode preference ('local' | 'session').
 * Defaults to 'local' for backward compatibility unless explicitly set to 'session'.
 */
export function getStorageMode(): StorageMode {
  if (typeof window === 'undefined') return 'local';
  try {
    const sessionVal = window.sessionStorage?.getItem(STORAGE_MODE_KEY);
    if (sessionVal === 'session') return 'session';
    if (sessionVal === 'local') return 'local';
    const localVal = window.localStorage?.getItem(STORAGE_MODE_KEY);
    if (localVal === 'session') return 'session';
    if (localVal === 'local') return 'local';
  } catch {
    // In restricted sandbox environments
  }
  return 'local';
}

/**
 * Sets the active storage mode.
 * Crucially, when switching to 'session' mode, this immediately purges any stale
 * persistent tokens from localStorage so previous sessions cannot inadvertently resurrect.
 */
export function setStorageMode(mode: StorageMode): void {
  if (typeof window === 'undefined') return;
  try {
    if (mode === 'session') {
      window.sessionStorage?.setItem(STORAGE_MODE_KEY, 'session');
      window.localStorage?.removeItem(STORAGE_MODE_KEY);

      // Actively purge any persistent Supabase auth tokens and demo personas from localStorage
      if (window.localStorage) {
        for (let i = window.localStorage.length - 1; i >= 0; i--) {
          const key = window.localStorage.key(i);
          if (key && (key.startsWith('sb-') || key.includes('supabase.auth.token') || key === AUTH_STORAGE_KEY)) {
            window.localStorage.removeItem(key);
          }
        }
      }
    } else {
      window.localStorage?.setItem(STORAGE_MODE_KEY, 'local');
      window.sessionStorage?.removeItem(STORAGE_MODE_KEY);
    }
  } catch {
    // Ignore storage restrictions
  }
}

/**
 * Safely migrates active authentication tokens between storage tiers when switching Remember Me
 * while a session is already active.
 * - When transitioning to 'session': copies tokens from localStorage into sessionStorage, then purges localStorage.
 * - When transitioning to 'local': copies tokens from sessionStorage into localStorage, then purges sessionStorage.
 * This guarantees the active Supabase in-memory session, reload restoration, and subsequent auto-refreshes
 * remain continuous and synchronized without leaving stale or conflicting persistent tokens.
 */
export function migrateStorageMode(targetMode: StorageMode): void {
  if (typeof window === 'undefined') return;
  try {
    const currentMode = getStorageMode();
    if (currentMode === targetMode) return;

    const fromStorage = currentMode === 'local' ? window.localStorage : window.sessionStorage;
    const toStorage = targetMode === 'local' ? window.localStorage : window.sessionStorage;

    if (fromStorage && toStorage) {
      const keysToMigrate: string[] = [];
      for (let i = 0; i < fromStorage.length; i++) {
        const key = fromStorage.key(i);
        if (key && (key.startsWith('sb-') || key.includes('supabase.auth.token') || key === AUTH_STORAGE_KEY)) {
          keysToMigrate.push(key);
        }
      }

      for (const key of keysToMigrate) {
        const val = fromStorage.getItem(key);
        if (val !== null) {
          toStorage.setItem(key, val);
        }
        fromStorage.removeItem(key);
      }
    }

    setStorageMode(targetMode);
  } catch {
    // Ignore storage restrictions
  }
}

/**
 * Clears all authentication storage across both sessionStorage and localStorage.
 */
export function clearAllAuthStorage(): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage?.removeItem(STORAGE_MODE_KEY);
    window.localStorage?.removeItem(STORAGE_MODE_KEY);
    window.sessionStorage?.removeItem(AUTH_STORAGE_KEY);
    window.localStorage?.removeItem(AUTH_STORAGE_KEY);

    if (window.sessionStorage) {
      for (let i = window.sessionStorage.length - 1; i >= 0; i--) {
        const key = window.sessionStorage.key(i);
        if (key && (key.startsWith('sb-') || key.includes('supabase.auth.token'))) {
          window.sessionStorage.removeItem(key);
        }
      }
    }

    if (window.localStorage) {
      for (let i = window.localStorage.length - 1; i >= 0; i--) {
        const key = window.localStorage.key(i);
        if (key && (key.startsWith('sb-') || key.includes('supabase.auth.token'))) {
          window.localStorage.removeItem(key);
        }
      }
    }
  } catch {
    // Ignore storage restrictions
  }
}

/**
 * Scoped storage adapter conforming to Supabase's SupportedStorage contract.
 * - When in 'local' mode: Reads/writes from localStorage (persists across restarts).
 * - When in 'session' mode: Reads/writes from sessionStorage (scoped to the browser session lifecycle).
 *   Defensively purges any stale key from localStorage if encountered in session mode.
 * - When removing: Purges from both storages cleanly.
 */
export const scopedAuthStorageAdapter = {
  getItem: (key: string): string | null => {
    if (typeof window === 'undefined') return null;
    try {
      const mode = getStorageMode();
      if (mode === 'session') {
        const item = window.sessionStorage?.getItem(key) ?? null;
        // Defensively wipe residual localStorage item if present in session mode
        if (window.localStorage?.getItem(key) !== null) {
          window.localStorage?.removeItem(key);
        }
        return item;
      }
      return window.localStorage?.getItem(key) ?? null;
    } catch {
      return null;
    }
  },
  setItem: (key: string, value: string): void => {
    if (typeof window === 'undefined') return;
    try {
      const mode = getStorageMode();
      if (mode === 'session') {
        window.sessionStorage?.setItem(key, value);
        window.localStorage?.removeItem(key);
      } else {
        window.localStorage?.setItem(key, value);
        window.sessionStorage?.removeItem(key);
      }
    } catch {
      // Ignore storage restrictions
    }
  },
  removeItem: (key: string): void => {
    if (typeof window === 'undefined') return;
    try {
      window.sessionStorage?.removeItem(key);
      window.localStorage?.removeItem(key);
    } catch {
      // Ignore storage restrictions
    }
  },
};

export interface InitialAuthCallbackSnapshot {
  hasAuthError: boolean;
  errorCode?: string;
  errorDescription?: string;
  tokenHash?: string;
  type?: string;
  code?: string;
  hasRecoveryRoute: boolean;
  hasRecoveryType: boolean;
  hasAccessToken: boolean;
}

/**
 * Parses URL search and hash fragments, including edge-case double-hash or hash-query redirects
 * such as `/#reset-password#access_token=...&type=recovery` or `/#reset-password?token_hash=...`.
 * Never returns or logs raw access_token / refresh_token values.
 */
export function extractInitialAuthCallbackSnapshot(
  searchStr: string,
  hashStr: string,
  pathnameStr: string = ''
): InitialAuthCallbackSnapshot {
  const safeSearch = typeof searchStr === 'string' ? searchStr : '';
  const safeHash = typeof hashStr === 'string' ? hashStr : '';
  const safePathname = typeof pathnameStr === 'string' ? pathnameStr.trim().toLowerCase() : '';

  const readMergedParams = (): URLSearchParams => {
    const merged = new URLSearchParams();
    const cleanSearch = safeSearch.startsWith('?') ? safeSearch.slice(1) : safeSearch;
    if (cleanSearch) {
      new URLSearchParams(cleanSearch).forEach((v, k) => merged.set(k, v));
    }

    const rawHashBody = safeHash.replace(/^#/, '');
    if (rawHashBody) {
      // Handle double-hash e.g. "#reset-password#access_token=...&type=recovery"
      const nestedHashIdx = rawHashBody.indexOf('#');
      if (nestedHashIdx !== -1) {
        const inner = rawHashBody.slice(nestedHashIdx + 1);
        new URLSearchParams(inner).forEach((v, k) => merged.set(k, v));
      } else {
        const qIdx = rawHashBody.indexOf('?');
        if (qIdx !== -1) {
          new URLSearchParams(rawHashBody.slice(qIdx + 1)).forEach((v, k) => merged.set(k, v));
        } else if (rawHashBody.includes('=')) {
          new URLSearchParams(rawHashBody).forEach((v, k) => merged.set(k, v));
        }
      }
    }
    return merged;
  };

  const params = readMergedParams();
  const errorCode = params.get('error_code') || undefined;
  const errorDescription = params.get('error_description') || params.get('error') || undefined;
  const tokenHash = params.get('token_hash') || undefined;
  const type = params.get('type') || undefined;
  const code = params.get('code') || undefined;
  const hasAccessToken = Boolean(params.get('access_token'));
  const hasAuthError = Boolean(errorCode || errorDescription);
  const lowerHash = safeHash.toLowerCase();
  const isResetPathname =
    safePathname === '/reset-password' || safePathname === '/reset-password/';
  const hasRecoveryRoute =
    !hasAuthError &&
    (isResetPathname ||
      lowerHash.startsWith('#reset-password') ||
      lowerHash.startsWith('#/reset-password') ||
      lowerHash.includes('reset-password'));
  const hasRecoveryType = !hasAuthError && type === 'recovery';

  return {
    hasAuthError,
    errorCode,
    errorDescription,
    tokenHash,
    type,
    code,
    hasRecoveryRoute,
    hasRecoveryType,
    hasAccessToken,
  };
}

let initialAuthCallbackSnapshot: InitialAuthCallbackSnapshot | null = null;
let initialAuthCallbackSnapshotConsumed = false;

if (typeof window !== 'undefined') {
  try {
    const rawSearch = window.location.search || '';
    const rawHash = window.location.hash || '';
    const rawPathname = window.location.pathname || '';
    initialAuthCallbackSnapshot = extractInitialAuthCallbackSnapshot(
      rawSearch,
      rawHash,
      rawPathname
    );

    // Normalize prefixed recovery callback hashes (e.g. "/#reset-password#access_token=...&type=recovery",
    // "/#reset-password?access_token=...", or "/#reset-password&access_token=...") before GoTrueClient
    // initializes so detectSessionInUrl parses access_token and type cleanly. Never strip "#reset-password"
    // when an auth error is present so ResetPasswordPage still receives and renders the error state.
    const prefixedRecoveryHashMatch = rawHash.match(/^#\/?reset-password[#&?](.+)$/i);
    const hasCallbackTokensInSuffix = Boolean(
      prefixedRecoveryHashMatch?.[1] &&
        /(?:^|&)(?:access_token|refresh_token|type|token_hash|code)=/i.test(
          prefixedRecoveryHashMatch[1]
        )
    );
    if (
      !initialAuthCallbackSnapshot?.hasAuthError &&
      prefixedRecoveryHashMatch &&
      prefixedRecoveryHashMatch[1] &&
      hasCallbackTokensInSuffix &&
      window.history?.replaceState
    ) {
      window.history.replaceState(
        window.history.state,
        '',
        `${rawPathname}${rawSearch}#${prefixedRecoveryHashMatch[1]}`
      );
    }
  } catch {
    initialAuthCallbackSnapshot = null;
  }
}

export function getInitialAuthCallbackSnapshot(): InitialAuthCallbackSnapshot | null {
  return initialAuthCallbackSnapshot;
}

export function consumeInitialAuthCallbackError(): InitialAuthCallbackSnapshot | null {
  if (initialAuthCallbackSnapshotConsumed) return null;
  initialAuthCallbackSnapshotConsumed = true;
  return initialAuthCallbackSnapshot;
}

// Client initialization
let clientInstance: SupabaseClient | null = null;

if (isSupabaseConfigured()) {
  clientInstance = createClient(supabaseUrl!, supabaseKey!, {
    auth: {
      storage: scopedAuthStorageAdapter,
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: true,
    },
  });
} else if (isDev) {
  console.info(
    '[CyberOps SOC] Notice: Supabase configuration is unconfigured. Development/demo mode remains active.'
  );
} else if (isProd) {
  console.error(
    '[CyberOps SOC] CRITICAL: Missing required Supabase configuration in production. Failing closed.'
  );
}

export interface RequestScopedSupabaseOptions {
  url?: string;
  key?: string;
  anonKey?: string;
  publishableKey?: string;
  globalFetch?: typeof fetch;
}

/**
 * Creates an isolated, per-request Supabase client bound to a verified caller JWT.
 *
 * Security Invariants:
 * 1. Never uses SUPABASE_SERVICE_ROLE_KEY or sb_secret_* keys.
 * 2. Never accesses browser localStorage/sessionStorage or the browser clientInstance singleton.
 * 3. Disables persistSession, autoRefreshToken, and detectSessionInUrl for server-side stateless execution.
 * 4. Fails closed if the accessToken, Supabase URL, or public publishable/anon key is missing or invalid.
 */
export function createRequestScopedSupabaseClient(
  accessToken: string,
  options: RequestScopedSupabaseOptions = {}
): SupabaseClient {
  const cleanToken = typeof accessToken === 'string' ? accessToken.trim() : '';
  if (!cleanToken) {
    throw new Error('[CyberOps SOC Security Error] Request-scoped Supabase client requires a non-empty caller JWT.');
  }

  let targetUrl = options.url?.trim();
  if (!targetUrl) {
    const nodePrimary = nodeEnv?.SUPABASE_URL?.trim();
    const nodeFallback = (rawEnv?.VITE_SUPABASE_URL as string | undefined)?.trim() || nodeEnv?.VITE_SUPABASE_URL?.trim();
    if (nodePrimary && nodeFallback) {
      const normPrimary = nodePrimary.replace(/\/+$/, '');
      const normFallback = nodeFallback.replace(/\/+$/, '');
      if (normPrimary !== normFallback) {
        throw new Error('[CyberOps SOC Security Error] Conflicting SUPABASE_URL and VITE_SUPABASE_URL configuration.');
      }
      targetUrl = normPrimary;
    } else {
      targetUrl = nodePrimary || nodeFallback;
    }
  }

  const targetKey = options.key?.trim()
    || resolveSupabaseKeyForUrl(
      targetUrl,
      options.anonKey ?? effectiveAnonKey,
      options.publishableKey ?? effectivePublishableKey
    );

  const envServiceRoleKey = nodeEnv?.SUPABASE_SERVICE_ROLE_KEY?.trim();
  if (
    targetKey &&
    (targetKey.startsWith('sb_secret_') || (envServiceRoleKey && targetKey === envServiceRoleKey))
  ) {
    throw new Error('[CyberOps SOC Security Error] Service role keys are strictly forbidden in request-scoped clients.');
  }

  if (!isSupabaseConfigured(targetUrl, targetKey)) {
    throw new Error(
      '[CyberOps SOC Security Error] Request-scoped Supabase client requires valid Supabase URL and public client key (VITE_SUPABASE_ANON_KEY or VITE_SUPABASE_PUBLISHABLE_KEY).'
    );
  }

  return createClient(targetUrl!, targetKey!, {
    global: {
      headers: {
        Authorization: `Bearer ${cleanToken}`,
      },
      ...(options.globalFetch ? { fetch: options.globalFetch } : {}),
    },
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
}

/**
 * Accesses the initialized Supabase client.
 * In production without credentials, throws an explicit security error (fail-closed).
 */
export function getSupabaseClient(): SupabaseClient {
  if (clientInstance) {
    return clientInstance;
  }

  if (isProd) {
    throw new Error(
      '[CyberOps SOC Security Error] Production build requires valid VITE_SUPABASE_URL and public client key (VITE_SUPABASE_ANON_KEY or VITE_SUPABASE_PUBLISHABLE_KEY). Failing closed.'
    );
  }

  throw new Error(
    '[CyberOps SOC Notice] Supabase client requested but credentials are not configured. Development mode should use local repositories.'
  );
}

export const supabase = clientInstance;
