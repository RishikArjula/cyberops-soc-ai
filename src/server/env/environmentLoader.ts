/**
 * KRYPTRION — Explicit Environment Selection, Isolation & Parity Loader
 *
 * Implements Stage 1I-B staging environment separation without altering existing
 * production/default behavior when KRYPTRION_ENV is unset.
 *
 * Security Invariants:
 * 1. Explicit selection ONLY via KRYPTRION_ENV=staging (never inferred from NODE_ENV, URL, or hostname).
 * 2. Strict file isolation: staging loads `.env.staging.local` -> `.env.staging.server` -> `.env.staging`
 *    and NEVER falls back to `.env` or `.env.bootstrap`.
 * 3. Externally injected process.env variables always take highest precedence and are never overwritten.
 * 4. Server secrets (SUPABASE_SERVICE_ROLE_KEY, GEMINI_API_KEY, etc.) are forbidden in `.env.staging`
 *    and are never exposed into Vite's client build environment.
 * 5. Frontend (`VITE_SUPABASE_URL`) and backend (`SUPABASE_URL`) URLs are validated for parity and,
 *    in staging mode, must match the verified KRYPTRION-STAGING project (`jeotpwugwxrpgnpnnlqj.supabase.co`).
 */

import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';

export const STAGING_ENV_NAME = 'staging' as const;
export const STAGING_PROJECT_REF = 'jeotpwugwxrpgnpnnlqj' as const;
export const STAGING_SUPABASE_HOST = 'jeotpwugwxrpgnpnnlqj.supabase.co' as const;
export const STAGING_SUPABASE_URL = 'https://jeotpwugwxrpgnpnnlqj.supabase.co' as const;
export const STAGING_OUT_DIR = 'dist-staging' as const;

export type KryprionEnvironmentMode = 'default' | 'staging';

export const FORBIDDEN_PUBLIC_ENV_KEYS = [
  'SUPABASE_SERVICE_ROLE_KEY',
  'GEMINI_API_KEY',
  'DATABASE_URL',
  'SUPABASE_DB_URL',
  'SUPABASE_DB_PASSWORD',
  'SUPABASE_SECRET_KEY',
  'SUPABASE_ACCESS_TOKEN',
  'INITIAL_SUPER_ADMIN_EMAIL',
  'VITE_SUPABASE_SERVICE_ROLE_KEY',
  'VITE_GEMINI_API_KEY',
  'VITE_SERVICE_ROLE_KEY',
  'VITE_DATABASE_URL',
  'VITE_SUPABASE_DB_URL',
  'VITE_SUPABASE_DB_PASSWORD',
  'VITE_SUPABASE_SECRET_KEY',
] as const;

export const FORBIDDEN_VITE_CLIENT_KEYS = [
  'VITE_SUPABASE_SERVICE_ROLE_KEY',
  'VITE_GEMINI_API_KEY',
  'VITE_SERVICE_ROLE_KEY',
  'VITE_DATABASE_URL',
  'VITE_SUPABASE_DB_URL',
  'VITE_SUPABASE_DB_PASSWORD',
  'VITE_SUPABASE_SECRET_KEY',
] as const;

export function isForbiddenPublicEnvKey(rawKey: string): boolean {
  const key = rawKey.trim().toUpperCase();
  if (!key) return false;
  if ((FORBIDDEN_PUBLIC_ENV_KEYS as readonly string[]).includes(key)) {
    return true;
  }
  return (
    key.includes('SERVICE_ROLE') ||
    key.includes('PRIVATE_KEY') ||
    key.includes('SECRET') ||
    key.includes('PASSWORD') ||
    key.includes('DATABASE_URL') ||
    key.includes('DB_URL') ||
    key.includes('GEMINI_API_KEY') ||
    key.includes('GOOGLE_API_KEY') ||
    (key.includes('SUPABASE') &&
      (key.includes('ADMIN_KEY') || key.includes('PRIVILEGED') || key.includes('ACCESS_TOKEN')))
  );
}

export interface EnvironmentFilePaths {
  rootDir?: string;
  envPath?: string;
  bootstrapPath?: string;
  stagingPath?: string;
  stagingServerPath?: string;
  stagingLocalPath?: string;
  stagingBootstrapPath?: string;
}

export interface LoadedEnvironmentResult {
  mode: KryprionEnvironmentMode;
  loadedFiles: string[];
  hostPreservedKeys: string[];
}

export interface StagingParityValidationResult {
  ok: boolean;
  resolvedUrl?: string;
  supabaseUrl?: string;
  viteSupabaseUrl?: string;
  projectRef?: string;
  reason?: 'missing' | 'invalid' | 'parity_mismatch' | 'project_mismatch' | 'confirm_mismatch';
  error?: string;
}

export interface DefaultParityValidationResult {
  ok: boolean;
  configured: boolean;
  resolvedUrl?: string;
  supabaseUrl?: string;
  viteSupabaseUrl?: string;
  projectRef?: string;
  reason?: 'invalid' | 'parity_mismatch';
  error?: string;
}

/**
 * Normalizes and validates a Supabase URL using the same strict rules as Stage 1I-A.
 */
export function normalizeAndValidateSupabaseUrl(rawUrl: string): string | null {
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

/**
 * Resolves explicit KRYPTRION environment selection.
 * - Unset / empty / 'default' / 'production' -> 'default' (existing behavior unchanged).
 * - 'staging' -> 'staging'.
 * - Any other unrecognized value fails closed.
 */
export function resolveKryprionEnvironment(
  env: Record<string, string | undefined> = process.env
): KryprionEnvironmentMode {
  const raw = env.KRYPTRION_ENV?.trim();
  if (!raw || raw === 'default' || raw === 'production') {
    return 'default';
  }
  if (raw === STAGING_ENV_NAME) {
    return 'staging';
  }
  throw new Error(
    `[KRYPTRION Env Error] Invalid KRYPTRION_ENV value "${raw}". Use KRYPTRION_ENV=staging or leave unset.`
  );
}

function resolveFilePath(rootDir: string, filePath: string): string {
  return path.isAbsolute(filePath) ? filePath : path.resolve(rootDir, filePath);
}

function readParsedEnvFile(fullPath: string): Record<string, string> | null {
  if (!fs.existsSync(fullPath)) {
    return null;
  }
  const stat = fs.statSync(fullPath);
  if (!stat.isFile()) {
    return null;
  }
  const content = fs.readFileSync(fullPath, 'utf8');
  return dotenv.parse(content);
}

/**
 * Ensures public client staging files do not declare server-only secrets.
 */
export function assertNoForbiddenPublicEnvKeys(
  parsedEntries: Record<string, string>,
  fileLabel: string
): void {
  for (const key of Object.keys(parsedEntries)) {
    if (isForbiddenPublicEnvKey(key)) {
      throw new Error(
        `[KRYPTRION Security Error] Forbidden server-only or secret key "${key}" detected in public staging file "${fileLabel}". Move server secrets to .env.staging.server.`
      );
    }
  }
}

/**
 * Ensures Vite client variables never carry service-role, Gemini, DB, or generic secret keys under VITE_*.
 */
export function assertNoForbiddenViteKeys(
  keys: Iterable<string>,
  sourceLabel: string
): void {
  for (const key of keys) {
    const upper = key.trim().toUpperCase();
    if (
      (FORBIDDEN_VITE_CLIENT_KEYS as readonly string[]).includes(upper) ||
      (upper.startsWith('VITE_') && isForbiddenPublicEnvKey(upper))
    ) {
      throw new Error(
        `[KRYPTRION Security Error] Forbidden client-exposed secret key "${key}" detected in ${sourceLabel}.`
      );
    }
  }
}

/**
 * Loads environment files into `targetEnv` without ever overwriting existing keys.
 * - Default mode ('default'):
 *   - server: `.env`
 *   - bootstrap: `.env.bootstrap` -> `.env`
 * - Staging mode ('staging'):
 *   - `[optional stagingBootstrapPath]` -> `.env.staging.local` -> `.env.staging.server` -> `.env.staging`
 *   - Never loads `.env` or `.env.bootstrap`.
 */
export function loadKryprionEnvironmentFiles(options?: {
  context?: 'server' | 'bootstrap';
  env?: Record<string, string | undefined>;
  paths?: EnvironmentFilePaths;
}): LoadedEnvironmentResult {
  const targetEnv = options?.env ?? process.env;
  const context = options?.context ?? 'server';
  const rootDir = options?.paths?.rootDir || process.cwd();
  const mode = resolveKryprionEnvironment(targetEnv);

  const candidateRelativePaths: string[] =
    mode === 'staging'
      ? [
          ...(options?.paths?.stagingBootstrapPath ? [options.paths.stagingBootstrapPath] : []),
          options?.paths?.stagingLocalPath || '.env.staging.local',
          options?.paths?.stagingServerPath || '.env.staging.server',
          options?.paths?.stagingPath || '.env.staging',
        ]
      : context === 'bootstrap'
        ? [
            options?.paths?.bootstrapPath || '.env.bootstrap',
            options?.paths?.envPath || '.env',
          ]
        : [options?.paths?.envPath || '.env'];

  // In staging mode, validate public .env.staging before applying any keys
  if (mode === 'staging') {
    const publicStagingPath = resolveFilePath(
      rootDir,
      options?.paths?.stagingPath || '.env.staging'
    );
    const parsedPublic = readParsedEnvFile(publicStagingPath);
    if (parsedPublic) {
      assertNoForbiddenPublicEnvKeys(parsedPublic, path.basename(publicStagingPath));
    }

    const localStagingPath = resolveFilePath(
      rootDir,
      options?.paths?.stagingLocalPath || '.env.staging.local'
    );
    const parsedLocal = readParsedEnvFile(localStagingPath);
    if (parsedLocal) {
      assertNoForbiddenViteKeys(Object.keys(parsedLocal), path.basename(localStagingPath));
    }
  }

  const preexistingKeys = new Set(
    Object.keys(targetEnv).filter((k) => targetEnv[k] !== undefined)
  );
  const hostPreservedKeys: string[] = [];
  const loadedFiles: string[] = [];

  for (const relOrAbsPath of candidateRelativePaths) {
    const fullPath = resolveFilePath(rootDir, relOrAbsPath);
    const parsed = readParsedEnvFile(fullPath);
    if (!parsed) {
      continue;
    }

    loadedFiles.push(fullPath);

    for (const [key, value] of Object.entries(parsed)) {
      if (targetEnv[key] === undefined) {
        targetEnv[key] = value;
      } else if (preexistingKeys.has(key) && !hostPreservedKeys.includes(key)) {
        hostPreservedKeys.push(key);
      }
    }
  }

  return {
    mode,
    loadedFiles,
    hostPreservedKeys,
  };
}

/**
 * Validates frontend/backend URL parity and staging project identity when staging is active.
 */
export function validateStagingUrlParity(
  env: Record<string, string | undefined> = process.env,
  options?: { requireConfigured?: boolean }
): StagingParityValidationResult {
  const rawServerUrl = env.SUPABASE_URL?.trim() || '';
  const rawClientUrl = env.VITE_SUPABASE_URL?.trim() || '';

  if (!rawServerUrl && !rawClientUrl) {
    if (options?.requireConfigured) {
      return {
        ok: false,
        reason: 'missing',
        error: `[KRYPTRION Staging Error] Staging Supabase URL is missing. Configure SUPABASE_URL and VITE_SUPABASE_URL to ${STAGING_SUPABASE_URL}.`,
      };
    }
    return {
      ok: true,
      projectRef: STAGING_PROJECT_REF,
    };
  }

  const normalizedServerUrl = rawServerUrl ? normalizeAndValidateSupabaseUrl(rawServerUrl) : null;
  const normalizedClientUrl = rawClientUrl ? normalizeAndValidateSupabaseUrl(rawClientUrl) : null;

  if (rawServerUrl && !normalizedServerUrl) {
    return {
      ok: false,
      reason: 'invalid',
      error: '[KRYPTRION Staging Error] Configured SUPABASE_URL is invalid.',
    };
  }

  if (rawClientUrl && !normalizedClientUrl) {
    return {
      ok: false,
      reason: 'invalid',
      error: '[KRYPTRION Staging Error] Configured VITE_SUPABASE_URL is invalid.',
    };
  }

  if (normalizedServerUrl && normalizedClientUrl && normalizedServerUrl !== normalizedClientUrl) {
    return {
      ok: false,
      reason: 'parity_mismatch',
      error: `[KRYPTRION Staging Error] Frontend/backend Supabase URL mismatch: SUPABASE_URL ("${normalizedServerUrl}") does not match VITE_SUPABASE_URL ("${normalizedClientUrl}").`,
    };
  }

  const resolvedUrl = (normalizedServerUrl || normalizedClientUrl)!;

  if (resolvedUrl !== STAGING_SUPABASE_URL) {
    return {
      ok: false,
      reason: 'project_mismatch',
      error: `[KRYPTRION Staging Error] Invalid or cross-project staging URL: KRYPTRION_ENV=staging requires exact origin "${STAGING_SUPABASE_URL}" (${STAGING_PROJECT_REF}).`,
    };
  }

  const confirmProject = env.CONFIRM_SUPABASE_PROJECT?.trim();
  if (confirmProject && confirmProject.toLowerCase() !== STAGING_PROJECT_REF) {
    return {
      ok: false,
      reason: 'confirm_mismatch',
      error: `[KRYPTRION Staging Error] CONFIRM_SUPABASE_PROJECT ("${confirmProject}") does not match staging project reference "${STAGING_PROJECT_REF}".`,
    };
  }

  return {
    ok: true,
    resolvedUrl,
    supabaseUrl: normalizedServerUrl || undefined,
    viteSupabaseUrl: normalizedClientUrl || undefined,
    projectRef: STAGING_PROJECT_REF,
  };
}

/**
 * Loads and validates ONLY public Vite (`VITE_*`) variables for Vite staging mode.
 * Never reads `.env`, `.env.local`, `.env.bootstrap`, or `.env.staging.server`.
 */
export function loadViteStagingClientEnv(options?: {
  rootDir?: string;
  env?: Record<string, string | undefined>;
  stagingPath?: string;
  stagingLocalPath?: string;
}): Record<string, string> {
  const rootDir = options?.rootDir || process.cwd();
  const baseEnv = options?.env ?? process.env;

  assertNoForbiddenViteKeys(Object.keys(baseEnv), 'process.env');

  const publicStagingPath = resolveFilePath(
    rootDir,
    options?.stagingPath || '.env.staging'
  );
  const localStagingPath = resolveFilePath(
    rootDir,
    options?.stagingLocalPath || '.env.staging.local'
  );

  const parsedPublic = readParsedEnvFile(publicStagingPath) || {};
  const parsedLocal = readParsedEnvFile(localStagingPath) || {};

  assertNoForbiddenPublicEnvKeys(parsedPublic, path.basename(publicStagingPath));
  assertNoForbiddenViteKeys(Object.keys(parsedLocal), path.basename(localStagingPath));

  // Precedence: baseEnv (process.env) > .env.staging.local > .env.staging
  // Strictly extract ONLY VITE_* public keys; never copy server secrets.
  const clientViteEnv: Record<string, string> = {};

  for (const source of [parsedPublic, parsedLocal]) {
    for (const [key, value] of Object.entries(source)) {
      if (key.startsWith('VITE_')) {
        clientViteEnv[key] = value;
      }
    }
  }

  for (const [key, value] of Object.entries(baseEnv)) {
    if (key.startsWith('VITE_') && value !== undefined) {
      clientViteEnv[key] = value;
    }
  }

  // Reject staging builds configured with non-staging Supabase URL
  const clientUrl = clientViteEnv.VITE_SUPABASE_URL?.trim();
  if (clientUrl) {
    const parity = validateStagingUrlParity(
      { VITE_SUPABASE_URL: clientUrl },
      { requireConfigured: false }
    );
    if (!parity.ok) {
      throw new Error(parity.error);
    }
  }

  return clientViteEnv;
}

/**
 * Validates frontend/backend Supabase URL parity in default/production mode.
 * - Preserves unconfigured offline development/demo mode when neither URL is set.
 * - Validates SUPABASE_URL and VITE_SUPABASE_URL when configured without echoing raw secret-bearing values.
 * - Fails closed when SUPABASE_URL and VITE_SUPABASE_URL point to different normalized origins.
 */
export function validateDefaultUrlParity(
  env: Record<string, string | undefined> = process.env
): DefaultParityValidationResult {
  const rawServerUrl = env.SUPABASE_URL?.trim() || '';
  const rawClientUrl = env.VITE_SUPABASE_URL?.trim() || '';

  if (!rawServerUrl && !rawClientUrl) {
    return {
      ok: true,
      configured: false,
    };
  }

  const normalizedServerUrl = rawServerUrl ? normalizeAndValidateSupabaseUrl(rawServerUrl) : null;
  const normalizedClientUrl = rawClientUrl ? normalizeAndValidateSupabaseUrl(rawClientUrl) : null;

  if (rawServerUrl && !normalizedServerUrl) {
    return {
      ok: false,
      configured: false,
      reason: 'invalid',
      error: '[KRYPTRION Env Error] Configured SUPABASE_URL is invalid.',
    };
  }

  if (rawClientUrl && !normalizedClientUrl) {
    return {
      ok: false,
      configured: false,
      reason: 'invalid',
      error: '[KRYPTRION Env Error] Configured VITE_SUPABASE_URL is invalid.',
    };
  }

  if (normalizedServerUrl && normalizedClientUrl && normalizedServerUrl !== normalizedClientUrl) {
    return {
      ok: false,
      configured: false,
      reason: 'parity_mismatch',
      error: `[KRYPTRION Env Error] Frontend/backend Supabase URL mismatch: SUPABASE_URL ("${normalizedServerUrl}") does not match VITE_SUPABASE_URL ("${normalizedClientUrl}").`,
    };
  }

  const resolvedUrl = (normalizedServerUrl || normalizedClientUrl)!;
  let projectRef: string | undefined;
  try {
    const parsed = new URL(resolvedUrl);
    projectRef = parsed.hostname.split('.')[0]?.toLowerCase() || undefined;
  } catch {
    projectRef = undefined;
  }

  return {
    ok: true,
    configured: true,
    resolvedUrl,
    supabaseUrl: normalizedServerUrl || undefined,
    viteSupabaseUrl: normalizedClientUrl || undefined,
    projectRef,
  };
}

/**
 * Server initialization helper: loads environment files according to KRYPTRION_ENV
 * and enforces URL parity & fail-closed checks for both default/production and staging modes.
 */
export function prepareServerEnvironment(options?: {
  env?: Record<string, string | undefined>;
  paths?: EnvironmentFilePaths;
}): LoadedEnvironmentResult {
  const targetEnv = options?.env ?? process.env;
  const loaded = loadKryprionEnvironmentFiles({
    context: 'server',
    env: targetEnv,
    paths: options?.paths,
  });

  if (loaded.mode === 'staging') {
    const parity = validateStagingUrlParity(targetEnv, { requireConfigured: true });
    if (!parity.ok) {
      throw new Error(parity.error || '[KRYPTRION Staging Error] Invalid staging server configuration.');
    }
  } else {
    const parity = validateDefaultUrlParity(targetEnv);
    if (!parity.ok) {
      throw new Error(parity.error || '[KRYPTRION Env Error] Invalid Supabase URL configuration.');
    }
  }

  return loaded;
}
