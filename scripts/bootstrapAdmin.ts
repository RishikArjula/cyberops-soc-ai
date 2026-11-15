/**
 * CyberOps SOC — Standalone Super Admin Bootstrap CLI
 *
 * Dedicated administrative utility to execute the one-time database bootstrap RPC.
 * Invoked ONLY by authorized administrators through explicit manual execution.
 * NEVER executed automatically at startup.
 *
 * Usage:
 *   npx tsx scripts/bootstrapAdmin.ts --confirm-project=<expected-project-host-or-ref>
 *
 * Required Environment Variables (loaded from environment or .env):
 *   - SUPABASE_URL (or VITE_SUPABASE_URL): The Supabase project HTTPS endpoint
 *   - SUPABASE_SERVICE_ROLE_KEY: Confidential service_role secret key (never logged)
 *   - INITIAL_SUPER_ADMIN_EMAIL: The verified email address of the registered initial administrator
 */

import { createClient } from '@supabase/supabase-js';
import {
  loadKryprionEnvironmentFiles,
  normalizeAndValidateSupabaseUrl,
  resolveKryprionEnvironment,
  STAGING_PROJECT_REF,
  validateStagingUrlParity,
  type EnvironmentFilePaths,
  type KryprionEnvironmentMode,
} from '../src/server/env/environmentLoader';

/**
 * Loads environment variables with predictable, explicit precedence:
 * - Default mode (KRYPTRION_ENV unset):
 *   1. Process environment (process.env): actively exported shell variables win.
 *   2. Ephemeral bootstrap file (.env.bootstrap): loaded first into unset keys.
 *   3. Baseline environment file (.env): loaded second into remaining unset keys.
 * - Staging mode (KRYPTRION_ENV=staging):
 *   1. Process environment (process.env): externally injected variables win.
 *   2. .env.staging.local (optional local staging overrides).
 *   3. .env.staging.server (server-only staging secrets).
 *   4. .env.staging (public frontend staging configuration only; secrets forbidden).
 *   Never falls back to .env or .env.bootstrap.
 */
export function loadBootstrapEnvironment(options?: {
  envPath?: string;
  bootstrapPath?: string;
  stagingPath?: string;
  stagingServerPath?: string;
  stagingLocalPath?: string;
  stagingBootstrapPath?: string;
  rootDir?: string;
  env?: Record<string, string | undefined>;
}) {
  const paths: EnvironmentFilePaths = {
    rootDir: options?.rootDir,
    envPath: options?.envPath,
    bootstrapPath: options?.bootstrapPath,
    stagingPath: options?.stagingPath,
    stagingServerPath: options?.stagingServerPath,
    stagingLocalPath: options?.stagingLocalPath,
    stagingBootstrapPath: options?.stagingBootstrapPath,
  };
  return loadKryprionEnvironmentFiles({
    context: 'bootstrap',
    env: options?.env,
    paths,
  });
}

// Initialize environment configuration upon module load
loadBootstrapEnvironment();

export interface BootstrapConfig {
  supabaseUrl: string;
  viteSupabaseUrl?: string;
  serviceRoleKey: string;
  adminEmail: string;
  confirmedProject?: string;
  kryprionEnv?: string;
}

export interface BootstrapValidationResult {
  valid: boolean;
  error?: string;
  sanitizedConfig?: {
    supabaseHost: string;
    adminEmail: string;
    mode: KryprionEnvironmentMode;
    projectRef: string;
  };
}

/**
 * Resolves the bootstrap configuration from overrides and environment with strict precedence.
 */
export function resolveBootstrapConfig(
  envOverrides?: Partial<BootstrapConfig>,
  sourceEnv: Record<string, string | undefined> = process.env
): BootstrapConfig {
  const hasExplicitUrlOverride = envOverrides !== undefined && 'supabaseUrl' in envOverrides;
  const serverUrl = hasExplicitUrlOverride
    ? (envOverrides?.supabaseUrl || '').trim()
    : (sourceEnv.SUPABASE_URL || '').trim();
  const clientUrl =
    envOverrides !== undefined && 'viteSupabaseUrl' in envOverrides
      ? (envOverrides.viteSupabaseUrl || '').trim()
      : hasExplicitUrlOverride
        ? ''
        : (sourceEnv.VITE_SUPABASE_URL || '').trim();

  return {
    supabaseUrl: serverUrl || clientUrl,
    viteSupabaseUrl: clientUrl || undefined,
    serviceRoleKey: (envOverrides?.serviceRoleKey ?? sourceEnv.SUPABASE_SERVICE_ROLE_KEY ?? '').trim(),
    adminEmail: (envOverrides?.adminEmail ?? sourceEnv.INITIAL_SUPER_ADMIN_EMAIL ?? '').trim(),
    confirmedProject: (envOverrides?.confirmedProject ?? sourceEnv.CONFIRM_SUPABASE_PROJECT ?? '').trim(),
    kryprionEnv: (envOverrides?.kryprionEnv ?? sourceEnv.KRYPTRION_ENV ?? '').trim() || undefined,
  };
}

/**
 * Strips secret tokens and passwords from error messages.
 */
export function sanitizeErrorMessage(message: string, secretKey?: string): string {
  if (!message) return 'Unknown error occurred.';
  let sanitized = message;
  if (secretKey && secretKey.length > 8) {
    sanitized = sanitized.split(secretKey).join('[REDACTED_SECRET]');
  }
  // Redact standard JWTs, Supabase secret keys, and Google API keys
  sanitized = sanitized
    .replace(/eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g, '[REDACTED_TOKEN]')
    .replace(/\bsb_(?:secret|publishable)_[A-Za-z0-9_-]+\b/g, '[REDACTED_SECRET]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_SECRET]');
  return sanitized;
}

/**
 * Validates bootstrap configuration without leaking secrets.
 */
export function validateBootstrapConfig(config: Partial<BootstrapConfig>, cliProjectArg?: string): BootstrapValidationResult {
  let mode: KryprionEnvironmentMode;
  try {
    mode = resolveKryprionEnvironment({ KRYPTRION_ENV: config.kryprionEnv });
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Unsupported KRYPTRION_ENV value.',
    };
  }

  const isStaging = mode === 'staging';
  const url = (config.supabaseUrl || '').trim();
  const viteUrl = (config.viteSupabaseUrl || '').trim();
  const key = (config.serviceRoleKey || '').trim();
  const email = (config.adminEmail || '').trim().toLowerCase();
  const confirmedProject = (cliProjectArg || config.confirmedProject || '').trim();

  // Detect explicit project confirmation conflict between CLI and environment
  if (cliProjectArg && config.confirmedProject) {
    const normCli = cliProjectArg.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    const normEnv = config.confirmedProject.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    if (normCli !== normEnv) {
      return {
        valid: false,
        error: `Conflicting project confirmation: CLI argument ("${cliProjectArg}") does not match environment CONFIRM_SUPABASE_PROJECT ("${config.confirmedProject}").`,
      };
    }
  }

  if (!url) {
    return { valid: false, error: 'Missing SUPABASE_URL (or VITE_SUPABASE_URL) in environment.' };
  }

  const normalizedUrl = normalizeAndValidateSupabaseUrl(url);
  if (!normalizedUrl) {
    return { valid: false, error: 'Invalid or malformed SUPABASE_URL format.' };
  }

  // Enforce parity if both SUPABASE_URL and VITE_SUPABASE_URL are present
  if (viteUrl) {
    const normalizedViteUrl = normalizeAndValidateSupabaseUrl(viteUrl);
    if (!normalizedViteUrl) {
      return {
        valid: false,
        error: 'Invalid or malformed VITE_SUPABASE_URL format.',
      };
    }
    if (normalizedUrl !== normalizedViteUrl) {
      return {
        valid: false,
        error: `Production/staging URL mismatch: SUPABASE_URL ("${normalizedUrl}") does not match VITE_SUPABASE_URL ("${normalizedViteUrl}").`,
      };
    }
  }

  const parsedUrl = new URL(normalizedUrl);
  const expectedHost = parsedUrl.hostname.toLowerCase();
  const projectRef = expectedHost.split('.')[0];

  if (isStaging) {
    const stagingParity = validateStagingUrlParity(
      {
        SUPABASE_URL: normalizedUrl,
        ...(viteUrl ? { VITE_SUPABASE_URL: viteUrl } : {}),
      },
      { requireConfigured: true }
    );
    if (!stagingParity.ok) {
      return {
        valid: false,
        error:
          stagingParity.reason === 'project_mismatch' || stagingParity.reason === 'parity_mismatch'
            ? `Production/staging URL mismatch: ${stagingParity.error}`
            : stagingParity.error,
      };
    }
  }

  if (!key) {
    return { valid: false, error: 'Missing SUPABASE_SERVICE_ROLE_KEY in environment. Required for service_role bootstrap.' };
  }

  if (key.length < 20) {
    return { valid: false, error: 'Invalid SUPABASE_SERVICE_ROLE_KEY length. Expected a valid service-role secret.' };
  }

  if (!email || !email.includes('@') || email.startsWith('@') || email.endsWith('@')) {
    return { valid: false, error: 'Missing or invalid INITIAL_SUPER_ADMIN_EMAIL in environment.' };
  }

  if (!confirmedProject) {
    return {
      valid: false,
      error: isStaging
        ? `Project confirmation required. For staging, pass --confirm-project=${STAGING_PROJECT_REF} or set CONFIRM_SUPABASE_PROJECT=${STAGING_PROJECT_REF}.`
        : `Project confirmation required. You must pass --confirm-project=${parsedUrl.hostname} or set CONFIRM_SUPABASE_PROJECT to prevent accidental execution against the wrong database.`,
    };
  }

  if (isStaging) {
    if (confirmedProject !== STAGING_PROJECT_REF) {
      return {
        valid: false,
        error: `Staging project confirmation mismatch: Expected exact staging project reference "${STAGING_PROJECT_REF}", but received "${confirmedProject}".`,
      };
    }
  } else {
    // Verify that the confirmed project matches the URL hostname or project reference
    const normalizedConfirmed = confirmedProject.toLowerCase().replace(/^https?:\/\//, '').split('/')[0];

    if (normalizedConfirmed !== expectedHost && normalizedConfirmed !== projectRef) {
      return {
        valid: false,
        error: `Project confirmation mismatch: Expected "${expectedHost}" or "${projectRef}", but received "${confirmedProject}".`,
      };
    }
  }

  return {
    valid: true,
    sanitizedConfig: {
      supabaseHost: expectedHost,
      adminEmail: email,
      mode,
      projectRef,
    },
  };
}

/**
 * Executes the bootstrap RPC securely.
 */
export async function runBootstrap(envOverrides?: Partial<BootstrapConfig>, cliProjectArg?: string) {
  const config: BootstrapConfig = resolveBootstrapConfig(envOverrides);

  const validation = validateBootstrapConfig(config, cliProjectArg);
  if (!validation.valid || !validation.sanitizedConfig) {
    const sanitizedError = sanitizeErrorMessage(validation.error || 'Configuration validation error', config.serviceRoleKey);
    console.error(`[BOOTSTRAP FAILED] Configuration Validation Error: ${sanitizedError}`);
    return { success: false, error: sanitizedError };
  }

  const { supabaseHost, adminEmail, mode } = validation.sanitizedConfig;
  console.log(`[BOOTSTRAP INITIATING] Environment Mode: ${mode}`);
  console.log(`[BOOTSTRAP INITIATING] Target Host: ${supabaseHost}`);
  console.log(`[BOOTSTRAP INITIATING] Designated Super Admin: ${adminEmail}`);

  try {
    // Create dedicated, scoped administrative client using service_role key
    const client = createClient(config.supabaseUrl, config.serviceRoleKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    });

    console.log('[BOOTSTRAP] Calling database procedure "public.bootstrap_initial_super_admin"...');

    // Invoke ONLY the narrowly scoped database bootstrap RPC
    const { data, error } = await client.rpc('bootstrap_initial_super_admin', {
      admin_email: adminEmail,
    });

    if (error) {
      const sanitizedDbError = sanitizeErrorMessage(error.message, config.serviceRoleKey);
      console.error(`[BOOTSTRAP FAILED] Database Error: ${sanitizedDbError}`);
      return { success: false, error: sanitizedDbError };
    }

    if (!data || data.success !== true) {
      const msg = sanitizeErrorMessage(data?.message || 'Database returned unexpected bootstrap payload.', config.serviceRoleKey);
      console.error(`[BOOTSTRAP FAILED] Invariant Error: ${msg}`);
      return { success: false, error: msg };
    }

    console.log('\n============================================================');
    console.log('[BOOTSTRAP SUCCESS] Platform Initialized Successfully!');
    console.log(`  - Administrator Email : ${data.admin_email}`);
    console.log(`  - Administrator ID    : ${data.admin_id}`);
    console.log(`  - Governance Audit ID : ${data.audit_id}`);
    console.log(`  - Audit Action Type   : ${data.action_type || 'platform_bootstrap'}`);
    console.log(`  - Timestamp           : ${data.bootstrapped_at}`);
    console.log('============================================================\n');
    console.log('The designated administrator may now sign in to the application and access /admin.');

    return { success: true, data };
  } catch (err: any) {
    // Mask sensitive details and report clean error
    const rawMsg = err instanceof Error ? err.message : 'Unknown execution failure';
    const sanitizedMsg = sanitizeErrorMessage(rawMsg, config.serviceRoleKey);
    console.error(`[BOOTSTRAP FAILED] Unexpected Execution Error: ${sanitizedMsg}`);
    return { success: false, error: sanitizedMsg };
  }
}

// Direct execution from CLI
const isDirectCli = process.argv[1] && process.argv[1].endsWith('bootstrapAdmin.ts');
if (isDirectCli) {
  // Parse command line arguments (e.g. --confirm-project=...)
  let projectArg: string | undefined;
  for (const arg of process.argv.slice(2)) {
    if (arg.startsWith('--confirm-project=')) {
      projectArg = arg.slice('--confirm-project='.length);
    }
  }

  runBootstrap(undefined, projectArg).then((res) => {
    if (!res.success) {
      process.exit(1);
    }
  });
}
