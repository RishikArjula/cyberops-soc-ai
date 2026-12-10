/**
 * KRYPTRION — Stage 1I-B Explicit Staging Environment Isolation Verification Suite
 *
 * Tests:
 * 1. Default behavior unchanged when KRYPTRION_ENV is unset.
 * 2. Explicit staging selection strictly via KRYPTRION_ENV=staging (no inference from NODE_ENV/URL/host).
 * 3. Environment-file loading order (.env.staging.local > .env.staging.server > .env.staging; .env ignored).
 * 4. Host-injected environment variables take highest precedence without being overwritten.
 * 5. Server-only secrets (SUPABASE_SERVICE_ROLE_KEY, GEMINI_API_KEY) forbidden in .env.staging and
 *    never enter Vite client config or compiled staging client bundles.
 * 6. Frontend/backend URL parity enforced across server, bootstrap CLI, copilotAuth, and accountActivityService.
 * 7. Cross-project mismatch rejection (production URL rejected in staging mode).
 * 8. Bootstrap CLI staging confirmation requires exact project reference `jeotpwugwxrpgnpnnlqj` and redacts secrets.
 * 9. Existing production package.json scripts unchanged, staging scripts present, .gitignore & .env.staging.example safe.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveConfig as resolveViteConfig, build as viteBuild } from 'vite';
import {
  loadKryprionEnvironmentFiles,
  loadViteStagingClientEnv,
  prepareServerEnvironment,
  resolveKryprionEnvironment,
  STAGING_OUT_DIR,
  STAGING_PROJECT_REF,
  STAGING_SUPABASE_URL,
  validateDefaultUrlParity,
  validateStagingUrlParity,
} from '../server/env/environmentLoader';
import {
  loadBootstrapEnvironment,
  resolveBootstrapConfig,
  runBootstrap,
  sanitizeErrorMessage,
  validateBootstrapConfig,
} from '../../scripts/bootstrapAdmin';
import {
  resolveCopilotPublicClientKey,
  resolveCopilotSupabaseUrl,
} from '../server/ai/copilotAuth';
import { resolveServerSupabaseEnv, resolveServerSupabaseUrl } from '../server/activity/accountActivityService';
import {
  isSupabaseConfigured,
  resolveSupabaseKeyForUrl,
} from '../lib/supabaseClient';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '../..');

let passed = 0;
let failed = 0;

function assert(condition: boolean, name: string, detail?: string) {
  if (condition) {
    passed++;
    console.log(`  [PASS] Test ${passed + failed}: ${name}`);
  } else {
    failed++;
    console.error(`  [FAIL] Test ${passed + failed}: ${name}${detail ? ` -> ${detail}` : ''}`);
  }
}

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFile(dir: string, name: string, content: string): string {
  const full = path.join(dir, name);
  fs.writeFileSync(full, content, 'utf8');
  return full;
}

async function runTests() {
  console.log('\n=== RUNNING STAGE 1I-B EXPLICIT STAGING ENVIRONMENT TESTS ===\n');

  // =========================================================================
  // Group 1: Default Behavior Unchanged
  // =========================================================================
  console.log('-- Group 1: Default Behavior Unchanged (KRYPTRION_ENV unset) --');
  {
    const dir = makeTempDir('kryp-default-');
    try {
      writeFile(dir, '.env.bootstrap', 'BOOTSTRAP_ONLY=from-bootstrap\nSHARED_KEY=bootstrap-wins\n');
      writeFile(dir, '.env', 'ENV_ONLY=from-env\nSHARED_KEY=from-env\nVITE_SUPABASE_URL=https://prodref.supabase.co\n');
      writeFile(dir, '.env.staging', `VITE_SUPABASE_URL=${STAGING_SUPABASE_URL}\nVITE_SUPABASE_ANON_KEY=staging-should-not-load\n`);

      const serverEnv: Record<string, string | undefined> = {};
      const resServer = loadKryprionEnvironmentFiles({
        context: 'server',
        env: serverEnv,
        paths: { rootDir: dir },
      });
      assert(
        resServer.mode === 'default' &&
          serverEnv.ENV_ONLY === 'from-env' &&
          serverEnv.VITE_SUPABASE_URL === 'https://prodref.supabase.co' &&
          serverEnv.VITE_SUPABASE_ANON_KEY === undefined,
        'Default server loading reads .env only and ignores .env.staging'
      );

      const bootstrapEnv: Record<string, string | undefined> = { SUPABASE_URL: 'https://host-wins.supabase.co' };
      const resBootstrap = loadBootstrapEnvironment({
        rootDir: dir,
        env: bootstrapEnv,
      });
      assert(
        resBootstrap.mode === 'default' &&
          bootstrapEnv.BOOTSTRAP_ONLY === 'from-bootstrap' &&
          bootstrapEnv.SHARED_KEY === 'bootstrap-wins' &&
          bootstrapEnv.ENV_ONLY === 'from-env' &&
          bootstrapEnv.SUPABASE_URL === 'https://host-wins.supabase.co',
        'Default bootstrap loading keeps process.env > .env.bootstrap > .env order unchanged'
      );

      const defaultCliValid = validateBootstrapConfig(
        {
          supabaseUrl: 'https://prodref.supabase.co',
          serviceRoleKey: 'prod-service-role-secret-key-0123456789',
          adminEmail: 'admin@kryptrion.io',
        },
        'prodref.supabase.co'
      );
      assert(
        defaultCliValid.valid === true && defaultCliValid.sanitizedConfig?.mode === 'default',
        'Default bootstrap confirmation still accepts expected host or project ref when KRYPTRION_ENV is unset'
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  // =========================================================================
  // Group 2: Explicit KRYPTRION_ENV=staging Selection Only
  // =========================================================================
  console.log('\n-- Group 2: Explicit Staging Selection & No Inference --');
  {
    assert(
      resolveKryprionEnvironment({}) === 'default' &&
        resolveKryprionEnvironment({ KRYPTRION_ENV: 'default' }) === 'default' &&
        resolveKryprionEnvironment({ KRYPTRION_ENV: 'production' }) === 'default',
      'Unset, "default", or "production" KRYPTRION_ENV resolves to "default"'
    );
    assert(
      resolveKryprionEnvironment({
        NODE_ENV: 'staging',
        VITE_SUPABASE_URL: STAGING_SUPABASE_URL,
        SUPABASE_URL: STAGING_SUPABASE_URL,
        APP_URL: 'https://staging.example.com',
      }) === 'default',
      'Staging is NEVER inferred from NODE_ENV, URL, or hostname alone'
    );
    assert(
      resolveKryprionEnvironment({ KRYPTRION_ENV: 'staging' }) === 'staging',
      'Explicit KRYPTRION_ENV=staging resolves to "staging"'
    );

    let invalidThrew = false;
    try {
      resolveKryprionEnvironment({ KRYPTRION_ENV: 'stagng' });
    } catch {
      invalidThrew = true;
    }
    assert(invalidThrew, 'Unsupported KRYPTRION_ENV value fails closed');
  }

  // =========================================================================
  // Group 3: Staging File Loading Order & Host Env Precedence
  // =========================================================================
  console.log('\n-- Group 3: Staging File Loading Order & Host Precedence --');
  {
    const dir = makeTempDir('kryp-order-');
    try {
      writeFile(dir, '.env', 'PROD_LEAK=should-never-load\nVITE_SUPABASE_URL=https://prod-should-not-load.supabase.co\n');
      writeFile(dir, '.env.bootstrap', 'PROD_BOOTSTRAP_LEAK=should-never-load\n');
      writeFile(
        dir,
        '.env.staging',
        `VITE_SUPABASE_URL=${STAGING_SUPABASE_URL}\nVITE_SUPABASE_ANON_KEY=public-anon-from-staging\nSHARED_STAGE_KEY=from-staging\n`
      );
      writeFile(
        dir,
        '.env.staging.server',
        `SUPABASE_URL=${STAGING_SUPABASE_URL}\nSUPABASE_SERVICE_ROLE_KEY=staging-service-role-key-0001\nGEMINI_API_KEY=staging-gemini-key-0001\nSHARED_STAGE_KEY=from-server\nLOCAL_OVERRIDE_TEST=from-server\n`
      );
      writeFile(
        dir,
        '.env.staging.local',
        'LOCAL_OVERRIDE_TEST=from-local\nHOST_INJECTED_TEST=from-local\n'
      );

      const env: Record<string, string | undefined> = {
        KRYPTRION_ENV: 'staging',
        HOST_INJECTED_TEST: 'from-host',
      };

      const res = loadKryprionEnvironmentFiles({ context: 'server', env, paths: { rootDir: dir } });
      assert(
        res.mode === 'staging' &&
          env.PROD_LEAK === undefined &&
          env.PROD_BOOTSTRAP_LEAK === undefined,
        'Staging mode never loads .env or .env.bootstrap'
      );
      assert(
        env.HOST_INJECTED_TEST === 'from-host' &&
          env.LOCAL_OVERRIDE_TEST === 'from-local' &&
          env.SHARED_STAGE_KEY === 'from-server' &&
          env.VITE_SUPABASE_ANON_KEY === 'public-anon-from-staging' &&
          env.SUPABASE_SERVICE_ROLE_KEY === 'staging-service-role-key-0001' &&
          env.GEMINI_API_KEY === 'staging-gemini-key-0001',
        'Staging precedence obeys host > .env.staging.local > .env.staging.server > .env.staging'
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  // =========================================================================
  // Group 4: Secret Isolation & Vite Client Build Safety
  // =========================================================================
  console.log('\n-- Group 4: Secret Isolation & Vite Staging Build Verification --');
  {
    const dir = makeTempDir('kryp-secrets-');
    try {
      writeFile(
        dir,
        '.env.staging',
        `VITE_SUPABASE_URL=${STAGING_SUPABASE_URL}\nSUPABASE_SERVICE_ROLE_KEY=forbidden-in-public\n`
      );
      let caughtPublicServiceRole = false;
      try {
        loadKryprionEnvironmentFiles({
          context: 'server',
          env: { KRYPTRION_ENV: 'staging' },
          paths: { rootDir: dir },
        });
      } catch (err) {
        caughtPublicServiceRole =
          err instanceof Error && err.message.includes('SUPABASE_SERVICE_ROLE_KEY');
      }
      assert(caughtPublicServiceRole, 'Rejects SUPABASE_SERVICE_ROLE_KEY inside .env.staging');

      writeFile(
        dir,
        '.env.staging',
        `VITE_SUPABASE_URL=${STAGING_SUPABASE_URL}\nGEMINI_API_KEY=forbidden-in-public\n`
      );
      let caughtPublicGemini = false;
      try {
        loadKryprionEnvironmentFiles({
          context: 'server',
          env: { KRYPTRION_ENV: 'staging' },
          paths: { rootDir: dir },
        });
      } catch (err) {
        caughtPublicGemini = err instanceof Error && err.message.includes('GEMINI_API_KEY');
      }
      assert(caughtPublicGemini, 'Rejects GEMINI_API_KEY inside .env.staging');

      // Reject expanded server-only & generic secret patterns in .env.staging without leaking values
      const forbiddenPublicCases: Array<{ key: string; sentinel: string }> = [
        { key: 'DATABASE_URL', sentinel: 'postgres://sentinel_db_secret_001' },
        { key: 'SUPABASE_DB_PASSWORD', sentinel: 'sentinel_db_pass_002' },
        { key: 'APP_CUSTOM_SECRET', sentinel: 'sentinel_generic_secret_003' },
        { key: 'SIGNING_PRIVATE_KEY', sentinel: 'sentinel_private_key_004' },
        { key: 'SUPABASE_SECRET_KEY', sentinel: 'sentinel_supabase_secret_005' },
      ];
      let rejectedAllForbiddenPublic = true;
      let leakedSentinelInPublicError = false;
      for (const item of forbiddenPublicCases) {
        writeFile(
          dir,
          '.env.staging',
          `VITE_SUPABASE_URL=${STAGING_SUPABASE_URL}\n${item.key}=${item.sentinel}\n`
        );
        let threwForKey = false;
        try {
          loadKryprionEnvironmentFiles({
            context: 'server',
            env: { KRYPTRION_ENV: 'staging' },
            paths: { rootDir: dir },
          });
        } catch (err) {
          threwForKey = err instanceof Error && err.message.includes(item.key);
          if (err instanceof Error && err.message.includes(item.sentinel)) {
            leakedSentinelInPublicError = true;
          }
        }
        if (!threwForKey) {
          rejectedAllForbiddenPublic = false;
        }
      }
      assert(
        rejectedAllForbiddenPublic && !leakedSentinelInPublicError,
        'Rejects DATABASE_URL, SUPABASE_DB_PASSWORD, generic *SECRET*/*PRIVATE_KEY*, and SUPABASE_SECRET_KEY in .env.staging without leaking values'
      );

      // Clean public .env.staging + sensitive .env.staging.server -> Vite staging client loader excludes secrets
      writeFile(
        dir,
        '.env.staging',
        `VITE_SUPABASE_URL=${STAGING_SUPABASE_URL}\nVITE_SUPABASE_ANON_KEY=public-staging-anon-token\nVITE_SUPABASE_PUBLISHABLE_KEY=public-staging-publishable\nVITE_APP_URL=https://staging.kryptrion.io\nNON_VITE_PUBLIC_SETTING=ignored\n`
      );
      const serverSecretMarker = 'SENTINEL_SERVICE_ROLE_SECRET_XYZ_987654321';
      const geminiSecretMarker = 'SENTINEL_GEMINI_SECRET_XYZ_987654321';
      writeFile(
        dir,
        '.env.staging.server',
        `SUPABASE_URL=${STAGING_SUPABASE_URL}\nSUPABASE_SERVICE_ROLE_KEY=${serverSecretMarker}\nGEMINI_API_KEY=${geminiSecretMarker}\n`
      );

      const viteClientEnv = loadViteStagingClientEnv({
        rootDir: dir,
        env: {
          SUPABASE_SERVICE_ROLE_KEY: serverSecretMarker,
          GEMINI_API_KEY: geminiSecretMarker,
          VITE_EXTRA_HOST: 'from-host',
        },
      });
      const viteSerialized = JSON.stringify(viteClientEnv);
      assert(
        viteClientEnv.VITE_SUPABASE_URL === STAGING_SUPABASE_URL &&
          viteClientEnv.VITE_SUPABASE_ANON_KEY === 'public-staging-anon-token' &&
          viteClientEnv.VITE_SUPABASE_PUBLISHABLE_KEY === 'public-staging-publishable' &&
          viteClientEnv.VITE_APP_URL === 'https://staging.kryptrion.io' &&
          viteClientEnv.VITE_EXTRA_HOST === 'from-host' &&
          !viteSerialized.includes(serverSecretMarker) &&
          !viteSerialized.includes(geminiSecretMarker) &&
          !('NON_VITE_PUBLIC_SETTING' in viteClientEnv),
        'loadViteStagingClientEnv allows legitimate VITE_* public keys and excludes all server secrets'
      );

      // Reject VITE_GEMINI_API_KEY, VITE_DATABASE_URL, VITE_SUPABASE_SECRET_KEY, VITE_CUSTOM_SECRET
      const forbiddenViteCases = [
        'VITE_GEMINI_API_KEY',
        'VITE_DATABASE_URL',
        'VITE_SUPABASE_SECRET_KEY',
        'VITE_CUSTOM_SECRET',
      ];
      let rejectedAllForbiddenVite = true;
      for (const viteKey of forbiddenViteCases) {
        writeFile(dir, '.env.staging.local', `${viteKey}=sentinel-leaked-prefixed-secret\n`);
        let threwLocal = false;
        let threwProcess = false;
        try {
          loadViteStagingClientEnv({ rootDir: dir, env: {} });
        } catch (err) {
          threwLocal = err instanceof Error && err.message.includes(viteKey);
        }
        try {
          loadViteStagingClientEnv({ rootDir: dir, env: { [viteKey]: 'sentinel-from-process' } });
        } catch (err) {
          threwProcess = err instanceof Error && err.message.includes(viteKey);
        }
        if (!threwLocal || !threwProcess) {
          rejectedAllForbiddenVite = false;
        }
      }
      assert(
        rejectedAllForbiddenVite,
        'Rejects VITE_GEMINI_API_KEY, VITE_DATABASE_URL, VITE_SUPABASE_SECRET_KEY, and VITE_*SECRET* in .env.staging.local and process.env'
      );
      fs.unlinkSync(path.join(dir, '.env.staging.local'));

      // Real Vite resolveConfig + build check with KRYPTRION_ENV=staging & server secrets present in process.env
      const prevKrypEnv = process.env.KRYPTRION_ENV;
      const prevNodeEnv = process.env.NODE_ENV;
      const prevSrk = process.env.SUPABASE_SERVICE_ROLE_KEY;
      const prevGemini = process.env.GEMINI_API_KEY;
      const prevViteUrl = process.env.VITE_SUPABASE_URL;
      const prevViteAnon = process.env.VITE_SUPABASE_ANON_KEY;
      const buildOutDir = path.join(dir, 'vite-staging-out');

      try {
        process.env.KRYPTRION_ENV = 'staging';
        process.env.NODE_ENV = 'production';
        process.env.SUPABASE_SERVICE_ROLE_KEY = serverSecretMarker;
        process.env.GEMINI_API_KEY = geminiSecretMarker;
        process.env.VITE_SUPABASE_URL = STAGING_SUPABASE_URL;
        process.env.VITE_SUPABASE_ANON_KEY = 'staging-anon-public-key-for-vite-test';

        let viteModeConflictThrew = false;
        try {
          await resolveViteConfig({}, 'build', 'production');
        } catch (err) {
          viteModeConflictThrew =
            err instanceof Error && err.message.includes('[KRYPTRION Vite Error]');
        }
        assert(
          viteModeConflictThrew,
          'vite.config.ts throws [KRYPTRION Vite Error] when KRYPTRION_ENV=staging without --mode staging'
        );

        const resolvedViteCfg = await resolveViteConfig({}, 'build', 'staging');
        assert(
          resolvedViteCfg.build.outDir.endsWith(STAGING_OUT_DIR) &&
            resolvedViteCfg.envDir === false &&
            resolvedViteCfg.isProduction === true,
          'vite.config.ts in staging mode isolates envDir:false, uses production-like flags, and targets dist-staging'
        );

        await viteBuild({
          configFile: path.resolve(ROOT_DIR, 'vite.config.ts'),
          mode: 'staging',
          logLevel: 'silent',
          build: {
            outDir: buildOutDir,
            emptyOutDir: true,
          },
        });

        const builtFiles: string[] = [];
        const walk = (p: string) => {
          for (const entry of fs.readdirSync(p, { withFileTypes: true })) {
            const full = path.join(p, entry.name);
            if (entry.isDirectory()) walk(full);
            else builtFiles.push(full);
          }
        };
        walk(buildOutDir);
        const jsFiles = builtFiles.filter((f) => f.endsWith('.js'));
        const allBuiltContent = builtFiles.map((f) => fs.readFileSync(f, 'utf8')).join('\n');

        assert(
          jsFiles.length > 0 &&
            allBuiltContent.includes(STAGING_SUPABASE_URL) &&
            !allBuiltContent.includes(serverSecretMarker) &&
            !allBuiltContent.includes(geminiSecretMarker),
          'Actual Vite staging build outputs JS bundle with staging URL and ZERO server secrets'
        );
      } finally {
        const restore = (k: string, v: string | undefined) => {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        };
        restore('KRYPTRION_ENV', prevKrypEnv);
        restore('NODE_ENV', prevNodeEnv);
        restore('SUPABASE_SERVICE_ROLE_KEY', prevSrk);
        restore('GEMINI_API_KEY', prevGemini);
        restore('VITE_SUPABASE_URL', prevViteUrl);
        restore('VITE_SUPABASE_ANON_KEY', prevViteAnon);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  // =========================================================================
  // Group 5: URL Parity, Cross-Project Rejection, & Express Server Fail-Closed
  // =========================================================================
  console.log('\n-- Group 5: URL Parity, Cross-Project Rejection & Server Startup --');
  {
    const parityConflict = validateStagingUrlParity({
      SUPABASE_URL: STAGING_SUPABASE_URL,
      VITE_SUPABASE_URL: 'https://prodprojectref.supabase.co',
    });
    assert(
      parityConflict.ok === false && parityConflict.reason === 'parity_mismatch',
      'validateStagingUrlParity rejects differing SUPABASE_URL and VITE_SUPABASE_URL'
    );

    const wrongProject = validateStagingUrlParity({
      SUPABASE_URL: 'https://prodprojectref.supabase.co',
      VITE_SUPABASE_URL: 'https://prodprojectref.supabase.co',
    });
    assert(
      wrongProject.ok === false && wrongProject.reason === 'project_mismatch',
      'validateStagingUrlParity rejects production Supabase project URL when staging is active'
    );

    const missingInProd = validateStagingUrlParity({}, { requireConfigured: true });
    assert(
      missingInProd.ok === false && missingInProd.reason === 'missing',
      'validateStagingUrlParity fails closed in staging production startup when URL is missing'
    );

    const validParity = validateStagingUrlParity({
      SUPABASE_URL: `${STAGING_SUPABASE_URL}///`,
      VITE_SUPABASE_URL: `HTTPS://JEOTPWUGWXRPGNPNNLQJ.SUPABASE.CO:443/`,
    });
    assert(
      validParity.ok === true && validParity.resolvedUrl === STAGING_SUPABASE_URL,
      'validateStagingUrlParity normalizes valid staging URLs cleanly (trailing slashes, uppercase, default :443)'
    );

    const bypassUrls = [
      { label: 'HTTP scheme downgrade', url: `http://${STAGING_PROJECT_REF}.supabase.co` },
      { label: 'non-default port :8443', url: `${STAGING_SUPABASE_URL}:8443` },
      { label: 'unexpected path /rest/v1', url: `${STAGING_SUPABASE_URL}/rest/v1` },
      { label: 'embedded credentials', url: `https://user:pass@${STAGING_PROJECT_REF}.supabase.co` },
      { label: 'query string', url: `${STAGING_SUPABASE_URL}?foo=bar` },
      { label: 'hash fragment', url: `${STAGING_SUPABASE_URL}#frag` },
    ];
    let allParityBypassesRejected = true;
    for (const bypass of bypassUrls) {
      const resBoth = validateStagingUrlParity(
        { SUPABASE_URL: bypass.url, VITE_SUPABASE_URL: bypass.url },
        { requireConfigured: true }
      );
      const resSingle = validateStagingUrlParity(
        { SUPABASE_URL: bypass.url },
        { requireConfigured: true }
      );
      if (resBoth.ok || resSingle.ok) {
        allParityBypassesRejected = false;
      }
    }
    assert(
      allParityBypassesRejected,
      'validateStagingUrlParity rejects HTTP, non-default ports, paths, credentials, query strings, and fragments on staging host'
    );

    // Confirm Stage 1I-A backend resolvers reject conflicting staging/prod URLs too
    const copilotConflict = resolveCopilotSupabaseUrl({
      SUPABASE_URL: STAGING_SUPABASE_URL,
      VITE_SUPABASE_URL: 'https://prodprojectref.supabase.co',
    });
    const activityConflict = resolveServerSupabaseUrl({
      SUPABASE_URL: STAGING_SUPABASE_URL,
      VITE_SUPABASE_URL: 'https://prodprojectref.supabase.co',
    });
    const activityEnvConflict = resolveServerSupabaseEnv({
      SUPABASE_URL: STAGING_SUPABASE_URL,
      VITE_SUPABASE_URL: 'https://prodprojectref.supabase.co',
    });
    assert(
      !copilotConflict.ok &&
        copilotConflict.reason === 'conflict' &&
        !activityConflict.ok &&
        activityConflict.reason === 'conflict' &&
        activityEnvConflict.supabaseUrl === undefined &&
        activityEnvConflict.urlReason === 'conflict',
      'Stage 1I-A backend resolvers fail closed on cross-project conflicts'
    );

    // Test server.ts createServer() fail-closed + staging dev/prod isolation
    const { createServer } = await import('../../server.ts');
    const prevEnv = { ...process.env };
    try {
      // Case A: staging server fails closed before serving when URLs mismatch
      process.env.NODE_ENV = 'production';
      process.env.KRYPTRION_ENV = 'staging';
      process.env.SUPABASE_URL = STAGING_SUPABASE_URL;
      process.env.VITE_SUPABASE_URL = 'https://prodprojectref.supabase.co';
      let serverMismatchThrew = false;
      try {
        await createServer();
      } catch {
        serverMismatchThrew = true;
      }
      assert(
        serverMismatchThrew,
        'server.ts createServer() fails closed before serving on frontend/backend URL mismatch'
      );

      // Case B: staging server fails closed when production URL used in KRYPTRION_ENV=staging
      process.env.SUPABASE_URL = 'https://prodprojectref.supabase.co';
      process.env.VITE_SUPABASE_URL = 'https://prodprojectref.supabase.co';
      let serverProdUrlThrew = false;
      try {
        await createServer();
      } catch {
        serverProdUrlThrew = true;
      }
      assert(
        serverProdUrlThrew,
        'server.ts createServer() fails closed when production project URL is configured in staging'
      );

      // Case C: staging dev server creates Vite middleware with mode === "staging" and reports staging /healthz
      const stagingDir = makeTempDir('kryp-srv-');
      try {
        writeFile(
          stagingDir,
          '.env.staging',
          `VITE_SUPABASE_URL=${STAGING_SUPABASE_URL}\nVITE_SUPABASE_ANON_KEY=staging-anon-public-key\n`
        );
        writeFile(
          stagingDir,
          '.env.staging.server',
          `SUPABASE_URL=${STAGING_SUPABASE_URL}\nSUPABASE_SERVICE_ROLE_KEY=staging-srv-secret-00001\n`
        );
        delete process.env.SUPABASE_URL;
        delete process.env.VITE_SUPABASE_URL;
        delete process.env.SUPABASE_SERVICE_ROLE_KEY;
        process.env.NODE_ENV = 'development';
        process.env.KRYPTRION_ENV = 'staging';

        const devSrv = await createServer({ envPaths: { rootDir: stagingDir } });
        await new Promise<void>((resolve) => devSrv.httpServer.listen(0, '127.0.0.1', resolve));
        const addr = devSrv.httpServer.address();
        const port = typeof addr === 'object' && addr ? addr.port : 0;
        const healthRes = await fetch(`http://127.0.0.1:${port}/healthz`);
        const healthBody = (await healthRes.json()) as {
          kryprionEnv?: string;
          targetProjectRef?: string;
          environment?: string;
        };
        const viteMode = devSrv.vite?.config.mode;
        await devSrv.close();

        assert(
          viteMode === 'staging' &&
            healthRes.status === 200 &&
            healthBody.kryprionEnv === 'staging' &&
            healthBody.targetProjectRef === STAGING_PROJECT_REF,
          'server.ts dev staging passes mode:"staging" to Vite middleware and loads staging files cleanly'
        );
      } finally {
        fs.rmSync(stagingDir, { recursive: true, force: true });
      }

      // Case C2: dev:staging with missing URLs must fail closed before serving routes
      const emptyStagingDir = makeTempDir('kryp-srv-empty-staging-');
      try {
        delete process.env.SUPABASE_URL;
        delete process.env.VITE_SUPABASE_URL;
        delete process.env.SUPABASE_SERVICE_ROLE_KEY;
        process.env.NODE_ENV = 'development';
        process.env.KRYPTRION_ENV = 'staging';

        let devStagingMissingUrlThrew = false;
        try {
          await createServer({ envPaths: { rootDir: emptyStagingDir } });
        } catch (err) {
          devStagingMissingUrlThrew =
            err instanceof Error && err.message.includes('[KRYPTRION Staging Error]');
        }
        assert(
          devStagingMissingUrlThrew,
          'server.ts dev:staging fails closed before serving routes when staging Supabase URL is missing'
        );
      } finally {
        fs.rmSync(emptyStagingDir, { recursive: true, force: true });
      }

      // Case D: default server (KRYPTRION_ENV unset) ignores staging files and remains unchanged
      for (const k of Object.keys(process.env)) {
        if (!(k in prevEnv)) delete process.env[k];
      }
      Object.assign(process.env, prevEnv);
      delete process.env.KRYPTRION_ENV;
      delete process.env.SUPABASE_URL;
      delete process.env.VITE_SUPABASE_URL;
      process.env.NODE_ENV = 'development';
      const emptyDefaultDir = makeTempDir('kryp-srv-empty-default-');
      try {
        const defaultDevSrv = await createServer({ envPaths: { rootDir: emptyDefaultDir } });
        await new Promise<void>((resolve) => defaultDevSrv.httpServer.listen(0, '127.0.0.1', resolve));
        const dDevAddr = defaultDevSrv.httpServer.address();
        const dDevPort = typeof dDevAddr === 'object' && dDevAddr ? dDevAddr.port : 0;
        const dDevRes = await fetch(`http://127.0.0.1:${dDevPort}/healthz`);
        const dDevHealth = (await dDevRes.json()) as {
          status?: string;
          environment?: string;
          kryprionEnv?: string;
        };
        await defaultDevSrv.close();
        assert(
          dDevRes.status === 200 &&
            dDevHealth.status === 'ok' &&
            dDevHealth.environment === 'development' &&
            dDevHealth.kryprionEnv === undefined,
          'Default development server still boots cleanly when URLs are unset'
        );
      } finally {
        fs.rmSync(emptyDefaultDir, { recursive: true, force: true });
      }

      Object.assign(process.env, prevEnv);
      delete process.env.KRYPTRION_ENV;
      process.env.NODE_ENV = 'production';
      const defaultProdSrv = await createServer();
      await new Promise<void>((resolve) => defaultProdSrv.httpServer.listen(0, '127.0.0.1', resolve));
      const dAddr = defaultProdSrv.httpServer.address();
      const dPort = typeof dAddr === 'object' && dAddr ? dAddr.port : 0;
      const dHealth = (await (await fetch(`http://127.0.0.1:${dPort}/healthz`)).json()) as {
        environment?: string;
        kryprionEnv?: string;
      };
      await defaultProdSrv.close();
      assert(
        dHealth.environment === 'production' && dHealth.kryprionEnv === undefined,
        'Default production server behavior remains completely unchanged when KRYPTRION_ENV is unset'
      );

      // Case E: Default/Production URL parity validation & cross-project key rejection
      const PROD_URL = 'https://onmwasyzmijazlgpzot.supabase.co';
      const defaultParityOk = validateDefaultUrlParity({
        SUPABASE_URL: `${PROD_URL}/`,
        VITE_SUPABASE_URL: 'HTTPS://ONMWASYZMIJAZLGPZOT.SUPABASE.CO:443',
      });
      assert(
        defaultParityOk.ok &&
          defaultParityOk.configured &&
          defaultParityOk.resolvedUrl === PROD_URL &&
          defaultParityOk.projectRef === 'onmwasyzmijazlgpzot',
        'validateDefaultUrlParity normalizes and accepts matching Production SUPABASE_URL and VITE_SUPABASE_URL'
      );

      const defaultParityMismatch = validateDefaultUrlParity({
        SUPABASE_URL: PROD_URL,
        VITE_SUPABASE_URL: STAGING_SUPABASE_URL,
      });
      assert(
        !defaultParityMismatch.ok &&
          defaultParityMismatch.reason === 'parity_mismatch' &&
          Boolean(defaultParityMismatch.error?.includes('mismatch')),
        'validateDefaultUrlParity fails closed on Production/Staging URL mismatch'
      );

      const defaultInvalidWithSecret = validateDefaultUrlParity({
        SUPABASE_URL: 'https://user:supersecret@onmwasyzmijazlgpzot.supabase.co',
      });
      assert(
        !defaultInvalidWithSecret.ok &&
          defaultInvalidWithSecret.reason === 'invalid' &&
          !defaultInvalidWithSecret.error?.includes('supersecret'),
        'validateDefaultUrlParity rejects invalid/credentialed URLs without leaking credentials'
      );

      // Case F: Default server ignores .env.staging* files and fails closed on URL mismatch
      const prodIsolationDir = makeTempDir('kryp-prod-iso-');
      try {
        writeFile(
          prodIsolationDir,
          '.env',
          `VITE_SUPABASE_URL=${PROD_URL}\nSUPABASE_URL=${PROD_URL}\n`
        );
        writeFile(
          prodIsolationDir,
          '.env.staging',
          `VITE_SUPABASE_URL=${STAGING_SUPABASE_URL}\n`
        );
        writeFile(
          prodIsolationDir,
          '.env.staging.server',
          `SUPABASE_URL=${STAGING_SUPABASE_URL}\nSTAGING_SECRET_SHOULD_NOT_LOAD=secret-val\n`
        );
        delete process.env.KRYPTRION_ENV;
        delete process.env.SUPABASE_URL;
        delete process.env.VITE_SUPABASE_URL;
        delete process.env.STAGING_SECRET_SHOULD_NOT_LOAD;
        process.env.NODE_ENV = 'development';

        const prodDevSrv = await createServer({ envPaths: { rootDir: prodIsolationDir } });
        await new Promise<void>((resolve) => prodDevSrv.httpServer.listen(0, '127.0.0.1', resolve));
        const pAddr = prodDevSrv.httpServer.address();
        const pPort = typeof pAddr === 'object' && pAddr ? pAddr.port : 0;
        const pHealth = (await (await fetch(`http://127.0.0.1:${pPort}/healthz`)).json()) as {
          environment?: string;
          kryprionEnv?: string;
        };
        await prodDevSrv.close();
        assert(
          pHealth.environment === 'development' &&
            pHealth.kryprionEnv === undefined &&
            process.env.VITE_SUPABASE_URL === PROD_URL &&
            process.env.SUPABASE_URL === PROD_URL &&
            process.env.STAGING_SECRET_SHOULD_NOT_LOAD === undefined,
          'Default server resolves Production .env URLs cleanly and ignores .env.staging / .env.staging.server'
        );

        process.env.SUPABASE_URL = PROD_URL;
        process.env.VITE_SUPABASE_URL = STAGING_SUPABASE_URL;
        let defaultMismatchThrew = false;
        try {
          await createServer({ envPaths: { rootDir: prodIsolationDir } });
        } catch (err) {
          defaultMismatchThrew =
            err instanceof Error && err.message.includes('[KRYPTRION Env Error]');
        }
        assert(
          defaultMismatchThrew,
          'Default server createServer() fails closed before serving when SUPABASE_URL and VITE_SUPABASE_URL mismatch'
        );
      } finally {
        fs.rmSync(prodIsolationDir, { recursive: true, force: true });
      }

      // Case G: Cross-project Staging JWT cannot silently take precedence over Production publishable key
      const makeTestJwtWithRef = (ref: string) => {
        const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
        const b = Buffer.from(JSON.stringify({ iss: 'supabase', ref, role: 'anon' })).toString('base64url');
        return `${h}.${b}.sig`;
      };
      const stagingRefJwt = makeTestJwtWithRef(STAGING_PROJECT_REF);
      const prodRefJwt = makeTestJwtWithRef('onmwasyzmijazlgpzot');
      const prodPublishable = 'sb_publishable_prod_0123456789abcdef';

      assert(
        isSupabaseConfigured(PROD_URL, stagingRefJwt) === false &&
          isSupabaseConfigured(PROD_URL, prodRefJwt) === true &&
          resolveSupabaseKeyForUrl(PROD_URL, stagingRefJwt, prodPublishable) === prodPublishable &&
          resolveSupabaseKeyForUrl(PROD_URL, prodRefJwt, prodPublishable) === prodRefJwt,
        'Cross-project Staging JWT fails closed and cannot silently shadow a matching Production key'
      );

      const keyEnv = {
        SUPABASE_URL: PROD_URL,
        VITE_SUPABASE_URL: PROD_URL,
        VITE_SUPABASE_ANON_KEY: stagingRefJwt,
        VITE_SUPABASE_PUBLISHABLE_KEY: prodPublishable,
      };
      assert(
        resolveCopilotPublicClientKey(keyEnv, PROD_URL) === prodPublishable &&
          resolveServerSupabaseEnv(keyEnv).clientKey === prodPublishable,
        'Backend Copilot and AccountActivity key resolvers skip mismatched Staging anon JWT in favor of matching Production key'
      );
    } finally {
      for (const k of Object.keys(process.env)) {
        if (!(k in prevEnv)) delete process.env[k];
      }
      Object.assign(process.env, prevEnv);
    }
  }

  // =========================================================================
  // Group 6: Bootstrap CLI Staging Confirmation & Secret Redaction
  // =========================================================================
  console.log('\n-- Group 6: Bootstrap CLI Staging Rules & Secret Redaction --');
  {
    const stagingOk = validateBootstrapConfig(
      {
        kryprionEnv: 'staging',
        supabaseUrl: STAGING_SUPABASE_URL,
        viteSupabaseUrl: STAGING_SUPABASE_URL,
        serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
        adminEmail: 'superadmin@kryptrion.io',
      },
      STAGING_PROJECT_REF
    );
    assert(
      stagingOk.valid === true &&
        stagingOk.sanitizedConfig?.mode === 'staging' &&
        stagingOk.sanitizedConfig?.projectRef === STAGING_PROJECT_REF,
      `Bootstrap CLI accepts staging config only with exact ref "${STAGING_PROJECT_REF}"`
    );

    const hostInsteadOfRef = validateBootstrapConfig(
      {
        kryprionEnv: 'staging',
        supabaseUrl: STAGING_SUPABASE_URL,
        serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
        adminEmail: 'superadmin@kryptrion.io',
      },
      `${STAGING_PROJECT_REF}.supabase.co`
    );
    assert(
      hostInsteadOfRef.valid === false &&
        Boolean(hostInsteadOfRef.error?.includes('Staging project confirmation mismatch')),
      `Bootstrap CLI requires exact staging project ref "${STAGING_PROJECT_REF}" (rejects full host in staging)`
    );

    const wrongRef = validateBootstrapConfig(
      {
        kryprionEnv: 'staging',
        supabaseUrl: STAGING_SUPABASE_URL,
        serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
        adminEmail: 'superadmin@kryptrion.io',
      },
      'prodprojectref'
    );
    assert(
      wrongRef.valid === false,
      'Bootstrap CLI rejects wrong project confirmation in staging mode'
    );

    const prodUrlInStaging = validateBootstrapConfig(
      {
        kryprionEnv: 'staging',
        supabaseUrl: 'https://prodprojectref.supabase.co',
        serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
        adminEmail: 'superadmin@kryptrion.io',
      },
      STAGING_PROJECT_REF
    );
    assert(
      prodUrlInStaging.valid === false &&
        Boolean(prodUrlInStaging.error?.includes('Production/staging URL mismatch')),
      'Bootstrap CLI rejects production Supabase URL when KRYPTRION_ENV=staging'
    );

    const parityMismatchCli = validateBootstrapConfig(
      {
        kryprionEnv: 'staging',
        supabaseUrl: STAGING_SUPABASE_URL,
        viteSupabaseUrl: 'https://prodprojectref.supabase.co',
        serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
        adminEmail: 'superadmin@kryptrion.io',
      },
      STAGING_PROJECT_REF
    );
    assert(
      parityMismatchCli.valid === false &&
        Boolean(parityMismatchCli.error?.includes('Production/staging URL mismatch')),
      'Bootstrap CLI rejects SUPABASE_URL vs VITE_SUPABASE_URL mismatch'
    );

    const resolvedCli = resolveBootstrapConfig(undefined, {
      KRYPTRION_ENV: 'staging',
      SUPABASE_URL: STAGING_SUPABASE_URL,
      VITE_SUPABASE_URL: 'https://prodprojectref.supabase.co',
      SUPABASE_SERVICE_ROLE_KEY: 'sb_secret_staging_key_length_over_20_chars',
      INITIAL_SUPER_ADMIN_EMAIL: 'superadmin@kryptrion.io',
      CONFIRM_SUPABASE_PROJECT: STAGING_PROJECT_REF,
    });
    assert(
      validateBootstrapConfig(resolvedCli).valid === false,
      'resolveBootstrapConfig preserves VITE_SUPABASE_URL so parity mismatch is detected from env'
    );

    const bootstrapNormalizedOk = validateBootstrapConfig(
      {
        kryprionEnv: 'staging',
        supabaseUrl: `${STAGING_SUPABASE_URL}///`,
        viteSupabaseUrl: `HTTPS://JEOTPWUGWXRPGNPNNLQJ.SUPABASE.CO:443/`,
        serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
        adminEmail: 'superadmin@kryptrion.io',
      },
      STAGING_PROJECT_REF
    );
    assert(
      bootstrapNormalizedOk.valid === true &&
        bootstrapNormalizedOk.sanitizedConfig?.supabaseHost === `${STAGING_PROJECT_REF}.supabase.co`,
      'Bootstrap CLI accepts valid normalized staging URLs (trailing slashes, uppercase host/scheme, default :443)'
    );

    const bootstrapMissingUrl = validateBootstrapConfig(
      {
        kryprionEnv: 'staging',
        supabaseUrl: '',
        serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
        adminEmail: 'superadmin@kryptrion.io',
      },
      STAGING_PROJECT_REF
    );
    assert(
      bootstrapMissingUrl.valid === false,
      'Bootstrap CLI rejects missing SUPABASE_URL when VITE_SUPABASE_URL is absent in staging mode'
    );

    const bootstrapBypassVariants = [
      `http://${STAGING_PROJECT_REF}.supabase.co`,
      `${STAGING_SUPABASE_URL}:8443`,
      `${STAGING_SUPABASE_URL}/rest/v1`,
      `https://user:pass@${STAGING_PROJECT_REF}.supabase.co`,
      `${STAGING_SUPABASE_URL}?foo=bar`,
      `${STAGING_SUPABASE_URL}#frag`,
    ];
    let allBootstrapBypassesRejected = true;
    for (const bypassUrl of bootstrapBypassVariants) {
      const withoutVite = validateBootstrapConfig(
        {
          kryprionEnv: 'staging',
          supabaseUrl: bypassUrl,
          serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
          adminEmail: 'superadmin@kryptrion.io',
        },
        STAGING_PROJECT_REF
      );
      const withVite = validateBootstrapConfig(
        {
          kryprionEnv: 'staging',
          supabaseUrl: bypassUrl,
          viteSupabaseUrl: bypassUrl,
          serviceRoleKey: 'sb_secret_staging_key_length_over_20_chars',
          adminEmail: 'superadmin@kryptrion.io',
        },
        STAGING_PROJECT_REF
      );
      if (withoutVite.valid || withVite.valid) {
        allBootstrapBypassesRejected = false;
      }
    }
    assert(
      allBootstrapBypassesRejected,
      'Bootstrap CLI rejects HTTP, non-default ports, paths, credentials, queries, and fragments with or without VITE_SUPABASE_URL'
    );

    // runBootstrap fails cleanly BEFORE calling createClient() when URL configuration is invalid/non-staging/missing
    const prevBootstrapTestEnv = { ...process.env };
    try {
      delete process.env.SUPABASE_URL;
      delete process.env.VITE_SUPABASE_URL;
      const runInvalidRes = await runBootstrap(
        {
          kryprionEnv: 'staging',
          supabaseUrl: `http://${STAGING_PROJECT_REF}.supabase.co`,
          serviceRoleKey: 'sb_secret_run_bootstrap_sentinel_123456',
          adminEmail: 'superadmin@kryptrion.io',
        },
        STAGING_PROJECT_REF
      );
      const runMissingRes = await runBootstrap(
        {
          kryprionEnv: 'staging',
          supabaseUrl: '',
          serviceRoleKey: 'sb_secret_run_bootstrap_sentinel_123456',
          adminEmail: 'superadmin@kryptrion.io',
        },
        STAGING_PROJECT_REF
      );
      const runWrongProjectRes = await runBootstrap(
        {
          kryprionEnv: 'staging',
          supabaseUrl: 'https://prodprojectref.supabase.co',
          serviceRoleKey: 'sb_secret_run_bootstrap_sentinel_123456',
          adminEmail: 'superadmin@kryptrion.io',
        },
        STAGING_PROJECT_REF
      );
      assert(
        runInvalidRes.success === false &&
          runMissingRes.success === false &&
          runWrongProjectRes.success === false &&
          !runInvalidRes.error?.includes('sb_secret_') &&
          !runWrongProjectRes.error?.includes('sb_secret_'),
        'runBootstrap() fails closed before createClient() on invalid/missing/non-staging URLs and redacts secrets'
      );
    } finally {
      for (const k of Object.keys(process.env)) {
        if (!(k in prevBootstrapTestEnv)) delete process.env[k];
      }
      Object.assign(process.env, prevBootstrapTestEnv);
    }

    const redacted = sanitizeErrorMessage(
      'Failed with sb_secret_staging_secret_value_123456 and AIzaSyDummyGeminiKeyValue1234567890',
      'sb_secret_staging_secret_value_123456'
    );
    assert(
      !redacted.includes('sb_secret_') && !redacted.includes('AIzaSy'),
      'sanitizeErrorMessage redacts sb_secret and Gemini-style keys'
    );
  }

  // =========================================================================
  // Group 7: package.json, .gitignore & .env.staging.example Checks
  // =========================================================================
  console.log('\n-- Group 7: package.json, .gitignore & Template Checks --');
  {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8')) as {
      scripts: Record<string, string>;
    };
    assert(
      pkg.scripts.dev === 'tsx server.ts' &&
        pkg.scripts.build === 'vite build' &&
        pkg.scripts.start === 'node server.ts' &&
        pkg.scripts.preview === 'vite preview' &&
        pkg.scripts['bootstrap:admin'] === 'tsx scripts/bootstrapAdmin.ts',
      'Default dev script runs standard tsx server.ts (Production default) while production/default package.json scripts remain intact'
    );
    assert(
      pkg.scripts['dev:staging'] === 'KRYPTRION_ENV=staging tsx server.ts' &&
        pkg.scripts['build:staging'] ===
          'KRYPTRION_ENV=staging NODE_ENV=production vite build --mode staging' &&
        pkg.scripts['start:staging'] ===
          'KRYPTRION_ENV=staging NODE_ENV=production node server.ts' &&
        pkg.scripts['preview:staging'] === 'KRYPTRION_ENV=staging vite preview --mode staging' &&
        pkg.scripts['bootstrap:admin:staging'] ===
          'KRYPTRION_ENV=staging tsx scripts/bootstrapAdmin.ts',
      'Explicit staging scripts configured cleanly in package.json'
    );

    const gitignore = fs.readFileSync(path.join(ROOT_DIR, '.gitignore'), 'utf8');
    assert(
      gitignore.includes('dist-staging/') &&
        gitignore.includes('.env*') &&
        gitignore.includes('!.env.staging.example') &&
        !gitignore.includes('!.env.staging\n'),
      '.gitignore ignores real .env.staging* files and dist-staging/ while permitting .env.staging.example'
    );

    const stagingExample = fs.readFileSync(path.join(ROOT_DIR, '.env.staging.example'), 'utf8');
    assert(
      stagingExample.includes(`VITE_SUPABASE_URL="${STAGING_SUPABASE_URL}"`) &&
        stagingExample.includes('your-anon-public-key') &&
        !/^SUPABASE_SERVICE_ROLE_KEY=/m.test(stagingExample) &&
        !/^GEMINI_API_KEY=/m.test(stagingExample),
      '.env.staging.example uses placeholder keys and declares zero server-only secrets'
    );
  }

  console.log(`\n=== COMPLETED: ${passed} of ${passed + failed} STAGING ENVIRONMENT TESTS PASSED ===\n`);
  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Fatal error in stagingEnvironmentTest:', err);
  process.exit(1);
});
