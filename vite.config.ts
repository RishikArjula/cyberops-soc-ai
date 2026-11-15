import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import { defineConfig } from 'vite';
import {
  loadViteStagingClientEnv,
  resolveKryprionEnvironment,
  STAGING_OUT_DIR,
} from './src/server/env/environmentLoader.ts';

export default defineConfig(({ mode }) => {
  const explicitEnvMode = resolveKryprionEnvironment(process.env);
  if (explicitEnvMode === 'staging' && mode !== 'staging') {
    throw new Error(
      `[KRYPTRION Vite Error] KRYPTRION_ENV=staging requires Vite staging mode (--mode staging), but received mode "${mode}".`
    );
  }

  const isStaging = mode === 'staging';

  if (isStaging) {
    // Load strictly public VITE_* keys from .env.staging / .env.staging.local
    // (externally injected process.env wins). Rejects forbidden server secrets
    // and never reads .env, .env.local, or .env.staging.server.
    const stagingClientVars = loadViteStagingClientEnv({
      rootDir: import.meta.dirname,
      env: process.env,
    });

    for (const [key, value] of Object.entries(stagingClientVars)) {
      if (process.env[key] === undefined) {
        process.env[key] = value;
      }
    }
  }

  return {
    plugins: [react(), tailwindcss()],
    ...(isStaging
      ? {
          envDir: false as const,
          envPrefix: 'VITE_',
          build: {
            outDir: STAGING_OUT_DIR,
            emptyOutDir: true,
          },
        }
      : {}),
    resolve: {
      alias: {
        '@': path.resolve(import.meta.dirname, '.'),
      },
    },
    server: {
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
