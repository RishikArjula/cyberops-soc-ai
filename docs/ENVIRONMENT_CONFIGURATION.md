# KRYPTRION — Environment Configuration Specification

This document describes the implemented environment-variable architecture, explicit staging isolation, URL parity validation, and fail-closed security guarantees for **KRYPTRION** across the Vite browser client, Node.js/Express backend services (`server.ts`), and the Super Admin bootstrap CLI (`scripts/bootstrapAdmin.ts`).

> **Environment Default Notice:** Production (`onmwasyzmijazlgpzot`, `https://onmwasyzmijazlgpzot.supabase.co`) is the default environment for normal Google AI Studio Dev Preview (`npm run dev` -> `tsx server.ts`) and standard builds (`npm run build` / `npm start`). The completed `KRYPTRION-STAGING` (`jeotpwugwxrpgnpnnlqj`) validation environment has been retired from default development startup while its explicit `KRYPTRION_ENV=staging` scripts and safety guardrails remain intact as an optional fallback. Production has not been modified.

---

## 1. Public Browser vs. Privileged Server-Only Variables

KRYPTRION enforces strict separation between public client variables bundled by Vite (`VITE_*`) and confidential server-only runtime configuration (`process.env`):

| Scope | Variable Name | Required | Purpose & Exposure Boundary |
|---|---|---|---|
| **Environment Selector** | `KRYPTRION_ENV` | Optional | Explicit environment selector (`staging` for staging mode; unset, empty, `default`, or `production` for default mode). Any unrecognized value fails closed. |
| **Browser (Public)** | `VITE_SUPABASE_URL` | Live mode | Public Supabase project HTTPS endpoint bundled into frontend assets (`src/lib/supabaseClient.ts`). |
| **Browser (Public)** | `VITE_SUPABASE_ANON_KEY` | Live mode* | Legacy public client key (`eyJ...`). Takes precedence over `VITE_SUPABASE_PUBLISHABLE_KEY` if both are set. |
| **Browser (Public)** | `VITE_SUPABASE_PUBLISHABLE_KEY` | Live mode* | Modern Supabase public client key (`sb_publishable_...`), used as fallback when `VITE_SUPABASE_ANON_KEY` is unset/empty. |
| **Browser (Public)** | `VITE_APP_URL` | Optional | Optional canonical origin used for auth redirect URL construction (`src/context/AuthContext.tsx`). |
| **Server-Only** | `SUPABASE_URL` | Optional override (Required in staging if `VITE_SUPABASE_URL` unset) | Primary backend Supabase project endpoint for server modules (`copilotAuth.ts`, `accountActivityService.ts`, `bootstrapAdmin.ts`, `environmentLoader.ts`). |
| **Server-Only (Secret)** | `SUPABASE_SERVICE_ROLE_KEY` | Account Activity & Bootstrap | Privileged administrative key bypassing RLS. **NEVER** prefix with `VITE_` or import into client `src/` code. |
| **Server-Only** | `SUPABASE_ANON_KEY` / `SUPABASE_PUBLISHABLE_KEY` | Optional fallback | Server-side fallback public keys checked by `accountActivityService.ts` and `copilotAuth.ts` when `VITE_*` client keys are absent. |
| **Server-Only (Secret)** | `GEMINI_API_KEY` | AI Copilot (Operational) | Server-side Google Gemini API key consumed exclusively by `src/server/ai/geminiClient.ts`. |
| **Server-Only** | `COPILOT_MODEL` | Optional | Optional Gemini model override (defaults to `gemini-3.1-flash-lite`). |
| **Server-Only** | `RAG_API_BASE_URL` | AI Copilot (General RAG) | Server-side base URL for the separate Render Python RAG service (`POST ${RAG_API_BASE_URL}/api/v1/chat`, consumed exclusively by `src/server/ai/ragClient.ts`). Must use HTTPS in production; rejects placeholders, credentials, query/hash parts, and private/loopback hosts in production. **NEVER** prefix with `VITE_`. |
| **Server-Only** | `INITIAL_SUPER_ADMIN_EMAIL` | Bootstrap CLI | Registered administrator email required by `scripts/bootstrapAdmin.ts`. |
| **Server-Only** | `CONFIRM_SUPABASE_PROJECT` | Optional (CLI / Staging Parity) | Optional project confirmation host/ref for `scripts/bootstrapAdmin.ts`; when set in staging mode, must match `jeotpwugwxrpgnpnnlqj`. |
| **Server-Only** | `PORT`, `APP_URL`, `NODE_ENV` | Runtime | Express HTTP port binding (`3000` dev, `8080` prod default), hosting URL, and Express mode (`development` / `production`). |

\* In live Supabase mode, at least one public key (`VITE_SUPABASE_ANON_KEY` or `VITE_SUPABASE_PUBLISHABLE_KEY`) is required for browser clients. Public client keys are safe in browser bundles **only** because PostgreSQL Row-Level Security (RLS) is enforced on all tables.

---

## 2. Explicit Environment Selection (`KRYPTRION_ENV`)

Environment selection is implemented in `src/server/env/environmentLoader.ts` (`resolveKryprionEnvironment()`):

- **Default Mode (`default`, Production Dev Preview Default):** Selected when `KRYPTRION_ENV` is unset, empty, `default`, or `production`. `npm run dev` runs `tsx server.ts` in this mode, connecting to the Production Supabase project (`onmwasyzmijazlgpzot`) configured via AI Studio Secrets / `process.env` / `.env` while ignoring `.env.staging*`.
- **Optional Staging Mode (`KRYPTRION_ENV=staging`):** Selected **only** when `KRYPTRION_ENV` is explicitly set to `staging` (e.g., via `npm run dev:staging` or `npm run build:staging`). KRYPTRION **never** infers staging from `NODE_ENV`, hostname, or URL.
- **Fail-Closed Unknown Values:** Any other `KRYPTRION_ENV` value throws `[KRYPTRION Env Error] Invalid KRYPTRION_ENV value ...` immediately at startup or CLI invocation.

---

## 3. Environment File Precedence & Isolation

### 3.1 Default Mode (`KRYPTRION_ENV` unset)
- **Express Server (`server.ts` -> `loadKryprionEnvironmentFiles`):**
  1. Externally injected `process.env` (highest priority; never overwritten).
  2. `.env`
- **Bootstrap CLI (`scripts/bootstrapAdmin.ts` -> `loadBootstrapEnvironment`):**
  1. Externally injected `process.env`
  2. `.env.bootstrap`
  3. `.env`
- **Unconfigured Fallback Behavior:** When Supabase variables are absent or placeholders in default mode:
  - Development builds (`import.meta.env.DEV` and not `PROD`) run in `development_demo` mode with local in-memory repositories.
  - Production builds (`import.meta.env.PROD`) enter `production_fail_closed` mode and reject database/repository access.
- `.env.staging`, `.env.staging.local`, and `.env.staging.server` are **completely ignored** in default mode.

### 3.2 Staging Mode (`KRYPTRION_ENV=staging`)
Both `server.ts` and `scripts/bootstrapAdmin.ts` load staging environment files in strict precedence order (existing keys are never overwritten by lower-precedence files):

1. **Externally injected `process.env`** (highest priority)
2. **`.env.staging.local`** (optional local developer staging overrides; gitignored)
3. **`.env.staging.server`** (confidential server-only staging secrets; gitignored)
4. **`.env.staging`** (public `VITE_*` frontend staging variables only; gitignored)

**Strict Isolation Invariant:** When `KRYPTRION_ENV=staging` is active, KRYPTRION **never** loads or falls back to `.env`, `.env.local`, or `.env.bootstrap`.

### 3.3 Vite Staging Client Isolation (`vite.config.ts`)
When building or serving the frontend in staging mode (`--mode staging` or Vite dev middleware started by `server.ts` in staging mode):

- **Mode Consistency Guard:** If `KRYPTRION_ENV=staging` is set and Vite receives a `mode` other than `'staging'`, `vite.config.ts` throws `[KRYPTRION Vite Error]` immediately.
- **Automatic File Loading Disabled (`envDir: false`):** Vite's default `.env` / `.env.local` / `.env.production` scanning is disabled (`envDir: false`, `envPrefix: 'VITE_'`).
- **Explicit Public Extraction (`loadViteStagingClientEnv()`):** Reads only `process.env` -> `.env.staging.local` -> `.env.staging` and injects **only** `VITE_*` variables into the Vite client environment. It never reads `.env`, `.env.local`, `.env.bootstrap`, or `.env.staging.server`.
- **Artifact Separation:** Default builds (`npm run build`) emit static assets to `dist/`, whereas staging builds (`npm run build:staging`) emit assets to `dist-staging/` (`STAGING_OUT_DIR`). In production/staging runtime (`NODE_ENV=production`), `server.ts` serves `dist/` for default mode and `dist-staging/` for staging mode.

---

## 4. Forbidden Secret Patterns & Public File Protection

Before any staging environment values are applied, `src/server/env/environmentLoader.ts` validates public and client-exposed variable names:

- **Public `.env.staging` Guard (`assertNoForbiddenPublicEnvKeys`):** Rejects any server-only or sensitive key in `.env.staging` (whether `VITE_*`-prefixed or not).
- **Client `VITE_*` Guard (`assertNoForbiddenViteKeys`):** Rejects any sensitive `VITE_*` variable in `.env.staging.local` and `process.env` before Vite client configuration or server startup proceeds.
- **Explicitly Forbidden Keys (`FORBIDDEN_PUBLIC_ENV_KEYS` / `FORBIDDEN_VITE_CLIENT_KEYS`):**
  - `SUPABASE_SERVICE_ROLE_KEY`, `VITE_SUPABASE_SERVICE_ROLE_KEY`, `VITE_SERVICE_ROLE_KEY`
  - `GEMINI_API_KEY`, `VITE_GEMINI_API_KEY`
  - `DATABASE_URL`, `VITE_DATABASE_URL`
  - `SUPABASE_DB_URL`, `VITE_SUPABASE_DB_URL`
  - `SUPABASE_DB_PASSWORD`, `VITE_SUPABASE_DB_PASSWORD`
  - `SUPABASE_SECRET_KEY`, `VITE_SUPABASE_SECRET_KEY`
  - `SUPABASE_ACCESS_TOKEN`
  - `INITIAL_SUPER_ADMIN_EMAIL`
- **Pattern-Based Guards (`isForbiddenPublicEnvKey`):** Case-insensitively blocks any variable name containing:
  - `SERVICE_ROLE`, `PRIVATE_KEY`, `SECRET`, `PASSWORD`, `DATABASE_URL`, `DB_URL`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`
  - `SUPABASE` combined with `ADMIN_KEY`, `PRIVILEGED`, or `ACCESS_TOKEN`
- **Safe Public Keys Allowed:** Legitimate client keys (`VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, `VITE_SUPABASE_PUBLISHABLE_KEY`, `VITE_APP_URL`) remain permitted.
- **Non-Disclosure Guarantee:** Security errors report only the offending variable **name** and file/source label—never the secret value.

---

## 5. Frontend vs. Backend Resolution Behavior

### 5.1 Frontend Browser Client (`src/lib/supabaseClient.ts`)
- Reads **only** `VITE_SUPABASE_URL` and public client keys (`resolveSupabaseKeyForUrl(supabaseUrl, VITE_SUPABASE_ANON_KEY, VITE_SUPABASE_PUBLISHABLE_KEY)`).
- Rejects any legacy JWT key whose decoded `ref` claim explicitly conflicts with the configured `*.supabase.co` URL project reference so a stale Staging JWT cannot silently shadow a matching Production key.
- Never accesses or imports `SUPABASE_SERVICE_ROLE_KEY`.

### 5.2 Backend Supabase URL Precedence (`Stage 1I-A`)
All backend Supabase consumers resolve the project URL consistently via `validateDefaultUrlParity()` (`src/server/env/environmentLoader.ts`), `resolveCopilotSupabaseUrl()` (`src/server/ai/copilotAuth.ts`), `resolveServerSupabaseUrl()` / `resolveServerSupabaseEnv()` (`src/server/activity/accountActivityService.ts`), and `resolveBootstrapConfig()` (`scripts/bootstrapAdmin.ts`):

1. **`SUPABASE_URL`** is evaluated **first** (primary backend project URL).
2. **`VITE_SUPABASE_URL`** is used **only as fallback** when `SUPABASE_URL` is unset or whitespace-empty.
3. When both are configured, they must normalize to the exact same project origin; otherwise, `server.ts` startup and backend services **fail closed** without exposing secrets.

### 5.3 Backend Key Resolution
- **AI Copilot Auth & Request-Scoped RAG (`src/server/ai/copilotAuth.ts`):** For JWT verification and `user_profiles` lookup (`createSupabaseTokenVerifier()`), uses trimmed, project-compatible `SUPABASE_SERVICE_ROLE_KEY` when present, or falls back to `resolveCopilotPublicClientKey()` (`VITE_SUPABASE_ANON_KEY` → `SUPABASE_ANON_KEY` → `VITE_SUPABASE_PUBLISHABLE_KEY` → `SUPABASE_PUBLISHABLE_KEY`, skipping any cross-project JWT key), scoping `user_profiles` queries to the caller's verified `Authorization: Bearer <token>` JWT under RLS. For Copilot RAG and operational repository queries (`createCopilotRequestScopedClient()`), KRYPTRION **strictly rejects `SUPABASE_SERVICE_ROLE_KEY`** and always binds the resolved project-compatible public client key with the caller's Bearer JWT so PostgreSQL executes under the caller's `authenticated` role and RLS policies.
- **Account Activity Service (`src/server/activity/accountActivityService.ts`):** Uses `SUPABASE_SERVICE_ROLE_KEY` exclusively for admin operations (`verifyToken`, `updatePasswordById`, `signOutJwt`, `insertActivityRow`), and strictly project-compatible public client keys (`VITE_SUPABASE_ANON_KEY || SUPABASE_ANON_KEY`, falling back to `VITE_SUPABASE_PUBLISHABLE_KEY || SUPABASE_PUBLISHABLE_KEY`) for password reauthentication and recovery JWT password updates.

---

## 6. URL Normalization, Staging Origin Validation & Parity

### 6.1 General Backend URL Normalization (`normalizeAndValidateSupabaseUrl`)
1. Strips leading and trailing whitespace; rejects empty values and `your-project-id` placeholders.
2. Parses using WHATWG `URL`; requires `http:` or `https:` protocol and a valid `hostname`.
3. Rejects embedded credentials (`username` or `password`), query strings (`?query`), and hash fragments (`#fragment`).
4. Lowercases scheme and hostname, strips explicit default ports (`:443` for `https:`, `:80` for `http:`) via `URL.origin`, and strips trailing `/` characters from the pathname (`${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`).

### 6.2 Exact Staging Origin & Parity Enforcement (`validateStagingUrlParity`)
- **Verified Staging Target:**
  - **Project Name:** `KRYPTRION-STAGING`
  - **Project Reference:** `jeotpwugwxrpgnpnnlqj`
  - **Region:** Mumbai (`ap-south-1`)
  - **Exact Accepted Normalized Origin:** `https://jeotpwugwxrpgnpnnlqj.supabase.co`
- In staging mode (`KRYPTRION_ENV=staging`), `validateStagingUrlParity()` verifies:
  1. Both `SUPABASE_URL` and `VITE_SUPABASE_URL` (if both are present) normalize to the exact same URL (parity mismatch fails closed).
  2. The resolved normalized URL equals **exact origin** `https://jeotpwugwxrpgnpnnlqj.supabase.co`.
  3. Any HTTP scheme downgrade (`http://`), non-default port (`:8443`), unexpected pathname (`/rest/v1`), embedded credentials (`user:pass@`), query string (`?foo=bar`), hash fragment (`#frag`), malformed URL, or production/other project host is **rejected**.
  4. Valid normalizable forms (e.g., trailing slashes `https://jeotpwugwxrpgnpnnlqj.supabase.co///`, uppercase host/scheme, explicit default `:443`) normalize cleanly to `https://jeotpwugwxrpgnpnnlqj.supabase.co`.
  5. If `CONFIRM_SUPABASE_PROJECT` is set in staging mode, it must equal `jeotpwugwxrpgnpnnlqj`.

---

## 7. Fail-Closed Behavior & Non-Disclosure Guarantees

- **Default Server Startup (`server.ts` -> `prepareServerEnvironment()`):**
  - Enforces `validateDefaultUrlParity(targetEnv)` for default/production development and production runtimes (`npm run dev`, `npm start`).
  - Allows offline development demo mode when neither `SUPABASE_URL` nor `VITE_SUPABASE_URL` is configured, and throws (`exit 1`) before serving routes if configured URLs are invalid or mismatch across origins.
- **Staging Server Startup (`server.ts` -> `prepareServerEnvironment()`):**
  - When `KRYPTRION_ENV=staging` is explicitly selected, enforces `validateStagingUrlParity(targetEnv, { requireConfigured: true })` for **both** staging development (`npm run dev:staging`) and staging production (`npm run start:staging`).
  - If staging URLs are missing, invalid, mismatched between `SUPABASE_URL` and `VITE_SUPABASE_URL`, or point to any origin other than `https://jeotpwugwxrpgnpnnlqj.supabase.co`, `server.ts` throws and terminates (`exit 1`) **before** serving API routes or mounting Vite middleware.
- **Bootstrap CLI (`scripts/bootstrapAdmin.ts`):**
  - Validates URL normalization, staging parity, exact `--confirm-project=jeotpwugwxrpgnpnnlqj` confirmation, service-role key presence/length, and admin email **before** calling `createClient()`.
- **API Endpoints (Runtime):**
  - **AI Copilot (`/api/copilot/*`):** Returns **HTTP 401** (`DEMO_MODE_AUTHENTICATION_UNAVAILABLE` / `UNAUTHENTICATED`) when Supabase auth config is missing, invalid, or conflicting.
  - **Account Activity (`/api/account-activity/*`):** Returns **HTTP 503** (`ACTIVITY_SERVICE_UNCONFIGURED`) when service-role or URL configuration is missing, invalid, or conflicting.
- **Zero Secret Disclosure:** Error messages and diagnostics report structural reasons (`missing`, `invalid`, `conflict`, `parity_mismatch`, `project_mismatch`) and boolean flags without echoing secret keys, tokens, passwords, or raw credentialed URLs.

---

## 8. Staging Commands & Shell Compatibility

All staging scripts are defined in `package.json`:

| Command | Underlying Script | Purpose |
|---|---|---|
| `npm run dev:staging` | `KRYPTRION_ENV=staging tsx server.ts` | Optional fallback: starts Express + Vite middleware (`mode: 'staging'`, `envDir: false`). Fails closed if staging URLs are missing/invalid. |
| `npm run build:staging` | `KRYPTRION_ENV=staging NODE_ENV=production vite build --mode staging` | Optional fallback: builds isolated staging client bundle into `dist-staging/`. |
| `npm run start:staging` | `KRYPTRION_ENV=staging NODE_ENV=production node server.ts` | Optional fallback: starts production Node/Express runtime serving `dist-staging/` with staging parity enforcement. |
| `npm run preview:staging` | `KRYPTRION_ENV=staging vite preview --mode staging` | Optional fallback: previews the compiled staging bundle locally. |
| `npm run clean:staging` | `rm -rf dist-staging` | Removes the `dist-staging/` build output directory without touching `dist/`. |
| `npm run test:staging` | `tsx src/test/stagingEnvironmentTest.ts` | Executes the automated default-mode parity, cross-project key, and staging isolation verification suite. |
| `npm run bootstrap:admin:staging -- --confirm-project=jeotpwugwxrpgnpnnlqj` | `KRYPTRION_ENV=staging tsx scripts/bootstrapAdmin.ts` | Runs the Super Admin bootstrap CLI locked to staging project `jeotpwugwxrpgnpnnlqj`. |

> **POSIX Shell Requirement:** The staging scripts in `package.json` use POSIX inline environment variable syntax (`KRYPTRION_ENV=staging ...`, `NODE_ENV=production ...`) designed for Linux, macOS, Google AI Studio, and Cloud Run environments. **Windows CMD (`cmd.exe`) and PowerShell are not supported** for running these npm staging scripts directly (use WSL2 or a POSIX shell on Windows).

---

## 9. Staging Template Usage (`.env.staging.example`)

1. **Public Frontend Configuration (`.env.staging`):**
   Copy `.env.staging.example` to `.env.staging` and populate **only** public `VITE_*` variables:
   ```ini
   VITE_SUPABASE_URL="https://jeotpwugwxrpgnpnnlqj.supabase.co"
   VITE_SUPABASE_ANON_KEY="your-staging-anon-public-key"
   # Or modern publishable key format:
   # VITE_SUPABASE_PUBLISHABLE_KEY="sb_publishable_your-staging-publishable-key"
   ```
2. **Confidential Server-Only Configuration (`.env.staging.server` or Host Runtime Environment):**
   Place privileged staging credentials in `.env.staging.server` (never in `.env.staging`):
   ```ini
   SUPABASE_URL="https://jeotpwugwxrpgnpnnlqj.supabase.co"
   SUPABASE_SERVICE_ROLE_KEY="your-staging-service-role-secret-key"
   GEMINI_API_KEY="your-staging-gemini-api-key"
   INITIAL_SUPER_ADMIN_EMAIL="admin@yourdomain.com"
   COPILOT_MODEL="gemini-3.1-flash-lite"
   # Optional server-only external Render RAG service URL:
   # RAG_API_BASE_URL="https://your-staging-rag-service.onrender.com"
   ```
3. **Version Control Hygiene:** `.gitignore` ignores all `.env*` files (`.env`, `.env.bootstrap`, `.env.staging`, `.env.staging.local`, `.env.staging.server`), `public/assets/aistudio/`, and `dist-staging/`, allowing only `.env.example` and `.env.staging.example` to be committed.
