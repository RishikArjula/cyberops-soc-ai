# KRYPTRION — Environment Configuration Specification

This document describes the **currently implemented** environment-variable architecture for KRYPTRION across the Vite browser client, Node.js/Express backend services, and the Super Admin bootstrap CLI.

> **Staging Status Notice:** Dedicated staging environment selection (`Stage 1I-B`) is **not implemented yet**. Creating a `.env.staging` file alone is **not** currently supported by the Express server (`server.ts`), Vite middleware, or bootstrap CLI (`scripts/bootstrapAdmin.ts`).

---

## 1. Public Browser vs. Privileged Server-Only Variables

KRYPTRION enforces strict separation between public client variables bundled by Vite (`VITE_*`) and confidential server-only runtime configuration (`process.env`):

| Scope | Variable Name | Required | Purpose & Exposure Boundary |
|---|---|---|---|
| **Browser (Public)** | `VITE_SUPABASE_URL` | Live mode | Public Supabase project HTTPS endpoint bundled into frontend assets (`src/lib/supabaseClient.ts`). |
| **Browser (Public)** | `VITE_SUPABASE_ANON_KEY` | Live mode* | Legacy public client key (`eyJ...`). Takes precedence over `VITE_SUPABASE_PUBLISHABLE_KEY` if both are set. |
| **Browser (Public)** | `VITE_SUPABASE_PUBLISHABLE_KEY` | Live mode* | Modern Supabase public client key (`sb_publishable_...`), used as fallback when `VITE_SUPABASE_ANON_KEY` is unset/empty. |
| **Browser (Public)** | `VITE_APP_URL` | Optional | Optional canonical origin used for auth redirect URL construction (`src/context/AuthContext.tsx`). |
| **Server-Only** | `SUPABASE_URL` | Optional override | Primary backend Supabase project endpoint for server modules (`copilotAuth.ts`, `accountActivityService.ts`, `bootstrapAdmin.ts`). |
| **Server-Only (Secret)** | `SUPABASE_SERVICE_ROLE_KEY` | Account Activity & Bootstrap | Privileged administrative key bypassing RLS. **NEVER** prefix with `VITE_` or import into client `src/` code. |
| **Server-Only** | `SUPABASE_ANON_KEY` / `SUPABASE_PUBLISHABLE_KEY` | Optional fallback | Server-side fallback public keys checked by `accountActivityService.ts` when `VITE_*` client keys are absent. |
| **Server-Only (Secret)** | `GEMINI_API_KEY` | AI Copilot | Server-side Google Gemini API key consumed exclusively by `src/server/ai/geminiClient.ts`. |
| **Server-Only** | `COPILOT_MODEL` | Optional | Optional Gemini model override (defaults to `gemini-3.1-flash-lite`). |
| **Server-Only** | `INITIAL_SUPER_ADMIN_EMAIL` | Bootstrap CLI | Registered administrator email required by `scripts/bootstrapAdmin.ts`. |
| **Server-Only** | `CONFIRM_SUPABASE_PROJECT` | Optional (CLI) | Optional non-interactive project confirmation host/ref for `scripts/bootstrapAdmin.ts`. |
| **Server-Only** | `PORT`, `APP_URL`, `NODE_ENV` | Runtime | Express HTTP port binding (`3000` dev, `8080` prod default), hosting URL, and Express mode (`development` / `production`). |

\* In live Supabase mode, at least one public key (`VITE_SUPABASE_ANON_KEY` or `VITE_SUPABASE_PUBLISHABLE_KEY`) is required for browser clients. Public client keys are safe in browser bundles **only** because PostgreSQL Row-Level Security (RLS) is enforced on all tables.

---

## 2. Frontend vs. Backend Resolution Behavior

### 2.1 Frontend Browser Client (`src/lib/supabaseClient.ts`)
- Reads **only** `VITE_SUPABASE_URL` and public client keys (`resolveSupabaseKey(VITE_SUPABASE_ANON_KEY, VITE_SUPABASE_PUBLISHABLE_KEY)`).
- Never accesses or imports `SUPABASE_SERVICE_ROLE_KEY`.
- **Unconfigured / placeholder handling:**
  - Development builds (`import.meta.env.DEV` and not `PROD`): enters `development_demo` mode using local in-memory repositories.
  - Production builds (`import.meta.env.PROD`): enters `production_fail_closed` mode and throws a security error on client/repository access (`getSupabaseClient()`, `src/repositories/index.ts`).

### 2.2 Backend Supabase URL Precedence (Unified — Stage 1I-A)
All backend Supabase consumers resolve the project URL identically via `resolveCopilotSupabaseUrl()` (`src/server/ai/copilotAuth.ts`), `resolveServerSupabaseUrl()` / `resolveServerSupabaseEnv()` (`src/server/activity/accountActivityService.ts`), and `resolveBootstrapConfig()` (`scripts/bootstrapAdmin.ts`):

1. **`SUPABASE_URL`** is evaluated **first** (primary backend project URL).
2. **`VITE_SUPABASE_URL`** is used **only as fallback** when `SUPABASE_URL` is unset or whitespace-empty.
3. When both are configured, they must normalize to the exact same project URL; otherwise, backend configuration **fails closed** (see Section 4).

### 2.3 Backend Key Resolution (Preserved Behavior)
- **AI Copilot Auth (`src/server/ai/copilotAuth.ts`):**
  - Accepts `SUPABASE_SERVICE_ROLE_KEY` when present, or falls back to `VITE_SUPABASE_ANON_KEY || VITE_SUPABASE_PUBLISHABLE_KEY` (scoping `user_profiles` queries to the caller's verified `Authorization: Bearer <token>` JWT under RLS).
- **Account Activity Service (`src/server/activity/accountActivityService.ts`):**
  - Uses `SUPABASE_SERVICE_ROLE_KEY` exclusively for server admin client operations (`verifyToken`, `updatePasswordById`, `signOutJwt`, `insertActivityRow`).
  - Uses strictly public client keys (`resolveSupabaseKey(VITE_SUPABASE_ANON_KEY || SUPABASE_ANON_KEY, VITE_SUPABASE_PUBLISHABLE_KEY || SUPABASE_PUBLISHABLE_KEY)`) for `reauthWithPassword` and user-scoped `updatePasswordWithRecoveryJwt` calls—never falling back to `SUPABASE_SERVICE_ROLE_KEY`.

---

## 3. URL Normalization & Validation Rules

Both `src/server/ai/copilotAuth.ts` and `src/server/activity/accountActivityService.ts` validate and normalize each configured URL through identical logic (`normalizeAndValidateSupabaseUrl`) before use or comparison:

1. **Whitespace trimming:** Leading and trailing whitespace is stripped before parsing.
2. **Scheme & host normalization:** Parsed with standard WHATWG `URL`; protocol must be `http:` or `https:`, and hostname is normalized to lowercase.
3. **Default-port normalization:** Explicit default ports (`:443` for `https:`, `:80` for `http:`) are stripped via `URL.origin`, while non-default ports (e.g., `http://127.0.0.1:54321`) are preserved.
4. **Trailing-slash removal:** Trailing `/` characters on the pathname are stripped (`${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`).

For example, `  https://ABC-Project.supabase.co:443///  ` normalizes to `https://abc-project.supabase.co`.

---

## 4. Rejected Configurations & Conflict Detection

Backend URL resolution rejects and refuses to instantiate a Supabase client for any of the following inputs:

- **Missing URL:** Neither `SUPABASE_URL` nor `VITE_SUPABASE_URL` is configured (or both are whitespace-only).
- **Placeholder URL:** Contains `your-project-id` (case-insensitive) or placeholder client keys (`your-anon-public-key`, `your-publishable-key`).
- **Invalid URL format:** Fails WHATWG `URL` parsing or lacks a hostname.
- **Non-HTTP(S) protocol:** Any scheme other than `http:` or `https:` (e.g., `ftp://`).
- **Embedded credentials:** Any URL containing `username` or `password` (`https://user:pass@host`).
- **Query strings or hash fragments:** Any URL containing `?query` or `#fragment`.
- **Invalid secondary URL:** If both `SUPABASE_URL` and `VITE_SUPABASE_URL` are non-empty and either one fails validation, the configuration is rejected as `invalid`.
- **Conflicting project URLs:** If both `SUPABASE_URL` and `VITE_SUPABASE_URL` are configured and their normalized URLs differ (different hostnames, non-default ports, protocols, or paths), resolution returns `reason: 'conflict'` and **never** silently selects either project.

---

## 5. Fail-Closed Behavior & Non-Disclosure Guarantees

- **AI Copilot (`POST /api/copilot/chat`, `GET /api/copilot/status`):**
  - `isSupabaseAuthConfigured()` returns `false` and `createSupabaseTokenVerifier()` returns `async () => null` when URL or key configuration is missing, invalid, or conflicting.
  - `authenticateCopilotRequest()` rejects requests with **HTTP 401** (`DEMO_MODE_AUTHENTICATION_UNAVAILABLE`).
- **Account Activity (`/api/account-activity/*`):**
  - `isServiceRoleConfigured()` returns `false` and service endpoints fail closed with **HTTP 503** (`ACTIVITY_SERVICE_UNCONFIGURED`, or `503` for unconfigured/conflicting password reauth and recovery flows).
  - `verifyToken()` skips verification and returns `null`.
- **Zero secret exposure in errors and logs:**
  - Returned error strings identify only fixed structural causes (e.g., `Configured SUPABASE_URL is invalid.` or `Conflicting Supabase URLs: SUPABASE_URL and VITE_SUPABASE_URL point to different Supabase project hosts.`) without echoing secret keys, tokens, embedded passwords, or raw URLs.
  - Server warning diagnostics log only boolean flags (`hasSupabaseUrl`, `hasServiceRoleKey`) and `urlReason` (`missing`, `invalid`, `conflict`).

---

## 6. Current `.env` Loading Limitations (Staging Not Implemented)

Currently, environment file loading operates as follows:

- **Express Server (`server.ts`):** Calls bare `dotenv.config()` once at startup, loading only `.env` alongside existing `process.env` variables. Vite dev middleware is started without a custom `--mode`.
- **Bootstrap CLI (`scripts/bootstrapAdmin.ts`):** Loads `.env.bootstrap` first and `.env` second (with exported `process.env` taking highest priority).
- **Why `.env.staging` alone is not supported:**
  - `vite build --mode staging` would only bundle client `VITE_*` values from `.env.staging`, whereas `server.ts` and `scripts/bootstrapAdmin.ts` ignore `.env.staging` completely and read `.env` / `process.env`.
  - No staging npm scripts or build/runtime environment selectors exist in `package.json` or `server.ts`.
  - Until Stage 1I-B is implemented, separate environments must inject distinct `process.env` values externally (e.g., per-environment host secret configuration) rather than relying on `.env.staging`.

---

## 7. Safe Non-Secret Example Configuration

Replace all placeholder values with target project settings in a gitignored `.env` file (or runtime secret manager):

```ini
# Server runtime
PORT=3000
APP_URL="http://localhost:3000"

# Public browser Supabase configuration (Vite-exposed; safe only with PostgreSQL RLS)
VITE_SUPABASE_URL="https://your-project-id.supabase.co"
VITE_SUPABASE_ANON_KEY="your-anon-public-key"
# Or modern publishable key format:
# VITE_SUPABASE_PUBLISHABLE_KEY="sb_publishable_your-publishable-key"

# Server-only Supabase URL (optional; takes precedence over VITE_SUPABASE_URL on backend,
# and must match VITE_SUPABASE_URL if both are set)
SUPABASE_URL="https://your-project-id.supabase.co"

# Confidential server-only secrets (NEVER prefix with VITE_)
SUPABASE_SERVICE_ROLE_KEY="your-service-role-secret-key"
INITIAL_SUPER_ADMIN_EMAIL="admin@yourdomain.com"
GEMINI_API_KEY="your-gemini-api-key"
COPILOT_MODEL="gemini-3.1-flash-lite"
```
