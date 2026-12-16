# KRYPTRION — Hybrid AI Copilot Architecture

This document describes the implemented architecture, request lifecycle, routing rules, cold-start readiness handling, Super Admin user-directory retrieval, security protections, error handling, automated test coverage, and known limitations of the **KRYPTRION Hybrid AI Copilot** in this website repository.

All behavior documented below is derived directly from the implemented source code and automated test suites in this repository. The separate Python FastAPI/LangChain RAG backend is maintained in its own repository and is referenced here only through the server-to-server HTTP contract consumed by `src/server/ai/ragClient.ts`.

---

## 1. Request Flow and Architecture

KRYPTRION executes all AI operations strictly on the Express backend (`server.ts` mounting `src/server/ai/copilotRouter.ts` at `/api/copilot`). The browser client never imports `@google/genai`, never accesses `GEMINI_API_KEY` or `RAG_API_BASE_URL`, and never contacts Google GenAI or the Render Python RAG backend directly.

```
Browser Client (React 19)
  CopilotDrawer.tsx -> useCopilot.ts -> copilotClientService.ts (XMLHttpRequest, same-origin)
    |  Authorization: Bearer <Supabase JWT>
    |  (Optional precheck for general knowledge: GET /api/copilot/rag-ready[?wait=1])
    v
Express Server (/api/copilot/*)
  1. authenticateCopilotRequest (copilotAuth.ts)
     - Cryptographically verifies JWT via Supabase auth.getUser(token)
     - Loads authoritative role & account_status from public.user_profiles
     - Requires account_status === 'approved' and recognized role (4-role RBAC)
     - Attaches req.user, req.accessToken, and req.supabaseClient (public key + caller JWT)
  2. Request Validation & Usage Controls (copilotRouter.ts, copilotUsageControl.ts)
     - Prompt length (1..2000 chars), contextType/entityId validation
     - Per-user duplicate in-flight deduplication (SHA-256 fingerprint) & max 2 concurrent/user
     - Per-user sliding window: 20 req/min/user; global concurrency cap: max 5
  3. Intent Detection & Hybrid Routing (copilotIntentDetector.ts, shouldRouteToExternalRag)
     |
     +--- Path A: General Cybersecurity Knowledge --------------------------+
     |    ExternalRagClient (ragClient.ts) + executeWithResilience          |
     |    a. Check RAG circuit breaker (short-circuit 503 CIRCUIT_OPEN)     |
     |    b. ensureReady() -> GET ${RAG_API_BASE_URL}/health/ready          |
     |       - 90s warmup budget, single-flight, NO JWT forwarded           |
     |       - Strict HTTP 200 JSON + 5 required "ok" checks                |
     |    c. query() -> POST ${RAG_API_BASE_URL}/api/v1/chat                |
     |       - 28s timeout, 1 MB max body, redirect: 'error'                |
     |       - Body strictly {"question": "<prompt>"} + verified Bearer JWT |
     |    d. Validate response schema, format PDF citations, abstain if     |
     |       retrieved_chunks === 0 or no verified citations                |
     +----------------------------------------------------------------------+
     |
     +--- Path B: Operational, Governance & User-Directory Queries ---------+
          a. createRequestScopedRepositories(req.accessToken, req.supabaseClient)
          b. CopilotContextAssembler.assembleContext() + CopilotKnowledgeRetriever
             - Role-scoped operational/knowledge/user_profiles retrieval under RLS
             - AccessDeniedError (HTTP 403) raised BEFORE any model call
             - Untrusted data wrapped in <untrusted_security_data> / <untrusted_user_input>
          c. GeminiCopilotService.generateAdvisory() + executeWithResilience
             - @google/genai, default model gemini-3.1-flash-lite (override: COPILOT_MODEL)
             - 30s timeout, temperature: 0.2, maxOutputTokens: 2048
          d. Deterministic post-processing (copilotResponseFormatter.ts):
             - Markdown cleanup, citation grounding/separation, email masking
```

### Exposed Express Endpoints (`/api/copilot`)

| Endpoint | Auth Required | Purpose |
|---|---|---|
| `GET /api/copilot/status` | Yes (approved user) | Returns `{ status, modelConfigured, role, model }` plus usage metrics exclusively for `super_admin`. |
| `GET /api/copilot/rag-ready` | Yes (approved user) | Quick coalesced check of upstream RAG readiness (`{ configured, ready, requestId }`). |
| `GET /api/copilot/rag-ready?wait=1` | Yes (approved user) | Waits on the single-flight bounded warmup loop (90s budget) until upstream `/health/ready` reports ready, or returns `503 RAG_WARMING_UP` / `CIRCUIT_OPEN`. |
| `POST /api/copilot/chat` | Yes (approved user) | Main Hybrid Copilot endpoint returning a `CopilotChatResponse` envelope with `X-Request-Id`. |

---

## 2. RAG vs. Operational Query Routing

Routing is deterministic and conservative (`shouldRouteToExternalRag` in `src/server/ai/copilotRouter.ts`, backed by `src/server/ai/copilotIntentDetector.ts`).

### Intent Precedence (`CopilotIntentDetector.detectIntent`)
1. **Explicit entity IDs** extracted from the prompt take highest precedence:
   - Alert IDs (`ALT-*`) -> `alert_triage`
   - Task IDs (`TSK-*`) -> `remediation_task`
   - MITRE technique/tactic IDs (`T\d{4}(?:\.\d{3})?`, `TA\d{4}`) -> `mitre_analysis`
2. **Explicit hostnames** (`extractHostNameFromPrompt`, e.g. `SIM-WIN-001`, `FILESERVER-01`, `fs-01.corp.internal`) -> `remediation_task` (if task keywords dominate) or `alert_triage`.
3. **General conceptual cybersecurity questions** (`isGeneralKnowledgeQuestion`, e.g., `"What is phishing?"`, `"Explain lateral movement."`, `"Define ransomware."`) -> `general_soc` (only when no entity ID, hostname, deictic workspace pronoun, operational workflow term, or `APPLICATION_OR_LIVE_DATA_PATTERNS` match).
4. **Active workspace entity context** (`activeEntityId` with contextual wording such as `"this alert"` or `"investigate this"`).
5. **Keyword scoring** across `ALERT_KEYWORDS`, `MITRE_KEYWORDS`, `TASK_KEYWORDS`, and `PLATFORM_KEYWORDS` (including `USER_DIRECTORY_PHRASES` / `isUserDirectoryQuestion`).
6. **Ambiguity check** for short/generic greetings or fallback to `defaultContextType || 'general_soc'`.

### External Python RAG Routing Criteria (`shouldRouteToExternalRag`)
A request routes to `POST ${RAG_API_BASE_URL}/api/v1/chat` **only** when **all** of the following hold:
- `RAG_API_BASE_URL` is configured and passes strict URL validation (`resolveRagApiBaseUrl`).
- `resolvedContextType === 'general_soc'`.
- Neither `explicitEntityId` nor `resolvedEntityId` is present.
- Prompt passes minimum length and non-conversational checks (`NON_KNOWLEDGE_CONVERSATIONAL_REGEX`).
- Read-only intent verification confirms `category === 'general_soc'`, not ambiguous, not needing clarification, and no extracted entity ID or hostname.
- None of `APPLICATION_OR_LIVE_DATA_PATTERNS` match (blocks KRYPTRION/CyberOps references, workspace/account/role/permission queries, live queue queries, action commands, entity IDs, and `USER_DIRECTORY_REGEX`).

### Stale Workspace Entity Handling
- For **operational roles** (`soc_analyst`, `security_engineer`, `it_operations`), if an alert/task/MITRE entity is currently open in the UI drawer but the user asks an unambiguous general cybersecurity question (`isGeneralKnowledgeQuestion(prompt)`), `copilotRouter.ts` clears the stale `resolvedEntityId` so the query routes cleanly to external RAG. Mismatched stale entities across operational categories are similarly cleared.
- For **`super_admin`**, operational `entityId` values are **never** stripped on either the client (`shouldCheckRagWarmupOnClient`) or server (`copilotRouter.ts`), preserving strict `403 ACCESS_DENIED` administrative isolation.

---

## 3. Readiness Checks and Warmup Behaviour

Because the external Python RAG backend can sleep after idle periods on Render Free tier, KRYPTRION separates cold-start readiness from chat execution so cold starts do not consume the 28-second `POST /api/v1/chat` timeout.

### Timing Budgets & Configuration (`src/server/ai/ragClient.ts`, `src/services/copilotClientService.ts`)

| Parameter | Default | Bounds / Env Override |
|---|---|---|
| Server warmup budget | `90,000 ms` (`DEFAULT_RAG_WARMUP_BUDGET_MS`) | `100..180,000 ms` (`RAG_WARMUP_BUDGET_MS`) |
| Server readiness probe timeout | `8,000 ms` (`DEFAULT_RAG_READY_PROBE_TIMEOUT_MS`) | `50..15,000 ms` (`RAG_READY_PROBE_TIMEOUT_MS`), capped to remaining warmup budget |
| Server quick readiness probe timeout | `2,500 ms` (`DEFAULT_RAG_READY_QUICK_PROBE_TIMEOUT_MS`) | Used by non-wait `GET /api/copilot/rag-ready` |
| Server readiness poll interval | `3,000 ms` (`DEFAULT_RAG_READY_POLL_INTERVAL_MS`) | `10..15,000 ms` (`RAG_READY_POLL_INTERVAL_MS`), capped to remaining warmup budget |
| Server RAG chat timeout | `28,000 ms` (`DEFAULT_RAG_TIMEOUT_MS`) | `100..30,000 ms` |
| Client XHR quick readiness timeout | `10,000 ms` (`DEFAULT_RAG_READY_CHECK_TIMEOUT_MS`) | `GET /api/copilot/rag-ready` |
| Client XHR warmup wait timeout | `95,000 ms` (`DEFAULT_RAG_READY_WAIT_TIMEOUT_MS`) | `GET /api/copilot/rag-ready?wait=1` |
| Client XHR chat timeout | `45,000 ms` (`DEFAULT_CHAT_TIMEOUT_MS`) | `POST /api/copilot/chat` |
| Client XHR status timeout | `15,000 ms` (`DEFAULT_STATUS_TIMEOUT_MS`) | `GET /api/copilot/status` |

### Strict Readiness Payload Validation (`isValidReadinessPayload`)
`probeReadyOnce()` accepts upstream readiness **only** when:
1. HTTP status is strictly `200` (201/202/3xx/4xx/5xx are rejected; `redirect: 'error'`).
2. `Content-Type` starts with `application/json`.
3. Response body is within `16,384` bytes (`MAX_RAG_READY_RESPONSE_BYTES`) and parses as a non-array JSON object.
4. `status === "ready"` and `knowledge_base === "ready"`.
5. `checks` is a JSON object containing all five required keys (`REQUIRED_RAG_READINESS_CHECKS`): `auth_config`, `llm_config`, `jwks`, `database`, and `embedding`, each strictly equal to `"ok"`.
6. Any additional check key returned by the backend is also strictly `"ok"`.

### Single-Flight Coalescing & Cancellation Safety
- Both `checkQuickReady()` and `ensureReady()` coalesce simultaneous callers into a single upstream probe/polling session (`inFlightQuickProbe` and `inFlightReadiness`).
- If a caller disconnects or cancels, only that waiter rejects with `ClientDisconnectedError`; the shared loop keeps running while other waiters remain.
- When the **last** waiter cancels, `inFlightReadiness` (or `inFlightQuickProbe`) is cleared synchronously before calling `session.controller.abort()`, preventing a newly arriving caller from attaching to an already-aborted session.
- `sleepAbortable()` clears underlying `setTimeout` timers immediately on abort.

### Client-Side Warmup Flow (`useCopilot.ts`, `CopilotDrawer.tsx`)
1. Before `POST /api/copilot/chat`, `useCopilot.ts` checks `shouldCheckRagWarmupOnClient(prompt, contextType, entityId, role)`. Operational, user-directory, and host queries skip the precheck completely.
2. For general knowledge queries, the client calls `GET /api/copilot/rag-ready` (quick mode):
   - **Warm (`ready: true`) or unconfigured (`configured: false`):** Skips warming-up UI and immediately dispatches `POST /api/copilot/chat`.
   - **Cold (`configured: true, ready: false`):** Sets `loadingStatus` to `'warming_up'` (showing temporary startup UI in `CopilotDrawer.tsx`) and awaits `GET /api/copilot/rag-ready?wait=1`.
3. If `?wait=1` returns `{ configured: true, ready: false }`, `useCopilot.ts` throws `RAG_WARMING_UP` (`503`) and **never** dispatches `POST /api/copilot/chat`.
4. Even if a client bypasses the precheck and calls `POST /api/copilot/chat` directly, `copilotRouter.ts` still invokes `ragClient.ensureReady()` before `ragClient.query()`.

---

## 4. User-Directory Retrieval and Authorization

Super Admin platform user lookup is implemented across `copilotIntentDetector.ts`, `copilotContextAssembler.ts`, `copilotKnowledgeRetriever.ts`, and `copilotRouter.ts`.

### Intent Detection & Precedence
- `USER_DIRECTORY_PHRASES` contains 8 explicit phrases:
  `user list`, `list users`, `all users`, `user accounts`, `platform users`, `registered users`, `operator list`, `user directory`.
- `isUserDirectoryQuestion(prompt)` matches `USER_DIRECTORY_REGEX` **only** when no alert ID, task ID, MITRE ID, or hostname is present, and deliberately excludes overly broad standalone `"user"` or `"users"` tokens so operational questions like `"Which user ran encoded PowerShell in ALT-2026-1049?"` preserve `alert_triage` / `mitre_analysis` / `remediation_task` routing.
- `USER_DIRECTORY_REGEX` is included in `APPLICATION_OR_LIVE_DATA_PATTERNS`, guaranteeing user-directory queries never route to the external Python RAG service.

### Authorization, Minimal Query & Pagination
- In `CopilotContextAssembler.assembleContext()`, whenever `resolvedContextType === 'platform_health' || isUserDirectoryQuestion(prompt)`, execution routes into `retrievePlatformHealthContext()`. This closes any attempt to bypass RBAC by passing explicit `contextType: 'general_soc'`.
- `retrievePlatformUserDirectoryContext()` enforces `user.role === 'super_admin'` and `user.accountStatus === 'approved'`; all other roles (`soc_analyst`, `security_engineer`, `it_operations`) and unapproved accounts (`pending`, `disabled`, `rejected`) throw `AccessDeniedError` (`HTTP 403 ACCESS_DENIED`) with zero database queries.
- Queries `public.user_profiles` strictly via the request-scoped `repos.supabaseClient`:
  - **Columns (`USER_DIRECTORY_SELECT_COLUMNS`):** `platform_user_id, name, role, callsign, account_status` (never `email`, `avatar_url`, or credentials).
  - **Ordering:** `.order('platform_user_id', { ascending: true, nullsFirst: false }).order('name', { ascending: true })`.
  - **Bounded pagination:** `USER_DIRECTORY_PAGE_SIZE = 50`; optional `page N` parsed by `parseRequestedDirectoryPage()` and clamped to `1..100` (`USER_DIRECTORY_MAX_PAGE`). Fetches `51` rows (`range(from, from + 50)`) with `{ count: 'exact' }` to detect `hasMore` reliably and slices output to at most `50` records.

### Evidence States, Audit Separation & Sanitization
- Distinct directory retrieval statuses embedded in context:
  - `COMPLETE`: All matching records fit in the current page.
  - `PARTIAL`: More than 50 records exist (includes current page, total count when available, and next-page instruction).
  - `EMPTY`: Query succeeded with 0 rows.
  - `QUERY_ERROR`: Supabase returned an error or threw an exception (sets `evidenceStatus = 'insufficient_or_conflicting'`; never misreported as empty).
  - `CLIENT_UNAVAILABLE`: Request-scoped Supabase client unavailable (sets `evidenceStatus = 'insufficient_or_conflicting'`).
- Pure user-directory queries skip `audit_logs` in both `copilotContextAssembler.ts` and `copilotKnowledgeRetriever.ts` so unrelated audit logs are never injected as substitute evidence (audit logs are still retrieved when explicitly requested).
- `sanitizeUserDirectoryField()` masks accidental email strings, strips control characters/newlines/tabs/`<`/`>`/backticks, replaces `|` with `/`, and bounds each field to 80 characters before insertion into `<untrusted_security_data>`.
- System instructions direct Gemini to answer the question first, format directory listings as a compact Markdown table (`Name`, `Role`, `Status`), avoid lengthy boilerplate or repeating the UI's existing advisory disclaimer on simple read-only lookups, and state unavailable data in 1–2 concise sentences—while preserving detailed incident investigation rules and `maxOutputTokens = 2048`.

---

## 5. JWT, RBAC, Request-Scoped Supabase and RLS Protections

1. **Cryptographic JWT Verification (`copilotAuth.ts`):**
   - Every `/api/copilot/*` route requires `Authorization: Bearer <token>`.
   - Offline demo mode (unconfigured Supabase) fails closed with `HTTP 401 DEMO_MODE_AUTHENTICATION_UNAVAILABLE`.
   - `createSupabaseTokenVerifier()` verifies the Bearer JWT via `authClient.getUser(token)`, loads the authoritative row from `public.user_profiles`, and rejects non-`approved` accounts (`403 ACCOUNT_NOT_APPROVED`) and unrecognized roles (`403 INVALID_ROLE`). Client-supplied role headers/params/bodies are ignored.
2. **Request-Scoped Supabase Client (`createCopilotRequestScopedClient`):**
   - Bound to the caller's verified JWT using **strictly the public anon or publishable key** (never `SUPABASE_SERVICE_ROLE_KEY`).
   - All operational tables (`alerts`, `alert_notes`, `incident_tasks`, `audit_logs`), role knowledge tables (`soc_analyst_knowledge`, `security_engineer_knowledge`, `it_operations_knowledge`), and Super Admin `user_profiles` directory queries execute as PostgreSQL role `authenticated` under database RLS policies (e.g., `profiles_select_policy` authorizes approved `super_admin` to read all `user_profiles` rows while restricting other roles to `id = auth.uid()`).
3. **Four-Role Isolation Matrix:**
   - `soc_analyst`: Authorized alert triage, full investigation notes, SOC knowledge table. Denied `platform_health` / user directory.
   - `security_engineer`: MITRE ATT&CK analysis, read-only alerts (private analyst notes stripped), security engineer knowledge table. Denied `platform_health` / user directory.
   - `it_operations`: Assigned remediation tasks, task-linked alerts only (private analyst notes stripped), IT operations knowledge table. Denied unassigned alerts, MITRE workspace, and `platform_health` / user directory.
   - `super_admin`: Platform governance, WORM governance audit logs, and approved user-directory lookup. Strictly denied operational alerts, telemetry, and remediation tasks (`403 ACCESS_DENIED`).
4. **External RAG Token & SSRF Protections (`ragClient.ts`):**
   - `resolveRagApiBaseUrl()` enforces `https:` in production, rejects placeholder URLs, embedded credentials, query strings, fragments, and loopback/private/link-local/IPv4-mapped IPv6 hosts in production.
   - `GET /health/ready` **never** forwards caller JWTs or `Authorization` headers.
   - `POST /api/v1/chat` validates token characters (rejects control/whitespace/non-ASCII chars), forwards only `Authorization: Bearer <token>` with `redirect: 'error'` so tokens cannot leak across HTTP redirects, and sends strictly `{"question": "<prompt>"}`.
5. **Output Privacy & Prompt-Injection Defenses:**
   - Untrusted telemetry, knowledge records, profile fields, and prompts are delimited in `<untrusted_security_data>` / `<untrusted_user_input>` tags with delimiter sanitization.
   - `redactRagSensitiveData()`, `GeminiCopilotService.redactSensitiveData()`, and `maskEmailAddresses()` prevent leakage of Bearer tokens, JWTs, API/Supabase keys, DB credentials, and email addresses.
   - Production runtime throws an error if test dependency injection (`tokenVerifier`, `repositoryBundle`, `ragClient`) is passed to `createCopilotRouter()`.

---

## 6. Error Handling and Fallback Behaviour

### Single-Layer Resilience (`src/server/ai/copilotResilience.ts`)
- Retries and circuit breakers live in one centralized layer (`executeWithResilience`) invoked by `copilotRouter.ts`. Neither the browser client, Gemini client, nor RAG client performs nested automatic retries.
- **Retry policy (`DEFAULT_RETRY_POLICY`):** `maxRetries = 2` (up to 3 total attempts), `baseDelayMs = 400`, `maxDelayMs = 3,000`, `maxTotalRetryDurationMs = 6,000` (measured wall-clock from initial attempt dispatch), equal jitter in `[0.5 * cap, 1.0 * cap]`, honoring `Retry-After` (delta-seconds and HTTP-date).
- **Per-provider circuit breakers (`ProviderCircuitBreaker`):** Independent breakers for `gemini` and `rag` (`failureThreshold = 5` consecutive logical transient failures, `cooldownMs = 30,000`, single half-open probe on recovery).

### Classification & No-Fallback Policy

| Condition | HTTP / Code | Retryable? | Counts Toward Breaker? | Notes |
|---|---|---|---|---|
| Invalid input / safety block | `400` / `422` | No | No | Returned immediately. |
| Auth / RBAC / approval failure | `401` / `403` | No | No | Includes `ACCESS_DENIED`, `RAG_AUTH_FAILED`, `GEMINI_AUTH_FAILED`. |
| Upstream not found | `404` | No | No | `MODEL_NOT_FOUND`, `RAG_RESOURCE_NOT_FOUND`. |
| Billing / daily quota exhausted | `429 QUOTA_EXHAUSTED` | No | No | Detected via `isQuotaExhaustionText()`. |
| Transient rate limit / throttling | `429 RATE_LIMIT_EXCEEDED` | Yes | Yes | Respects `Retry-After` within 6s budget. |
| Bad gateway / malformed / empty body | `502` | Yes | Yes | `RAG_MALFORMED_RESPONSE`, `EMPTY_MODEL_RESPONSE`, `UPSTREAM_BAD_GATEWAY`. |
| Upstream unavailable / network error | `503` | Yes | Yes | Config-missing errors are non-retryable and neutral. |
| Render RAG cold-start timeout | `503 RAG_WARMING_UP` | **No** | **No** | Temporary startup state (`Retry-After: 15`); never trips breaker. |
| Circuit breaker open | `503 CIRCUIT_OPEN` | No | N/A | Short-circuits with 0 upstream calls and `Retry-After`. |
| RAG chat timeout (28s) | `504 RAG_TIMEOUT` | **No** | **Yes** | Non-retryable to avoid retry-stacking on slow RAG calls. |
| Gemini timeout (30s) | `504 MODEL_TIMEOUT` | Yes | Yes | Bounded by the 6s wall-clock retry budget. |
| Client disconnect / abort | `499 CLIENT_DISCONNECTED` | No | No | Aborts upstream `AbortSignal`, releases concurrency slots cleanly. |

- **Zero Silent Fallback Between Providers:** External RAG failures never silently fall back to Gemini, and Gemini failures never silently fall back to another model or fabricated mock text.
- **Zero/Insufficient RAG Evidence Abstention:** When external RAG returns `retrieved_chunks === 0` or zero valid source citations, `copilotRouter.ts` returns deterministic abstention text (`RAG_ZERO_RETRIEVAL_ABSTENTION` / `RAG_INSUFFICIENT_EVIDENCE_ABSTENTION`) with `evidenceStatus: 'no_rag_knowledge'` or `'insufficient_or_conflicting'`.
- **Privacy-Safe Diagnostics (`emitCopilotDiagnostic`):** Every chat request emits a single JSON line (`[CopilotDiagnostic]`) with `requestId`, `role`, `provider`, `status`, `errorCategory`, `code`, `latencyMs`, `retryCount`, `circuitState`, and `outcome` (`console.info` for 200/4xx, `console.warn` for 5xx) — never prompts, tokens, keys, emails, or response bodies.

---

## 7. Relevant Source Files and Tests

### Core Source Files
- `server.ts` — Express bootstrap, `/healthz`, `/api/status`, `/api/copilot` mount, baseline security headers.
- `src/server/ai/copilotAuth.ts` — JWT verification, authoritative `user_profiles` lookup, request-scoped Supabase client creation.
- `src/server/ai/copilotRouter.ts` — `/status`, `/rag-ready`, and `/chat` handlers, `shouldRouteToExternalRag`, error mapping, response grounding & email masking.
- `src/server/ai/copilotIntentDetector.ts` — Entity/host extraction, `isGeneralKnowledgeQuestion`, `USER_DIRECTORY_PHRASES`, `isUserDirectoryQuestion`, `APPLICATION_OR_LIVE_DATA_PATTERNS`.
- `src/server/ai/ragClient.ts` — `ExternalRagClient`, URL SSRF/HTTPS validation, `isValidReadinessPayload`, single-flight `checkQuickReady` & `ensureReady`, bounded `query`, secret redaction.
- `src/server/ai/copilotContextAssembler.ts` — Role-scoped operational context assembly, Super Admin `user_profiles` directory retrieval & pagination, `sanitizeUserDirectoryField`, system instructions.
- `src/server/ai/copilotKnowledgeRetriever.ts` — Request-scoped RLS Supabase knowledge retrieval and audit-log exclusion for pure directory queries.
- `src/server/ai/geminiClient.ts` — `@google/genai` client (`gemini-3.1-flash-lite`, 30s timeout, `maxOutputTokens: 2048`, redaction).
- `src/server/ai/copilotResilience.ts` — Single-layer retry loop, `Retry-After` parsing, per-provider `ProviderCircuitBreaker`, `[CopilotDiagnostic]` logging.
- `src/server/ai/copilotUsageControl.ts` — Sliding-window per-user rate limiting, per-user/global concurrency caps, duplicate in-flight deduplication.
- `src/server/ai/copilotResponseFormatter.ts` — Markdown cleanup, citation splitting/grounding/partitioning, `maskEmailAddresses`.
- `src/server/ai/types.ts` — Shared Copilot request/response/context TypeScript interfaces.
- `src/services/copilotClientService.ts` — Browser `XMLHttpRequest` transport for `/status`, `/rag-ready`, and `/chat`.
- `src/hooks/useCopilot.ts` — Drawer state, duplicate submit debounce, `shouldCheckRagWarmupOnClient`, warmup precheck flow.
- `src/components/copilot/CopilotDrawer.tsx` & `CopilotMarkdown.tsx` — Advisory drawer UI, temporary startup/error presentation, safe React Markdown rendering.

### Automated Copilot Test Suites (`npm run test:copilot`)
> **Verification Scope:** The counts below come from **local automated test runs using mocked Supabase, Gemini, and Render RAG services** — they do **not** represent live production end-to-end verification.

| Suite (`src/test/`) | Local Automated Result | Focus |
|---|---:|---|
| `copilotBackendTest.ts` | 181 passed, 0 failed | Auth middleware, role isolation, sanitization, model config, usage limits |
| `copilotClientServiceTest.ts` | 75 passed, 0 failed | Client XHR transport, timeouts, readiness endpoints, error mapping |
| `copilotGlobalIntentGroundingTest.ts` | 54 passed, 0 failed | Conceptual intent detection, citation grounding, abstention, email masking |
| `copilotHostAlertQualityTest.ts` | 47 passed, 0 failed | Host vs. alert separation, observed vs. inferred telemetry accuracy |
| `copilotHybridRagTest.ts` | 72 passed, 0 failed | External RAG routing, JWT forwarding, redirect/size/schema/SSRF guards |
| `copilotOperationalFourRolesTest.ts` | 39 passed, 0 failed | End-to-end operational Copilot permissions across all 4 roles |
| `copilotPhase1AutomaticContextTest.ts` | 33 passed, 0 failed | Automatic intent detection, role boundaries, safe Markdown |
| `copilotPhase2RagTest.ts` | 38 passed, 0 failed | Role-scoped knowledge retrieval, bracketed citations, prompt boundaries |
| `copilotRequestScopedRlsTest.ts` | 84 passed, 0 failed | Request-scoped JWT propagation, mocked 4-role HTTP RLS, migration checks |
| `copilotResilienceTest.ts` | 92 passed, 0 failed | Retries, circuit breakers, RAG readiness single-flight, strict `/health/ready` validation, abort handling |
| `copilotSuperAdminDirectoryTest.ts` | 40 passed, 0 failed | User-directory intent/precedence, approved `super_admin` RLS lookup, minimal columns, pagination, error states, injection/email sanitization |
| `copilotUiTest.ts` | 66 passed, 0 failed | Zero client leakage, drawer invariants, warmup & `ready: false` UI guards |
| **Total (`npm run test:copilot`)** | **821 passed, 0 failed** | **12 suites** |

Additional local build checks verified in this workspace:
- `npm run lint` (`tsc --noEmit`): passed with 0 errors.
- `npm run build` (`vite build`): succeeded cleanly.

---

## 8. Known Limitations and Unverified Production Behaviour

1. **Mocked Automated Tests vs. Live Production Verification:** All 821 tests in `npm run test:copilot` use mocked HTTP/Supabase/Gemini/RAG transports. Live end-to-end verification with real authenticated accounts (including a live approved `super_admin` querying `public.user_profiles` under production RLS, live Render cold-start recovery, and live Gemini responses) has not been executed by these automated suites and must be verified manually against the deployed services.
2. **Reverse-Proxy Timeout Shorter Than 95s Warmup Wait:** If an intermediate reverse proxy enforces an idle/request timeout shorter than the 95-second client readiness wait (for example, ~60 seconds on preview or cloud proxies), the browser's `GET /api/copilot/rag-ready?wait=1` request can receive an early proxy `502`/`504`. The UI surfaces temporary startup retry guidance (`RAG_READY_ERROR`), and a subsequent retry can reuse the Render instance once warmup completes.
3. **Preview Proxy HTTP 403 HTML Interception:** In reverse-proxy environments configured with `proxy_intercept_errors on` for HTTP 403, Express's JSON `403 ACCESS_DENIED` payload may be replaced with a generic HTML 403 page in browser responses. Access remains strictly fail-closed (`403`), and `copilotClientService.ts` handles non-JSON 403 responses safely.
4. **In-Memory Process-Local Resilience State:** `InMemoryUsageController`, `ProviderCircuitBreaker`, and `ExternalRagClient` single-flight readiness sessions (`inFlightReadiness` / `inFlightQuickProbe`) are stored in Node.js process memory and are not shared across multiple horizontal server replicas.
5. **External RAG Repository & Git Synchronization:** The Python FastAPI RAG backend lives in a separate repository and is outside this workspace. Synchronization of these website documentation and code changes to the external GitHub repository is a separate manual step.
