# Changelog

All notable changes to the **KRYPTRION** AI SOC Alert Triage and Incident Response Platform will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **RAG Readiness & Cold-Start Handling (`src/server/ai/ragClient.ts`, `copilotRouter.ts`, `copilotClientService.ts`, `useCopilot.ts`, `CopilotDrawer.tsx`):**
  - Added authenticated `GET /api/copilot/rag-ready` supporting both coalesced quick probes (`2.5s` default probe timeout, `10s` client XHR timeout) and cold-start wait mode (`?wait=1`, `90s` server warmup budget, `8s` probe timeout, `3s` poll interval, `95s` client XHR timeout).
  - Enforced strict upstream `/health/ready` payload validation (`isValidReadinessPayload`): requires HTTP `200`, `Content-Type: application/json`, bounded `16 KB` payload, `status === "ready"`, `knowledge_base === "ready"`, all five required checks (`auth_config`, `llm_config`, `jwks`, `database`, `embedding`) equal to `"ok"`, and no extra non-`"ok"` checks.
  - Added single-flight coalesced polling (`checkQuickReady` and `ensureReady`) shared across concurrent callers with per-waiter cancellation and synchronous cleanup on last-waiter abort to prevent aborted-session races.
  - Added frontend warmup precheck (`shouldCheckRagWarmupOnClient`) and temporary `"warming_up"` UI state so warm RAG services skip warmup UI completely, cold services show startup feedback without dispatching `POST /api/copilot/chat` while `ready: false`, and stale operational `entityId` values do not block general knowledge warmup checks for non-`super_admin` roles.
- **Super Admin User-Directory Lookup (`src/server/ai/copilotIntentDetector.ts`, `copilotContextAssembler.ts`, `copilotKnowledgeRetriever.ts`, `copilotRouter.ts`):**
  - Added 8 explicit user-directory phrases (`USER_DIRECTORY_PHRASES`: `user list`, `list users`, `all users`, `user accounts`, `platform users`, `registered users`, `operator list`, `user directory`) and `isUserDirectoryQuestion()` without matching standalone `"user"`/`"users"` and while preserving alert, task, MITRE, and host precedence.
  - Enabled approved `super_admin` callers to retrieve platform user names, roles, and account statuses via request-scoped `repos.supabaseClient` (`public.user_profiles` under RLS), selecting strictly `platform_user_id, name, role, callsign, account_status` (`USER_DIRECTORY_SELECT_COLUMNS`), ordered deterministically (`platform_user_id ASC NULLS LAST, name ASC`) with bounded pagination (`USER_DIRECTORY_PAGE_SIZE = 50`, `page N` clamped to `1..100`).
  - Added explicit state differentiation (`COMPLETE`, `PARTIAL`, `EMPTY`, `QUERY_ERROR`, `CLIENT_UNAVAILABLE`) so database errors are never reported as an empty directory, and prevented unrelated `audit_logs` from being injected as substitute evidence on pure user-directory queries.
- **Architecture Documentation & Automated Test Coverage (`docs/HYBRID_COPILOT_ARCHITECTURE.md`, `src/test/copilotSuperAdminDirectoryTest.ts`, `package.json`):**
  - Created `docs/HYBRID_COPILOT_ARCHITECTURE.md` documenting Hybrid Copilot request flows, routing, readiness/warmup behavior, Super Admin user-directory retrieval, RBAC/JWT/RLS protections, resilience/error handling, and known limitations.
  - Added `src/test/copilotSuperAdminDirectoryTest.ts` (40 assertions) and wired it into `npm run test:copilot` (12 suites total; local automated verification with mocked services: 821 passed, 0 failed; `npm run lint` and `npm run build` passed).

### Changed
- **Timeout & Error Handling (`src/server/ai/ragClient.ts`, `copilotRouter.ts`, `copilotResilience.ts`, `copilotClientService.ts`, `CopilotDrawer.tsx`):**
  - Separated the 90-second RAG cold-start readiness budget from the 28-second `POST /api/v1/chat` timeout and increased the client chat XHR timeout to 45 seconds (`DEFAULT_CHAT_TIMEOUT_MS = 45_000`).
  - Marked `RagTimeoutError` (`504 RAG_TIMEOUT`) non-retryable in `classifyRagError()` to prevent retry-stacking on timed-out RAG chat calls while still tracking it in the RAG circuit breaker; excluded `RagWarmingUpError` (`503 RAG_WARMING_UP`) from retries and circuit-breaker failure counts.
  - Mapped `RAG_WARMING_UP` and `RAG_READY_ERROR` (including transient `502`/`503`/`504` proxy responses during warmup) to temporary startup retry guidance in `CopilotDrawer.tsx`.
  - Standardized `[CopilotDiagnostic]` logging levels (`console.info` for 200/4xx, `console.warn` for 5xx) without logging prompts, tokens, keys, emails, or response bodies.
- **Hybrid Intent Routing & Response Conciseness (`src/server/ai/copilotIntentDetector.ts`, `copilotContextAssembler.ts`):**
  - Added `USER_DIRECTORY_REGEX` to `APPLICATION_OR_LIVE_DATA_PATTERNS` so user-directory queries never route to the external Python RAG service.
  - Updated Copilot system instructions so read-only operational/directory lookups answer the user's question directly first, format user directories as a compact Markdown table (`Name`, `Role`, `Status`), avoid repeating the UI's advisory disclaimer on simple lookups, and state unavailable data in 1–2 concise sentences while preserving detailed incident investigation rules and Gemini's `maxOutputTokens = 2048` budget.

### Security
- **User-Directory RBAC & Bypass Prevention:** Enforced `user.role === 'super_admin'` and `user.accountStatus === 'approved'` before querying `public.user_profiles`; non-`super_admin` roles (`soc_analyst`, `security_engineer`, `it_operations`) and unapproved accounts receive HTTP `403 ACCESS_DENIED` with zero database queries and zero external RAG calls, including when explicitly submitting `contextType: 'general_soc'`.
- **Zero Privilege Escalation & Strict Data Minimization:** Directory retrieval executes exclusively via the caller's request-scoped Supabase client (public key + verified Bearer JWT under PostgreSQL RLS; never `SUPABASE_SERVICE_ROLE_KEY`) and never selects `email`, `avatar_url`, or credentials.
- **Prompt-Injection & Privacy Sanitization:** Added `sanitizeUserDirectoryField()` to strip control chars, newlines, angle brackets, backticks, and pipe characters, cap field lengths at 80 chars, and mask embedded emails before context assembly; applied defense-in-depth `maskEmailAddresses()` on `platform_health` and user-directory responses in `copilotRouter.ts`.
- **Readiness Endpoint Token Isolation:** Verified that caller JWTs and `Authorization` headers are never forwarded to upstream `GET /health/ready` readiness probes.

---

## [1.5.0] - 2026-12-10

### Added
- **Hybrid AI Copilot Integration (`src/server/ai/ragClient.ts`, `copilotRouter.ts`):**
  - Added conservative server-to-server routing (`shouldRouteToExternalRag`) dispatching unambiguous general cybersecurity knowledge queries to the separate Render Python RAG backend (`POST ${RAG_API_BASE_URL}/api/v1/chat`) across all four approved roles while preserving operational queries on Express + request-scoped Supabase RLS + Gemini.
  - Enforced HTTPS validation in production, `redirect: 'error'`, verified Bearer JWT forwarding, strict `{ question }` payload isolation, 28-second timeout, 1 MB response cap, strict schema validation, PDF source/page citation formatting, and safe abstention on zero or unverified retrieval.
- **Copilot Resilience, Rate-Limit & Circuit-Breaker Architecture (`src/server/ai/copilotResilience.ts`, `copilotUsageControl.ts`):**
  - Implemented single-layer bounded retries (max 2 retries, exponential backoff with equal jitter, 6,000 ms retry budget, `Retry-After` parsing) exclusively for confirmed transient failures while keeping 400/401/403 RBAC denials, 404, 422, and billing/daily `QUOTA_EXHAUSTED` non-retryable.
  - Added independent per-provider circuit breakers (`gemini` and `rag`; 5 consecutive logical transient failures, 30-second cooldown, single half-open probe).
  - Upgraded usage controls to 20 requests/minute/user, max 2 concurrent requests/user, duplicate in-flight submission deduplication, and max 5 global concurrent requests.
  - Added `X-Request-Id` correlation headers, privacy-safe structured diagnostic logs, client-disconnect cancellation (`AbortSignal` propagation across Express, resilience loop, RAG, and Gemini), and structured frontend error handling in `copilotClientService.ts`, `useCopilot.ts`, and `CopilotDrawer.tsx`.
- **Baseline HTTP Security Headers (`server.ts`):**
  - Added safe baseline response headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`) without breaking iframe embedding or SPA functionality.
- **Expanded Copilot Test Matrix:**
  - Wired all 11 Copilot automated suites into `npm run test:copilot` (`copilotBackendTest.ts`, `copilotClientServiceTest.ts`, `copilotGlobalIntentGroundingTest.ts`, `copilotHostAlertQualityTest.ts`, `copilotHybridRagTest.ts`, `copilotOperationalFourRolesTest.ts`, `copilotPhase1AutomaticContextTest.ts`, `copilotPhase2RagTest.ts`, `copilotRequestScopedRlsTest.ts`, `copilotResilienceTest.ts`, `copilotUiTest.ts`).

### Changed
- **Host & Alert Response Quality (`copilotContextAssembler.ts`, `copilotResponseFormatter.ts`):**
  - Separated **Host Overview** and **Associated Alert Analysis** sections using only authorized database-returned fields, distinguishing observed endpoint telemetry from inferred attacker behavior.
- **Global Intent Detection & Citation Grounding (`copilotIntentDetector.ts`, `copilotResponseFormatter.ts`, `CopilotMarkdown.tsx`):**
  - Improved general cybersecurity conceptual intent detection across phrasing variations for all four roles.
  - Rendered each citation individually, separated Live Operational Evidence (`[ALERT-...]`, `[TASK-...]`, `[AUDIT-...]`) from Knowledge Base RAG Evidence (`[KNOW-...]`, `[source.pdf (p. N)]`), stripped unretrieved citations, and standardized unknown-answer handling.
- **Package & Documentation Hygiene (`package.json`, `README.md`, `docs/ENVIRONMENT_CONFIGURATION.md`):**
  - Renamed package from `react-example` (`0.0.0`) to `kryptrion-soc-platform` (`1.5.0`).
  - Standardized `KRYPTRION` naming, updated Hybrid Copilot & API endpoint docs, documented `RAG_API_BASE_URL`, and fixed `SUPABASE_URL`/`VITE_SUPABASE_URL` sample parity in `README.md`.

### Security
- Removed unintended public AI Studio artifacts from `public/assets/aistudio/` and excluded `public/assets/aistudio/` in `.gitignore`.
- Patched transitive dependency security advisories via compatible `overrides`: `body-parser` (`1.20.8` -> `1.20.9`) and `ws` (`8.22.0` -> `8.23.2`), bringing `bun audit` to 0 vulnerabilities.
- Hardened `copilotRouter.ts` error logging to redact emails and secrets while logging correlation `requestId` and internal `userId` only.

---

## [1.4.5] - 2026-11-09

### Changed
- **Application-Wide Light Theme Readability & Consistency (Phase 4):**
  - **IT Operations Explorer (`TechniquePlatformExplorerPage.tsx`):**
    - Standardized table header, row styling, and typography with high-contrast slate text tokens (`text-slate-900 dark:text-slate-100`).
    - Fixed dark illegibility on technique IDs (`text-cyan-600 dark:text-cyan-400`) and platform pills (`bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700`).
    - Added flex wrapping (`max-w-[280px]`) to platform pills preventing overflow clipping on compact screens.
    - Updated tactic badges (`bg-indigo-50 text-indigo-700 border-indigo-200 dark:bg-indigo-950/60 dark:text-indigo-300`) and mitigation count badges with high-contrast borders.
  - **Interactive Analytics Charts (`InteractiveBarChart.tsx` & `InteractiveDonutChart.tsx`):**
    - Dual-themed card containers (`bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800`).
    - Updated progress bar background tracks (`bg-slate-200 dark:bg-slate-950`), category labels, count badges, and empty-state placeholders.
    - Rethemed donut chart hub stat callout (`text-slate-900 dark:text-slate-100`) and permanent bottom status bars for clear light-mode contrast.
  - **SOC Analyst Knowledge Hub (`SocKnowledgeHub.tsx`, `TechniqueExplorerPage.tsx`, `AnalyticExplorerPage.tsx`, `TechniqueDetailModal.tsx`):**
    - Converted top banner, search input, reload button, and navigation tabs to dual-theme tokens.
    - Fixed table headers, rows, and inspection buttons across ATT&CK Technique Matrix Catalog and Analytic Rule Inspector.
    - Updated modal dialogs and inspection drawers with crisp white backgrounds in light mode, preserving deep obsidian slate in dark mode.
  - **Investigation Workspace (`InvestigationWorkspace.tsx`, `App.tsx`):**
    - Added comprehensive error handling props (`error`, `onRetryAlerts`) and error banner/fallback view.
    - Dual-themed toolbar alert selector, deterministic triage recommendation cards, response playbooks deep-link card, and containment task overview cards.
  - **Security Engineer Overview & Workbench (`SecurityEngineerOverviewPage.tsx`, `DetectionWorkbenchView.tsx`, `SecurityEngineerDashboard.tsx`):**
    - Dual-themed reference architecture disclaimer banner, 4 KPI cards (Techniques, Mitigations, Coverage, Mapping Records), and MITRE technique drilldown search and filter chips.
    - Converted Detection Engineering Workbench header toolbar and persistence disclosure banner to light-theme compliant cards.
  - **Copilot Drawer & Playbook Verification (`CopilotDrawer.tsx`, `PlaybookConsole.tsx`, `SimulateControlledAlertModal.tsx`):**
    - Unified slide-over drawer container, suggestions prompt cards, chat bubbles, and input textarea for light mode.
    - Dual-themed playbook execution verification container and simulated alert payload preview box.

---

## [1.4.4] - 2026-11-08

### Changed
- **Public Website Information & Data Accuracy:**
  - Replaced outdated Network Telemetry Correlation card in `CyberServiceCards.tsx` with verified capability: **Incident Recovery Tasks**, detailing scoped IT containment and least-privilege remediation tracking.
  - Removed outdated 2.8M-row CIC-IDS2017 dataset ingestion claims from `HomePage.tsx` Step 01 to align with structured endpoint and telemetry streaming truthfulness.
  - Removed `CIC-IDS2017` footer badge from `PublicFooter.tsx`, replacing it with `DETERMINISTIC TRIAGE`.
  - Removed ungrounded release version suffix `(v1.4.1)` from `PublicFooter.tsx` copyright line, preserving unversioned platform identity.
- **Global Workspace Navigation & Header Isolation:**
  - Standardized sidebar brand mark to **KRYPTION SOC** in `AppSidebar.tsx`.
  - Contextualized `MITRE v14.1` provenance badge in `AppSidebar.tsx` to display only on threat intelligence views (`mitre`, `seceng_overview`, `mitre_explorer`, `strategies`, `itops_techniques`, `itops_mitigations`).
  - Isolated top header queue counter in `AppHeader.tsx`: completely hidden for `super_admin` (preventing misleading `QUEUE: 0`), and dynamically labeled as `ASSIGNED QUEUE:` for `it_operations`.
- **Database Table Name De-leaking Across Operational Views:**
  - Replaced raw PostgreSQL table references (`public.*`) with meaningful operational domain labels:
    - `public.security_engineer_knowledge` -> `Threat Mitigation Catalog` (`SecurityEngineerOverviewPage.tsx`, `SecurityEngineerDashboard.tsx`).
    - `public.it_operations_knowledge` -> `IT Operations Defensive Catalog` (`ItOpsOverviewPage.tsx`, `MitigationExplorerPage.tsx`, `ItOpsWorkspace.tsx`, `ItOpsTechniqueDetailModal.tsx`).
    - `public.soc_analyst_knowledge` -> `Detection Strategy Knowledge Base` / `Detection Strategy Catalog` (`SocKnowledgeHub.tsx`, `TechniqueDetailModal.tsx`, `DataComponentExplorerPage.tsx`, `DetectionStrategyExplorerPage.tsx`, `AlertDetailDrawer.tsx`, `InvestigationWorkspace.tsx`).
    - `public.alerts` -> `operational alert ledger` (`AlertTriageDashboard.tsx`).
    - `public.incident_tasks` -> `Incident Containment Task Ledger` (`RemediationVerificationModal.tsx`).
    - `public.user_profiles` -> `User Identity Ledger` (`AdminOverviewMetrics.tsx`).
    - `public.audit_logs` -> `Platform Audit Ledger` (`AdminOverviewMetrics.tsx`).
    - `public.platform_bootstrap_state` -> `platform bootstrap state hardware lock` (`PlatformAdminDashboard.tsx`).
    - `POSTGRESQL AUDIT` -> `PERSISTED AUDIT TRAIL` (`AuditLogViewer.tsx`).
- **Dynamic KPI Computation:**
  - Replaced static string `111 verified unmitigated gaps` in `SecurityEngineerDashboard.tsx` with dynamic, schema-derived `unmitigatedGapsCount`.
  - Added horizontal scroll cue indicator to 2D MITRE Matrix Heatmap header.
- **Visual Contrast & Mobile Responsiveness:**
  - Implemented dual light/dark theme styling across `UserProfilePage.tsx`, `AuditLogViewer.tsx`, and `PlaybookConsole.tsx`.
  - Unified all `gray-*` classes to `slate-*` and obsidian design tokens in `CopilotDrawer.tsx` ensuring high-contrast readability.
  - Added horizontal scroll containment (`min-w-[850px]`) and unclipped action padding to `AlertTriageDashboard.tsx`.
  - Refined `DevRoleSimulator.tsx` container width (`max-w-[calc(100vw-24px)] sm:max-w-xs`) for small mobile viewports.

---

## [1.4.3] - 2026-11-07

### Changed
- **Fixed Public Header Persistent Scroll Positioning (`src/components/public/PublicHeader.tsx`, `src/layouts/PublicLayout.tsx`, `src/index.css`):**
  - Resolved issue where the public header disappeared during downward scrolling due to ancestor overflow-clipping contexts.
  - Upgraded header positioning from fragile `sticky top-0` to robust `fixed top-0 left-0 right-0 w-full z-50`.
  - Added an exact 64px (`h-16 w-full shrink-0`) layout flow spacer immediately following `<header>` in normal document flow, preventing page content overlap and layout jumps across all public routes (Home, Features, About, Contact).
  - Replaced legacy `overflow-x-hidden` on `PublicLayout.tsx` and global `body` with modern `overflow-x: clip`, eliminating unintended scroll-container formation while preventing horizontal page spill.
  - Maintained smooth scroll listener (`isScrolled`) transitioning background opacity (`bg-white/95 dark:bg-[#060814]/95`), border contrast, and soft elevation shadow (`shadow-md dark:shadow-[0_8px_30px_rgba(0,0,0,0.65)]`) after 12px scroll depth.
  - Added body scroll-lock effect while mobile navigation drawer is open to prevent background scroll interference.
  - Added `src/test/publicHeaderScrollTest.ts` (16 automated tests) verifying positioning invariants, flow spacer integrity, overflow clipping, and server-side page rendering.
- **Sticky Header Scrolling Transition (`src/components/public/PublicHeader.tsx`):**
  - Added dynamic scroll listener (`isScrolled`) triggering a subtle, smooth transition after 12px scroll depth.
  - Enhanced shadow, border contrast, and backdrop blur (`bg-white/95` and `dark:bg-[#060814]/95`) when scrolled while preserving compact 64px header height and light/dark readability.
- **Responsive Mobile Navigation Enhancements (`src/components/public/PublicHeader.tsx`):**
  - Added viewport-constrained scroll container (`max-h-[calc(100vh-4rem)] overflow-y-auto overscroll-contain`) preventing clipping on short mobile viewports and landscape orientations.
  - Added backdrop overlay (`fixed inset-0 top-16 bg-slate-950/40 dark:bg-black/60`) enabling one-tap outside dismissal.
  - Added automatic dismissal on Escape key and route changes.
  - Sized interactive menu items and CTA buttons to touch-accessible heights ($\ge 44\text{px}$) with dedicated bottom padding (`pb-8`) ensuring "Sign In" and "Create Operator Account" buttons are never obscured.
- **Public Footer Usability & Responsive Breakpoints (`src/components/public/PublicFooter.tsx`):**
  - Transitioned footer grid from abrupt 1-to-4 column layout to smooth `grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-8 lg:gap-10`.
  - Structured the Operational Roles section into clean two-tier labels (role title + scope) as informative non-clickable items, strictly avoiding unmapped or fake role-preview routes.
  - Added keyboard focus rings (`focus-visible:ring-1 focus-visible:ring-purple-400`) and improved touch target spacing for platform navigation links.

---

## [1.4.2] - 2026-11-07

### Changed
- **Standardized Project Branding:** Unified platform name as **KRYPTION** across public header (`PublicHeader.tsx`), workspace header (`AppHeader.tsx`), authentication portal (`LoginPage.tsx`), public footer (`PublicFooter.tsx`), and landing page kicker (`HomePage.tsx`).
- **Corrected Public Features Capabilities (`src/components/public/FeaturesPage.tsx`):**
  - Replaced the Network Telemetry card with **AI Copilot & RAG**, detailing verified server-side Gemini 3.1 Flash-Lite threat advisory, automatic intent detection, role-scoped knowledge retrieval, and grounded citation badges.
  - Corrected descriptions across all six public capability cards (Alert Triage & Investigation, Deterministic Triage Engine, MITRE ATT&CK Defense Coverage, Incident Recovery Tasks, Containment Audit Trail, AI Copilot & RAG) to truthfully reflect backend implementation versus simulated/prototype execution boundaries.
  - Updated Future Architecture Roadmap to replace the obsolete RAG Copilot entry with Live SIEM & WEF Event Streaming.
- **Corrected Role Count in Public Copy (`HomePage.tsx`, `AboutPage.tsx`):** Updated operational personas from three roles to all **four** implemented roles, introducing **Super Admin** as the zero-trust platform governance role alongside the three operational defense roles (`soc_analyst`, `security_engineer`, `it_operations`).
- **Standardized Version Information (`PublicFooter.tsx`):** Updated public footer badge to explicitly display `Platform v1.4.1 • Prototype UI v2.0`, reconciling the documented semantic release version with the UI prototype milestone.

---

## [1.4.1] - 2026-11-07

### Changed
- **Removed Visible Header Status Pill (`src/components/layout/AppHeader.tsx`):** Removed the visible `"PostgreSQL Live (RLS)"` / `"Local Demo Mode"` status pill from the top header to eliminate UI noise, while preserving authoritative repository-mode and connectivity detection in accessible tooltips.
- **Removed Sidebar Mode Indicator (`src/components/layout/AppSidebar.tsx`):** Removed the bottom-left `"Mode: PostgreSQL RLS"` text from the sidebar footer, retaining repository-mode detection in accessible attributes and maintaining a clean MITRE ATT&CK v14.1 reference.
- **Refined WORKSPACE Badge (`src/components/layout/AppHeader.tsx`):** Adjusted the `"WORKSPACE"` badge beside the brand mark with balanced horizontal spacing (`gap-2.5 sm:gap-3`), vertical alignment (`leading-none`, `self-center`), compact padding (`px-2 py-0.5`), and robust wrap and overlap prevention (`shrink-0`, `whitespace-nowrap`).

---

## [1.4.0] - 2026-11-07

### Added
- **Time Formatting Utility (`src/utils/timeUtils.ts`):** Introduced centralized time-formatting functions (`formatTimeIST`, `formatDateTimeIST`, `formatDateIST`) delivering user-facing timestamps in IST (Asia/Kolkata) while preserving UTC ISO-8601 strings in database records.
- **Responsive Workspace Navigation:** Enhanced `AppSidebar` with desktop collapse/expand toggle (`isCollapsed`) to an icon rail (`w-16`) and mobile overlay slide-out drawer with backdrop blur.
- **Mobile Header Navigation Trigger:** Added mobile hamburger menu button to `AppHeader` for viewport widths under 768px.

### Changed
- **Workspace Header Modernization (`src/components/layout/AppHeader.tsx`):**
  - Aligned styling with public site design identity: deep obsidian background (`dark:bg-[#070914]/90`), backdrop blur, purple glowing badge, and Poppins font heading.
  - Replaced raw UTC clock with live ticking IST clock (`formatTimeIST`) and UTC synchronization tooltip.
  - Integrated compact, truthful database status pill (`● PostgreSQL Live (RLS)` or `○ Local Demo Mode`) directly in the header, accurately reflecting repository mode.
  - Redesigned user profile dropdown menu with high-elevation backdrop blur (`z-50`), polished role tier badge, and "Visit Public Website" action positioned directly above "Sign Out".
- **Workspace Sidebar Refinements (`src/components/layout/AppSidebar.tsx`):**
  - Upgraded navigation items to `rounded-xl` buttons with glowing active states and multi-line label readability.
  - Preserved all 18 role-specific views across SOC Analyst, Security Engineer, IT Operations, and Super Admin.
  - Replaced bulky 90px bottom data provenance container with a streamlined 1-line architecture indicator.
- **Storage Banner Error-Only Filtering (`src/components/common/StorageNoticeBanner.tsx`):** Added `showErrorOnly` prop to suppress intrusive persistent storage banners during normal healthy operation, reserving alerts for actual database unreachable states.
- **Workspace Layout & Scrolling (`src/layouts/WorkspaceLayout.tsx`):** Resolved header/sidebar scrolling jitter by anchoring the header, allowing independent sidebar and main content scrolling, and eliminating unwanted horizontal overflow.
- **Common Button Modernization (`src/components/common/Button.tsx`):** Upgraded button corner geometry from rectangular 4px (`rounded`) to modern 12px (`rounded-xl`) with smooth gradient hover states.
- **Evaluation Role Simulator Polish (`src/components/layout/DevRoleSimulator.tsx`):** Harmonized testing panel geometry to `rounded-xl` with backdrop blur, maintaining strict local demo mode isolation.

---

## [1.3.0] - 2026-11-07

### Added
- **Retrieval-Augmented Generation (RAG) Engine:** Implemented server-side `CopilotKnowledgeRetriever` (`src/server/ai/copilotKnowledgeRetriever.ts`) providing evidence-grounded advisory responses using authorized Supabase knowledge tables and local repositories.
- **Role-Scoped Knowledge Stores:**
  - `soc_analyst`: Queries `public.soc_analyst_knowledge` (techniques, tactics, analytics, detection strategies, log sources) and alert telemetry with full private analyst notes.
  - `security_engineer`: Queries `public.security_engineer_knowledge` (mitigations, platforms, mapping types) and read-only alerts with private notes strictly redacted.
  - `it_operations`: Queries `public.it_operations_knowledge` (mitigations, platforms, tactics) and only assigned incident tasks and their linked alerts (with private notes strictly redacted).
  - `super_admin`: Platform governance and audit logs only; strictly denied access to operational alerts, telemetry, and remediation tasks.
- **Deterministic Citation IDs:** Added standardized citation badges for RAG evidence (e.g. `[KNOW-T1059.001-ANA-01]`, `[KNOW-T1059.001-M1038]`, `[ALERT-ALT-2026-1049]`, `[TASK-TSK-2026-001]`).
- **Prompt Evidence Grounding & Anti-Hallucination:**
  - Gemini system instructions updated to mandate grounding recommendations in retrieved records and citing bracketed Citation IDs.
  - Explicit absence-of-evidence handling: when no matching knowledge base records are found, the model is instructed to state the limitation and strictly never invent or hallucinate fake citations or Sigma rules.
- **Prompt Injection Defense:** Delimiter escaping (`sanitizeUntrustedContent`) on all retrieved knowledge fields and user prompts, converting `<` and `>` into HTML entities to eliminate prompt-boundary breakout attacks.
- **Dedicated Phase 2 Test Suite:** Added `src/test/copilotPhase2RagTest.ts` with 38 automated tests covering role-scoped retrieval, least-privilege boundary enforcement, private notes redaction, prompt injection immunity, router integration, and repository mode error handling.
- **NPM Test Scripts:** Added `"test:copilot:phase2": "tsx src/test/copilotPhase2RagTest.ts"` and unified `"test:copilot"` script in `package.json`.

### Changed
- **Repository Mode Selection & Integrity:** Ensured knowledge retrieval strictly honors the active repository mode:
  - In live Supabase mode: Queries PostgreSQL knowledge tables with RLS; live database query errors are explicitly communicated rather than silently falling back to mock data.
  - In local demo mode: Queries local repositories (`LocalMITRERepository`, `LocalAlertRepository`, `LocalAuditLogRepository`) without triggering unconfigured Supabase credentials errors.
- **Context Assembler Grounding:** `CopilotContextAssembler` wraps retrieved knowledge in `<untrusted_security_data type="retrieved_knowledge">` and communicates database errors accurately.
- **Copilot UI Citation Badges:** `CopilotDrawer.tsx` displays evidence citation badges (`retrievedCitations`) and auto-detected routing confidence tags.

---

## [1.2.0] - 2026-11-06

### Added
- **Automatic Intent and Context Detection:** Introduced `CopilotIntentDetector` (`src/server/ai/copilotIntentDetector.ts`) supporting automatic classification across 5 categories (`alert_triage`, `mitre_analysis`, `remediation_task`, `platform_health`, `general_soc`).
- **Entity Identification:** Automatic extraction of alert identifiers (`ALT-...`), incident task identifiers (`TSK-...`), and MITRE ATT&CK technique/tactic identifiers (`T1...`, `TA0...`) from natural language queries.
- **Ambiguous Query Handling:** Structured handling of ambiguous and generic queries with safe clarification guidance without evidence fabrication.
- **Safe React Markdown Renderer:** Implemented `CopilotMarkdown` (`src/components/copilot/CopilotMarkdown.tsx`) rendering headings, bold, italic, ordered/unordered lists, inline code, and copyable code blocks with 100% zero `dangerouslySetInnerHTML`. Neutralizes unsafe protocols (`javascript:`, `data:`).
- **Dedicated Phase 1 Test Suite:** Added `src/test/copilotPhase1AutomaticContextTest.ts` with 24 automated tests covering intent classification, ambiguous questions, independent role boundaries, dynamic model verification, and safe Markdown rendering.
- **NPM Script:** Added `"test:copilot:phase1": "tsx src/test/copilotPhase1AutomaticContextTest.ts"` to `package.json`.

### Changed
- **Removed Manual Threat Context Dropdown:** Completely removed the visible Threat Context dropdown from `CopilotDrawer.tsx`. Users no longer manually pre-select context scopes; the message input is immediately accessible.
- **Dynamic Model Display:** Header badge, welcome card, and synthesis status now dynamically reflect the active server model returned by `/api/copilot/status` (`gemini-3.1-flash-lite`, formatted via `formatModelDisplayName`). Hardcoded `GEMINI 3.8 FLASH` strings eliminated.
- **Independent Role Authorization:** Confirmed and verified that automatic intent detection never bypasses or alters role authorization. Super Admin operational alert/task queries strictly return HTTP 403 `ACCESS_DENIED`.
- **Copilot Status Payload:** Updated `CopilotBaseStatusResponse` in `src/server/ai/types.ts` and `copilotRouter.ts` to include active `model`.
- **Backend Test Suite:** Updated `copilotBackendTest.ts` to verify active `model` in status payloads (184 passed, 0 failed).

---

## [1.1.0] - 2026-11-06

### Changed
- **AI Copilot Default Model:** Changed default Gemini model from `gemini-3.8-flash` to `gemini-3.1-flash-lite` in `src/server/ai/geminiClient.ts`.
  - Fixes HTTP 502/503 errors caused by upstream capacity saturation during peak hours.
  - Preserves environment variable override (`COPILOT_MODEL`) in `.env` without requiring code changes.
  - Added public getter `getModelName()` on `GeminiCopilotService`.
  - Preserves strict no-automatic-fallback policy to prevent unverified model substitutions.
- **Router HTTP Status Preservation:** Updated `src/server/ai/copilotRouter.ts` catch block for `GeminiUnavailableError` to preserve `err.status` when it represents a valid HTTP error status (`400 <= status < 600`), falling back to 503 only when status is undefined or out of range.
  - Prevents upstream 502 Bad Gateway and 422 Unprocessable Entity errors from being masked as generic 503 Service Unavailable errors.
- **Error Code & Message Synchronization:** Aligned empty model response error handling across all layers:
  - Error code standardized to `'EMPTY_MODEL_RESPONSE'`.
  - Error message standardized to `"The AI Copilot model returned an empty advisory response. Please retry your query."`.
  - Synchronized across `src/server/ai/geminiClient.ts`, `src/server/ai/copilotRouter.ts`, and `src/hooks/useCopilot.ts`.
- **Environment Configuration:** Updated `.env.example` with `COPILOT_MODEL="gemini-3.1-flash-lite"` documentation and guidance.
- **Test Suites:**
  - Added Group 18 test suite (Tests 179–186) to `src/test/copilotBackendTest.ts` validating default model selection, environment override, option precedence, and router status preservation for 502 and 422 errors. Total passing backend tests: **181 passed, 0 failed**.
  - Updated `src/test/geminiSmokeReportingTest.ts` to assert default model `gemini-3.1-flash-lite`. Total passing tests: **5 passed, 0 failed**.
  - Updated `src/test/geminiLiveSmokeTest.ts` to test against the active configured model (`gemini-3.1-flash-lite`).

### Added
- **Requirements Specification:** Added `docs/REQUIREMENTS.md` defining implemented, partially implemented, planned, and unsupported features with comprehensive Copilot role restrictions and rate limits.
- **Live Smoke Verification:** Validated live connectivity to Google GenAI API with `gemini-3.1-flash-lite` (Stage 1 Config, Stage 2 Sanitization, Stage 3 Live Generation returning 200 OK in 5.3s).

---

## [1.0.0] - 2026-11-05

### Added
- **Initial Platform Architecture:** Full-stack CyberOps SOC alert triage and collaborative incident response platform.
- **SOC Analyst Workspace:** Alert queue with severity filtering, Sysmon Event ID investigation drawer, and immutable analyst notes.
- **Security Engineer Workspace:** MITRE ATT&CK v14.1 heatmap visualizer, Sigma detection workbench, and bidirectional detection improvement recommendations.
- **IT Operations Workspace:** Scoped incident task queue, host isolation containment actions, and dual-path task completion (Real Endpoint Remediation vs Synthetic Simulation Verification).
- **Super Admin Platform Governance:** Zero-operational-access architecture, user approval lifecycle, anti-self-approval database triggers, and 31-metric aggregate RPC (`public.get_reference_datasets_summary()`).
- **Cryptographic Security:** PostgreSQL Row-Level Security, WORM audit trail triggers, and one-time bootstrap script (`scripts/bootstrapAdmin.ts`).
- **Server-Side AI Copilot:** Express-mediated `@google/genai` integration with role-scoped prompt assembly, token rate limiting (10 req/min), platform concurrency throttling (max 5), and automated credential redaction.
