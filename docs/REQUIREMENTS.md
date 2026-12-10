# KRYPTRION — Requirements Specification & Implementation Status

**Document Version:** 1.4.6  
**Last Updated:** 2026-11-15  
**Platform:** KRYPTRION AI SOC Alert Triage and Incident Response Platform  
**Author / Lead:** AI Data Engineer — Rishik Arjula  
**Repository:** [https://github.com/RishikArjula/cyberops-soc-ai](https://github.com/RishikArjula/cyberops-soc-ai)

---

## 1. Executive Summary & Purpose

This document provides a comprehensive, verified specification of functional and non-functional requirements for the **KRYPTION** cyber defense platform. It explicitly classifies features according to their actual implementation state:
- **Implemented:** Fully coded, tested, and operationally verified in the codebase.
- **Partially Implemented:** Functional within a defined, scoped boundary (e.g., supported Sigma fields or dual-mode repositories).
- **Planned (v2.0):** Architectural roadmap features designed for future production milestones.
- **Unsupported (By Design):** Anti-features and security constraints intentionally excluded to preserve zero-trust integrity.

---

## 2. Feature Implementation Status Matrix

| Module / Requirement | Classification | Primary Code References | Verification Status |
|---|---|---|---|
| **Deterministic Alert Triage** | Implemented | `src/services/deterministicTriageService.ts` | Verified |
| **SOC Alert Queue & Filtering** | Implemented | `src/components/analyst/AlertQueueView.tsx` | Verified |
| **Immutable Analyst Notes** | Implemented | `supabase/migrations/*`, `src/components/analyst/` | Verified (Triggers) |
| **Incident Task Delegation** | Implemented | `src/components/analyst/AlertDetailDrawer.tsx` | Verified |
| **IT Ops Task Remediation** | Implemented | `src/components/it-operations/TaskRemediationView.tsx` | Verified |
| **Dual-Path Task Completion** | Implemented | `src/components/it-operations/TaskCompletionModal.tsx` | Verified (Real vs Synthetic) |
| **Endpoint Host Containment** | Implemented | `src/services/endpointInventoryService.ts` | Verified (Simulated) |
| **MITRE ATT&CK Matrix (v14.1)** | Implemented | `src/components/security-engineer/MitreMatrixView.tsx` | Verified (14 Tactics) |
| **Detection Improvement Recs** | Implemented | `src/repositories/supabase/SupabaseDetectionRecommendationRepository.ts` | Verified |
| **Super Admin Platform Governance** | Implemented | `src/components/admin/UserManagementView.tsx` | Verified |
| **31-Metric Aggregate RPC** | Implemented | `supabase/migrations/20261031021500_...sql` | Verified (STABLE SECURITY DEFINER) |
| **WORM Audit Trail & Export** | Implemented | `src/services/auditExportService.ts` | Verified (CSV/JSON & Triggers) |
| **Cryptographic Row-Level Security** | Implemented | `supabase/migrations/20261015000000_...sql` | Verified (PostgreSQL RLS) |
| **Server-Side AI Copilot (RAG & Intent)** | Implemented | `src/server/ai/`, `src/hooks/useCopilot.ts` | Verified (`gemini-3.1-flash-lite`, RAG Phase 2) |
| **Role-Scoped Knowledge Stores** | Implemented | `src/server/ai/copilotKnowledgeRetriever.ts` | Verified (Live Supabase + Local Demo) |
| **Modern Workspace Shell & Nav** | Implemented | `src/components/layout/`, `src/utils/timeUtils.ts` | Verified (Phase 3 Layout Modernization) |
| **Public CyberOps Portal (4 Roles & 6 Capabilities)** | Implemented | `src/components/public/` | Verified (Phase 2A Content Corrections) |
| **Public Navigation & Responsive Shell (Sticky & Mobile)** | Implemented | `src/components/public/PublicHeader.tsx`, `src/components/public/PublicFooter.tsx` | Verified (Phase 2B Navigation & Mobile) |
| **Light & Dark Theme Readability** | Implemented | `src/components/it-operations/`, `src/components/analyst/`, `src/components/security-engineer/` | Verified (Phase 4 Theme Standardization) |
| **Controlled Synthetic Simulation** | Implemented | `src/services/simulatedDetectionEngine.ts` | Verified (T1047, T1053.005, T1486) |
| **Sigma Rule Engine** | Partially Implemented | `src/services/detectionRuleService.ts` | Scoped (Event ID, Image, CommandLine) |
| **Dual Storage (Live vs Local)** | Partially Implemented | `src/repositories/index.ts` | Dual-mode (Supabase live / Local fallback) |
| **Isolated Staging Environment (`KRYPTRION_ENV=staging`)** | Implemented | `src/server/env/environmentLoader.ts`, `vite.config.ts`, `server.ts`, `scripts/bootstrapAdmin.ts` | Verified (Local Isolation Tests & Build; Live Staging Pending) |
| **Live SIEM Agent / WEF Ingestion**| Planned (v2.0) | N/A | Roadmap |
| **Multi-Tenant DB Partitioning** | Planned (v2.0) | N/A | Roadmap |
| **pgvector Embeddings Indexing** | Planned (v2.0) | N/A | Roadmap (Vector search over historical incidents) |
| **Client-Side AI Execution** | Unsupported | N/A | Forbidden by Design (Zero Client Leakage) |
| **Super Admin Operational Access** | Unsupported | `supabase/migrations/20261015000000_...sql` | Forbidden by Design (Least Privilege) |
| **User Self-Approval / Elevation** | Unsupported | `trg_protect_user_profile_mutation` | Forbidden by Design (Anti-Tamper) |

---

## 3. Implemented Functional Requirements

### 3.1 SOC Analyst Workspace (`/analyst`)
- **REQ-SOC-01 (Triage Queue):** Analysts can view, sort, search, and filter alerts by severity (`critical`, `high`, `medium`, `low`, `informational`), status (`new`, `in_triage`, `escalated`, `resolved`, `false_positive`), MITRE tactic, and confidence score.
- **REQ-SOC-02 (Telemetry Investigation):** Detailed slide-out drawer rendering Sysmon Event IDs (Event ID 1 Process Creation, Event ID 3 Network Connection, Event ID 10 Process Access, Event ID 11 File Creation), process hierarchy tree, and source/destination IP pairings.
- **REQ-SOC-03 (Immutable Notes):** Analysts can append investigation findings. Database triggers prohibit updating or deleting notes once submitted.
- **REQ-SOC-04 (Task Creation):** Analysts can create remediation tasks assigned to `it_operations`, specifying target asset hostname, priority, and recommended containment steps.
- **REQ-SOC-05 (Authorized Simulation & Persistence):** SOC Analysts can inject controlled synthetic Windows events for T1047 (WMI), T1053.005 (Scheduled Task), and T1486 (Data Encrypted for Impact), which invoke `alertRepo.addSimulatedAlert()` to persist alerts into Supabase with live feedback.

### 3.2 Security Engineer Workspace (`/engineer`)
- **REQ-ENG-01 (MITRE Matrix Visualization):** Interactive heatmap covering 14 MITRE ATT&CK enterprise tactics with rule coverage analytics and gap identification.
- **REQ-ENG-02 (Detection Rule Workbench):** Sigma YAML drafting interface with syntax validation, logsource binding, and detection condition matching.
- **REQ-ENG-03 (Local Simulation Preview):** Synthetic event testing strictly isolated to the browser memory (`SIMULATED — LOCAL PREVIEW`). Never calls persistence or mutates the database.
- **REQ-ENG-04 (Bidirectional Recommendations):** Workflow for proposing detection improvements to SOC Analysts. SOC Analysts review, accept, reject, or request clarification before rules are marked active.

### 3.3 IT Operations Workspace (`/it-operations`)
- **REQ-ITO-01 (Scoped Task Access):** IT Operators can view and manage tasks assigned specifically to `it_operations`.
- **REQ-ITO-02 (Scoped Alert Visibility):** Cryptographic RLS guarantees IT Operators only see alerts linked to their assigned remediation tasks via `public.get_it_ops_assigned_alert_ids()`.
- **REQ-ITO-03 (Dual-Path Task Completion):**
  - *Path A (Real Endpoint Remediation):* Requires operator attestation confirming physical or remote network containment actions were performed.
  - *Path B (Synthetic Simulation Verification):* Explicitly documents that only simulated/synthetic evidence was reviewed without performing live changes on physical hosts.
- **REQ-ITO-04 (Endpoint Asset Inventory):** Simulated network isolation and host status management with automatic audit trail recording.

### 3.4 Super Admin Platform Governance (`/admin`)
- **REQ-ADM-01 (Zero Operational Access):** Super Admins have zero visibility into operational security alerts, raw telemetry, or analyst investigation notes (enforced at PostgreSQL RLS and UI layers).
- **REQ-ADM-02 (User Governance):** Review user registrations, approve or reject accounts, assign roles (`soc_analyst`, `security_engineer`, `it_operations`), or disable active accounts.
- **REQ-ADM-03 (Anti-Self-Approval):** Admins cannot approve their own accounts or alter their own roles (`trg_protect_user_profile_mutation`).
- **REQ-ADM-04 (Last Admin Protection):** Database triggers prevent demoting, disabling, or deleting the final remaining Super Admin.
- **REQ-ADM-05 (Aggregated Metrics RPC):** Super Admins monitor platform health via `public.get_reference_datasets_summary()`, which returns 31 aggregate statistics across knowledge tables without exposing sensitive row data.
- **REQ-ADM-06 (WORM Audit Trail Management):** View and export tamper-evident audit logs across platform operations.

### 3.5 Modern Enterprise Workspace Shell & Navigation UI
- **REQ-NAV-01 (Clean Header Architecture):** Obsidian glass navbar with live ticking IST clock (UTC+05:30) and UTC reference tooltip. Redundant visual database mode pills removed to avoid UI noise while maintaining authoritative persistence monitoring in accessible tooltips.
- **REQ-NAV-02 (Brand & WORKSPACE Badge):** Neatly aligned brand title and compact WORKSPACE badge with horizontal gap spacing (`gap-2.5 sm:gap-3`), vertical alignment (`leading-none`, `self-center`), compact padding (`px-2 py-0.5`), and robust wrap prevention (`shrink-0`, `whitespace-nowrap`).
- **REQ-NAV-03 (Sidebar Provenance & Collapsible Rail):** Desktop toggleable icon rail (`w-16` / `w-64`) and responsive mobile drawer. Bottom-left redundant mode indicator removed, keeping clean MITRE ATT&CK v14.1 reference and active repository-mode detection in accessible attributes.
- **REQ-NAV-04 (Storage Notice Suppression):** Repetitive healthy storage banners suppressed from normal workflows (`showErrorOnly={true}`), reserving intrusive alerts strictly for real connectivity failures.
- **REQ-NAV-05 (Profile Menu & Public Navigation):** Elevated z-50 user menu with avatar, callsign, role security tier, granted RBAC rule count, direct "Visit Public Website" access (without signing out), and secure sign-out.

### 3.6 Public CyberOps Portal & Marketing Alignment (Phase 2A)
- **REQ-PUB-01 (Standardized Enterprise Identity):** Standardized platform name as **KRYPTION** across public headers, modals, footers, and view components.
- **REQ-PUB-02 (Full Four-Role Coverage):** Public overview pages (`HomePage.tsx` and `AboutPage.tsx`) explicitly detail all four operational personas—SOC Analyst, Security Engineer, IT Operations, and Super Admin—with transparent disclosure of Super Admin's zero operational alert visibility under RLS.
- **REQ-PUB-03 (Accurate Six-Card Core Capabilities):** Features page (`FeaturesPage.tsx`) exclusively highlights genuinely implemented capabilities:
  1. *Alert Triage & Investigation:* Sysmon process lineage, IP correlation, and immutable notes.
  2. *Deterministic Triage Engine:* Sub-second regex matching and known adversary heuristics.
  3. *MITRE ATT&CK Defense Coverage:* 14-tactic heatmap, Sigma drafting, and detection tuning.
  4. *Incident Recovery Tasks:* Operator task delegation with real remediation and synthetic verification tracks.
  5. *Containment Audit Trail:* Host isolation, simulated quarantine, and tamper-evident WORM exports.
  6. *AI Copilot & RAG:* Role-scoped Gemini assistant grounded in live PostgreSQL knowledge bases.
- **REQ-PUB-04 (Marketing Claim Hygiene):** Unimplemented Network Telemetry correlation removed from public marketing copy; future live SIEM & WEF ingestion correctly positioned as roadmap milestones.
- **REQ-PUB-05 (Cohesive Versioning Specification):** Clarified versioning scheme denoting production engine baseline (`Platform v1.4.2`) alongside the current frontend experience (`Prototype UI v2.0`).
- **REQ-PUB-06 (Persistent Fixed Header & Scroll Transition - Phase 2B):** Header anchors reliably at `fixed top-0 left-0 right-0 w-full z-50` with an exact 64px (`h-16 w-full shrink-0`) layout flow spacer directly in normal document flow, preventing content overlap and layout shifts across all public pages (Home, Features, About, Contact). A passive scroll listener (`window.scrollY > 12`) transitions background from subtle translucency (`bg-white/80 dark:bg-[#060814]/75`) to higher opacity (`bg-white/95 dark:bg-[#060814]/95`) with enhanced border contrast and soft elevation shadow (`shadow-md dark:shadow-[0_8px_30px_rgba(0,0,0,0.65)]`). Ancestor containers utilize modern `overflow-x-clip` rather than `overflow-x-hidden` to maintain uninterrupted viewport scroll chaining.
- **REQ-PUB-07 (Constrained Mobile Navigation Drawer - Phase 2B):** Mobile dropdown menu rendered at `absolute top-full left-0 right-0 z-50` with viewport height constraint (`max-h-[calc(100vh-4rem)]`), smooth independent vertical scrolling (`overflow-y-auto overscroll-contain`), click-outside backdrop overlay (`z-40`), Escape key dismissal, automatic route-change dismissal, touch target height ($\ge 44\text{px}$), and unobstructed access to registration and login CTAs across compact portrait and landscape screens.
- **REQ-PUB-08 (Responsive Footer Architecture & Role Integrity - Phase 2B):** Footer layout upgraded to a responsive 4-column structure (`grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-8 lg:gap-10`). Operational Roles documented with structured titles and scope descriptions without inventing fake role routes. Navigation links reinforced with keyboard focus rings (`focus-visible:ring-1 focus-visible:ring-purple-400`).

---

## 4. AI Security Copilot Requirements & Specifications

### 4.1 Architecture & Role Restrictions
- **Zero Client Leakage:** The browser application never loads `@google/genai` or API keys. All queries route through Express `POST /api/copilot/chat` using `XMLHttpRequest` in `src/services/copilotClientService.ts` to avoid preview iframe `window.fetch` wrapper interference while preserving same-origin paths and Supabase Bearer JWT headers.
- **UI Role Simulator Separation:** `DevRoleSimulator` (`src/components/layout/DevRoleSimulator.tsx`) is hidden whenever `isSupabaseConfigured()` is `true` and only updates client persona state in offline dev demo mode (`DEMO_PERSONAS`). It never mints JWTs and cannot bypass server verification (`401 DEMO_MODE_AUTHENTICATION_UNAVAILABLE`).
- **Role Isolation:** The backend derives the caller's role authoritatively from `user_profiles` based on the cryptographically validated Supabase JWT using request-scoped Supabase clients under RLS:
  - `soc_analyst`: Context scoped to alert triage, process lineage, and suspicious network flows (`soc_analyst_knowledge`). Denied `platform_health` (`403 ACCESS_DENIED`).
  - `security_engineer`: Context scoped to MITRE coverage, Sigma syntax, and detection tuning (`security_engineer_knowledge`), plus read-only alerts with private notes redacted. Denied `platform_health` (`403 ACCESS_DENIED`).
  - `it_operations`: Context scoped to asset containment, assigned incident tasks, and linked alerts (`it_operations_knowledge`), with private analyst notes stripped. Denied unassigned alerts and `mitre_analysis` (`403 ACCESS_DENIED`).
  - `super_admin`: Context scoped strictly to platform health, rate limits, and WORM `audit_logs` governance. Denied operational alerts and remediation tasks (`403 ACCESS_DENIED`).
- **Proxy 403 Interception Note:** Under preview reverse proxies enabling `proxy_intercept_errors on` with `error_page 403 = /forbidden.html`, Express's JSON `403 ACCESS_DENIED` body is replaced by an 89-byte `text/html` `403 Forbidden` page before reaching the browser while still preserving fail-closed HTTP `403` enforcement.
- **Advisory Disclaimers:** Every response is explicitly flagged with `isAdvisory: true` and the required banner: `"AI Copilot analysis is strictly advisory and requires human verification before operational action."`

### 4.2 Rate Limiting & Concurrency Controls
- **User Rate Limit:** Sliding window enforcing a maximum of 10 requests per minute per user. Returns HTTP 429 (`TOO_MANY_REQUESTS`) with a `Retry-After` header when exceeded.
- **Platform Concurrency Limit:** Global limiter restricting concurrent Gemini requests to a maximum of 5 across all users. Excess concurrent requests return HTTP 503 (`COPILOT_UNAVAILABLE`).
- **Request Payload Limit:** Prompts exceeding 2,000 characters are rejected with HTTP 400 (`INVALID_PROMPT`).

### 4.3 Model Configuration & Precedence
- **Default Model:** `gemini-3.1-flash-lite` (selected for sub-second latency, high availability, and resilience under peak loads).
- **Environment Override:** Configurable via `COPILOT_MODEL` in `.env` without requiring code changes.
- **Option Precedence:**
  1. Explicit runtime options passed to `GeminiCopilotService({ model: '...' })`.
  2. Environment variable `process.env.COPILOT_MODEL`.
  3. Default fallback: `'gemini-3.1-flash-lite'`.
- **No Automatic Fallback:** Automatic model fallback is intentionally disabled to avoid masking model outages or unpredictable response behavior.

### 4.4 Error Status Preservation & Aligned Error Codes
- **Status Preservation:** When `geminiClient.ts` throws `GeminiUnavailableError(message, status, code)`, `copilotRouter.ts` preserves `err.status` if it is a valid HTTP status code (`400 <= status < 600`), falling back to 503 only when status is undefined or out of range.
- **Aligned Empty Response Handling:**
  - When the model returns empty candidates, empty parts, or whitespace-only text:
    - Error Code: `'EMPTY_MODEL_RESPONSE'`
    - HTTP Status: `502 Bad Gateway`
### 4.5 Automatic Intent and Context Detection (Copilot Phase 1)
- **Removal of Manual Context Dropdown:** The manual Threat Context selector is completely removed from the UI. Users no longer need to choose a scope before submitting a query.
- **Automated Intent Classification:** `CopilotIntentDetector` parses natural language prompts across 5 operational categories:
  - `alert_triage`: Matches explicit alert IDs (`ALT-...`) or telemetry artifacts (Sysmon Event ID 1/3/10/11, `procdump`, `lsass`, command lines, process lineage).
  - `mitre_analysis`: Matches technique IDs (`T1...`), tactic IDs (`TA0...`), Sigma rule syntax, or detection coverage keywords.
  - `remediation_task`: Matches task IDs (`TSK-...`), host containment, isolation, patching, or quarantine keywords.
  - `platform_health`: Matches platform diagnostics, WORM audit trails, rate limits, or governance policies.
  - `general_soc`: Categorizes cybersecurity principles, threat intelligence, and conceptual guidance.
- **Entity Extraction Priority:** Explicit alert IDs, task IDs, or MITRE technique IDs found in prompt text take precedence. When absent, the detector inspects the active workspace context (e.g., opened alert).
- **Ambiguous Query Handling:** Queries lacking identifiable entities or category keywords (e.g., "help", "status", "investigate") default safely to `general_soc` with `isAmbiguous: true` and actionable clarification guidance. Fake alerts, tasks, or evidence are strictly never fabricated.
- **Independent Role Authorization Invariant (CRITICAL):** Intent detection is strictly a classification tool and NEVER alters or elevates permissions. `CopilotContextAssembler` evaluates server-side user roles independently:
  - `super_admin`: Strictly denied access to operational alerts and incident tasks (returns HTTP 403 `ACCESS_DENIED`).
  - `it_operations`: Scoped strictly to assigned incident tasks and their associated alerts; forbidden from MITRE engineering.
  - `security_engineer`: Read-only access to alerts with private analyst notes redacted.
  - `soc_analyst`: Authorized access to alert triage and private investigation notes.

### 4.6 Safe Markdown Rendering & Dynamic Model UI Indicator
- **Zero dangerouslySetInnerHTML:** All model responses are parsed into native React elements (`CopilotMarkdown`), guaranteeing standard React string escaping and 100% immunity to XSS and script injection.
- **Protocol Neutralization:** Links strictly permit `http:` and `https:` protocols. Unsafe protocols (`javascript:`, `data:`, `vbscript:`) are neutralized to plain text.
- **Dynamic Model Indicator:** The Copilot header badge, welcome greeting, and loading indicators dynamically reflect the active model returned by `/api/copilot/status` (`gemini-3.1-flash-lite`), eliminating all hardcoded static model strings.

### 4.7 Retrieval-Augmented Generation (RAG) Architecture (Copilot Phase 2)
- **Role-Scoped Grounded Knowledge Retrieval:** `CopilotKnowledgeRetriever.ts` fetches domain-specific context from PostgreSQL tables and MITRE registries based on the authenticated user's role:
  - `soc_analyst`: Queries `soc_analyst_knowledge` (triage guidelines, evidence parsing, escalation playbooks), `alerts` (with full analyst notes), `incident_tasks`, and MITRE techniques.
  - `security_engineer`: Queries `security_engineer_knowledge` (Sigma validation, rule coverage, evasion vectors, MITRE ATT&CK mapping), MITRE tactics/techniques, and read-only alerts with private analyst notes strictly redacted.
  - `it_operations`: Queries `it_operations_knowledge` (containment steps, recovery playbooks, Sysmon configurations), assigned `incident_tasks`, and strictly linked containment alerts.
  - `super_admin`: Operational alert and task retrieval is strictly blocked (returns HTTP 403 / denied). Super Admin queries are limited to platform health, WORM `audit_logs`, and system governance.
- **Dual-Mode Persistence Separation:**
  - *Live Mode (`repos.isLive === true`):* Queries real PostgreSQL tables (`soc_analyst_knowledge`, `it_operations_knowledge`, `security_engineer_knowledge`, `alerts`, `incident_tasks`). If Supabase credentials are missing or the database query fails, an explicit error is thrown and reported to the model as unretrievable context. Silent fallback to local demo data in live mode is strictly prohibited.
  - *Local Mode (`repos.isLive === false`):* Queries in-memory repositories (`mitreRepo`, `alertRepo`, `auditRepo`) without ever invoking `getSupabaseClient()`, preventing unconfigured client errors.
- **Prompt Injection Defense & Delimiter Wrapping:**
  - All retrieved knowledge is encapsulated inside `<untrusted_security_data type="retrieved_knowledge">` XML boundaries.
  - Delimiter and instruction sanitization strips prompt-breaking markers (e.g., `</untrusted_security_data>`, `[SYSTEM INSTRUCTION]`, `<script>`).
- **Deterministic Citation IDs:**
  - Every retrieved record receives a deterministic bracketed Citation ID:
    - Knowledge items: `[KNOW-{role}-{index}]`
    - Operational alerts: `[ALERT-{alertId}]`
    - Remediation tasks: `[TASK-{taskId}]`
    - Audit logs: `[AUDIT-{logId}]`
  - Upstream prompt instructions enforce referencing evidence using these exact citation tags.
- **Absence of Evidence Enforcement:**
  - When knowledge stores return zero matching records, the context assembler injects explicit negative constraints: *"If no retrieved knowledge supports a claim, explicitly state that operational evidence was not found. Never invent, hallucinate, or assume ungrounded operational data."*
- **UI Evidence Badges:**
  - The Copilot drawer displays retrieved citation tags (e.g., `[KNOW-IT_OPERATIONS-0]`, `[ALERT-ALT-2026-1048]`) and automatic intent confidence chips above response messages.

---

## 5. Partially Implemented Features & Scoping

### 5.1 Sigma Rule Evaluation Engine
- **Current Scope:** The simulation evaluator (`src/services/simulatedDetectionEngine.ts`) implements deterministic matching against specific supported Sigma fields:
  - `logsource.product` (e.g., `windows`)
  - `logsource.service` (e.g., `sysmon`, `security`)
  - `detection.selection.EventID` (integer Event ID equality; mismatches cause rule failure)
  - `detection.selection.Image` (case-insensitive substring or executable match)
  - `detection.selection.CommandLine` (case-insensitive substring match)
- **Scoping Invariant:** The platform does **not** claim full Sigma standard compatibility. Complex conditions (`1 of selection_*`, regex patterns, modifier expansions like `|endswith` or `|base64offset`) are not yet implemented and are deferred to v2.0.

### 5.2 Repository Architecture (Dual Persistence Mode & Environment Isolation)
- **Live Supabase Repositories:** Active when `VITE_SUPABASE_URL` and valid public keys (`VITE_SUPABASE_ANON_KEY` or `VITE_SUPABASE_PUBLISHABLE_KEY`) are present, executing real PostgreSQL queries with RLS. Backend services (`copilotAuth.ts`, `accountActivityService.ts`) additionally support `SUPABASE_URL` as primary URL with `VITE_SUPABASE_URL` fallback (see [ENVIRONMENT_CONFIGURATION.md](./ENVIRONMENT_CONFIGURATION.md)).
- **Local In-Memory Repositories:** Active in default development builds (`KRYPTRION_ENV` unset) when unconfigured, enabling local evaluation without cloud dependencies; production builds (`import.meta.env.PROD`) and explicit staging startups (`KRYPTRION_ENV=staging`) fail closed when unconfigured.
- **Scoping Invariant:** Security Engineer simulations are strictly local in both modes; only SOC Analysts can persist synthetic events.

---

## 6. Planned Features (Version 2.0 Roadmap)

1. **Live SIEM Agent & WEF Stream Ingestion:**
   - Ingest live Windows Event Forwarding (WEF), Syslog, and Kafka event streams via authenticated ingestion gateways.
2. **Multi-Tenant Database Partitioning:**
   - Tenant isolation via PostgreSQL row tenant IDs or dedicated schemas for Managed Security Service Providers (MSSPs).
3. **Retrieval-Augmented Generation (RAG) over Investigation Notes:**
   - Vector database integration (`pgvector`) to index past resolved incidents, enabling semantic search and historical correlation in the Copilot.
4. **Native Full-Specification Sigma Compiler:**
   - Full AST-based Sigma YAML parser supporting multi-selection logic and all standard Sigma field modifiers.
5. **Hardware Security Key (FIDO2 / WebAuthn) Governance:**
   - Multi-factor authentication for Super Admin platform approvals.

---

## 7. Unsupported Features (Forbidden by Architectural Design)

1. **Client-Side AI Model Execution:**
   - *Rationale:* Exposing API keys in client JavaScript or processing raw logs directly from the browser violates basic enterprise security practices.
2. **Super Admin Operational Alert Access:**
   - *Rationale:* Zero-trust least privilege mandates that platform operators managing user accounts cannot inspect sensitive security telemetry or customer incident investigations.
3. **Administrative Self-Approval:**
   - *Rationale:* Database triggers strictly forbid users from elevating their own privileges or approving their own account requests.
4. **Mutating or Deleting WORM Records:**
   - *Rationale:* Audit logs, analyst notes, and recommendation history are Write-Once-Read-Many. Database triggers raise exceptions on any `UPDATE` or `DELETE` attempt.
5. **Unvalidated Endpoint Containment:**
   - *Rationale:* Containment actions must be accompanied by explicit operator attestation or synthetic simulation disclosure.

---

## 8. Non-Functional Requirements

### 8.1 Security & Cryptography
- HTTPS / TLS 1.3 encryption in transit for all client-to-server and server-to-upstream communication.
- Cryptographic JWT verification with role validation on every protected API endpoint.
- Automated secret scrubbing before AI advisory text is delivered to the client.
- **Backend Supabase URL Precedence, Key Compatibility & Fail-Closed Validation:** All backend and server startup checks (`src/server/env/environmentLoader.ts`, `src/server/ai/copilotAuth.ts`, `src/server/activity/accountActivityService.ts`) resolve `SUPABASE_URL` first and `VITE_SUPABASE_URL` as fallback, normalize/validate URLs (rejecting placeholders, non-HTTP(S) schemes, embedded credentials, query strings, and hash fragments), prevent cross-project JWT keys from shadowing matching keys, and fail closed without exposing secrets when configuration is invalid or when `SUPABASE_URL` and `VITE_SUPABASE_URL` conflict across project hosts.
- **Default Production Target & Optional Staging Isolation (`KRYPTRION_ENV`):** Normal development startup (`npm run dev` -> `tsx server.ts`) defaults to the Production configuration (`onmwasyzmijazlgpzot`) via runtime environment / `.env` without loading `.env.staging*`. Optional staging mode is activated solely via explicit `KRYPTRION_ENV=staging` (unrecognized values fail closed), isolates `.env.staging*` loading from `.env` / `.env.bootstrap`, disables Vite auto-env scanning (`envDir: false`, `envPrefix: 'VITE_'`), blocks server-only secrets and sensitive key patterns from public/client staging configuration, enforces exact normalized staging origin parity (`https://jeotpwugwxrpgnpnnlqj.supabase.co`), and locks `bootstrap:admin:staging` to `--confirm-project=jeotpwugwxrpgnpnnlqj`. Full details are specified in [ENVIRONMENT_CONFIGURATION.md](./ENVIRONMENT_CONFIGURATION.md).

### 8.2 Reliability, Availability & Deployment Isolation
- Dev server binds to `PORT=3000` with graceful error recovery.
- Copilot fallback to `gemini-3.1-flash-lite` provides resilient sub-second threat analysis even during upstream peak demand.
- **Fail-Closed Runtime & Separate Build Artifacts:** Express serves default production assets from `dist/` (`npm run build` / `npm start`) and optional isolated staging assets from `dist-staging/` (`npm run build:staging` / `npm run start:staging`). Default mode validates URL parity when configured while preserving offline development demo mode when unset; explicit staging mode validates staging URL parity before mounting routes or Vite middleware. Staging npm scripts require a POSIX shell (Linux/macOS/Cloud Run; Windows CMD and PowerShell are unsupported). See [ENVIRONMENT_CONFIGURATION.md](./ENVIRONMENT_CONFIGURATION.md).

### 8.3 Performance & Latency
- Alert triage queue initial render < 200 ms.
- Synthetic event simulation evaluation < 50 ms.
- Copilot response latency < 3,000 ms with `gemini-3.1-flash-lite`.
- Aggregate reference dataset RPC execution < 300 ms across 31 metrics.
