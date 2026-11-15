# KRYPTION — AI SOC Alert Triage and Incident Response Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Runtime: Node.js 22+](https://img.shields.io/badge/Node.js-22%2B-green.svg)](https://nodejs.org/)
[![Framework: React 19](https://img.shields.io/badge/React-19.0-61dafb.svg)](https://react.dev/)
[![Database: Supabase PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL%20(Supabase)-3ecf8e.svg)](https://supabase.com/)
[![AI Engine: Google Gemini GenAI](https://img.shields.io/badge/AI-Google%20GenAI%20SDK-4285F4.svg)](https://ai.google.dev/)
[![Tailwind CSS: v4](https://img.shields.io/badge/Tailwind_CSS-v4.3-38bdf8.svg)](https://tailwindcss.com/)

> **GitHub Repository:** [https://github.com/RishikArjula/cyberops-soc-ai](https://github.com/RishikArjula/cyberops-soc-ai)  
> **Role & Author:** AI Data Engineer — Rishik Arjula  
> **Target Audience:** Evaluators, Security Engineers, SOC Managers, and Platform Developers

---

## Table of Contents

1. [Project Title and Overview](#1-project-title-and-overview)
2. [Problem Statement](#2-problem-statement)
3. [Project Objectives](#3-project-objectives)
4. [Key Features Actually Implemented](#4-key-features-actually-implemented)
5. [Technology Stack](#5-technology-stack)
6. [System Architecture](#6-system-architecture)
7. [Application Workflow](#7-application-workflow)
8. [Role-Based Access and Permissions](#8-role-based-access-and-permissions)
9. [Database Architecture](#9-database-architecture)
10. [Database Tables and Their Purposes](#10-database-tables-and-their-purposes)
11. [SQL Schema and Migration Information](#11-sql-schema-and-migration-information)
12. [Backend API Documentation](#12-backend-api-documentation)
13. [AI Integration (Google GenAI Copilot)](#13-ai-integration-google-genai-copilot)
14. [Project Folder Structure](#14-project-folder-structure)
15. [Prerequisites](#15-prerequisites)
16. [Installation Instructions](#16-installation-instructions)
17. [Environment Variable Configuration](#17-environment-variable-configuration)
18. [Development Commands](#18-development-commands)
19. [Production Build Instructions](#19-production-build-instructions)
20. [Database Setup Instructions](#20-database-setup-instructions)
21. [Security Measures](#21-security-measures)
22. [Testing and Verification Instructions](#22-testing-and-verification-instructions)
23. [Deployment Information](#23-deployment-information)
24. [Screenshots & Visual Interface Layouts](#24-screenshots--visual-interface-layouts)
25. [Known Limitations and Pending Features](#25-known-limitations-and-pending-features)
26. [Future Improvements](#26-future-improvements)
27. [Author and Project Contribution Information](#27-author-and-project-contribution-information)

---

## 1. Project Title and Overview

**KRYPTION** is a full-stack, enterprise-grade AI Security Operations Center (SOC) Alert Triage, Incident Response, and Collaborative Defense Platform. Engineered with zero-trust architectural principles, KRYPTION bridges the operational divide between SOC Analysts, Detection Engineers, IT Operations Personnel, and Platform Administrators.

The platform provides deterministic threat triage, synthetic attack event simulation mapped to MITRE ATT&CK v14.1, bidirectional engineering feedback loops, endpoint host containment, cryptographic Row-Level Security (RLS), tamper-evident Write-Once-Read-Many (WORM) audit trails, and a server-side AI Security Copilot powered by the official `@google/genai` TypeScript SDK.

---

## 2. Problem Statement

Modern enterprise Security Operations Centers face four structural vulnerabilities:
1. **Alert Fatigue & Sifting Overload:** SOC teams process thousands of raw alerts daily, leading to analyst burnout and missed multi-stage intrusions.
2. **Operational Silos:** SOC Analysts triage alerts, but remediation is executed by IT Operations, and detection rule tuning is handled by Security Engineers. Lack of cross-functional tracking results in delayed containment and recurrent detection blind spots.
3. **Overprivileged Administrative Risks:** In traditional SIEM/SOAR tools, platform administrators often have unrestricted read access to sensitive alert payloads, customer PII, and raw telemetry, violating the principle of least privilege.
4. **Unsafe AI Implementations:** Adding client-side LLM integrations exposes API credentials in browser bundles, enables prompt-injection attacks via raw log strings, and hallucinate unverified remediation actions without audit accountability.

---

## 3. Project Objectives

- **Automated Deterministic Triage:** Deliver sub-second rule evaluation and severity categorization across multi-source security events.
- **Strict Role-Based Least Privilege:** Enforce cryptographic database-level and application-level isolation across four operational personas (`soc_analyst`, `security_engineer`, `it_operations`, `super_admin`).
- **Complete Incident Remediation Lifecycle:** Enable end-to-end task delegation from alert investigation to endpoint containment, with separate validation pathways for authentic intrusions versus synthetic simulations.
- **Collaborative Detection Engineering:** Provide a structured recommendation exchange between Security Engineers and SOC Analysts for Sigma rule authoring and mitigation coverage.
- **Zero-Leakage Server-Side AI:** Implement a strictly advisory AI Copilot with token-level rate limiting, concurrency management, automated secret redaction, and prompt isolation.
- **Tamper-Evident WORM Audit Logging:** Guarantee that all security decisions, containment actions, and user governance approvals are immutably logged and mathematically verifiable.

---

## 4. Key Features Actually Implemented

### A. SOC Analyst Workspace
- **Real-Time Alert Queue:** Filtering by severity, MITRE tactic, status (`new`, `in_triage`, `escalated`, `resolved`, `false_positive`), and confidence score.
- **Deterministic Triage Engine:** Automatically matches known adversary patterns (e.g., LSASS memory dump via `procdump`, obfuscated PowerShell download cradles, suspicious scheduled tasks).
- **Deep Investigation Drawer:** Correlates source/destination IPs, host FQDNs, Sysmon Event IDs, and linked network flow records.
- **Immutable Investigation Notes:** Threaded analyst notes stored with database-level immutability triggers (no edits or deletions permitted).
- **Incident Task Creation:** Instant delegation of remediation tasks to IT Operations with pre-populated asset IDs and suggested containment actions.
- **Authorized Controlled Simulation:** Authorized SOC Analysts can simulate and persist synthetic Windows security events (T1047, T1053.005, T1486) into the operational queue with verifiable persistence feedback.

### B. Security Engineer Workspace
- **MITRE ATT&CK v14.1 Coverage Matrix:** Dynamic coverage analytics across all 14 enterprise tactics and top detection strategies.
- **Detection Workbench & Rule Editor:** Sigma-compatible YAML drafting with live syntax checking, log source binding, and Event ID matching logic.
- **Controlled Event Simulation (Local Preview):** Non-destructive synthetic event testing with explicit preview badging (`SIMULATED — LOCAL PREVIEW`), preventing unauthorized database mutation.
- **Bidirectional Detection Improvement Recommendations:** Authoring, tracking, and implementing detection gaps with mandatory SOC Analyst review loops.

### C. IT Operations Workspace
- **Scoped Remediation Tasks:** View and manage tasks assigned specifically to `it_operations`.
- **Scoped Alert Visibility:** Under Row-Level Security, IT Operations can strictly view alerts linked to their assigned remediation tasks; unassigned operational alerts remain inaccessible.
- **Dual-Path Task Completion:**
  1. *Real Endpoint Remediation:* Requires operator attestation of physical/network endpoint action.
  2. *Synthetic Simulation Verification:* Explicitly documents that only simulated/test evidence was reviewed without performing live endpoint changes.
- **Endpoint Asset Inventory & Simulated Host Containment:** Network isolation and host status management with automated operational audit logging.

### D. Super Admin Platform Governance
- **Zero Operational Access:** Super Admins are strictly forbidden from viewing private SOC alerts, telemetry, and investigation notes at both RLS and UI layers.
- **User Lifecycle Governance:** Review pending registrations, assign operational roles, approve accounts, or reject/disable access.
- **Anti-Self-Approval Triggers:** Database triggers prevent administrators from self-approving or modifying their own roles.
- **Last Admin Protection:** Prevents accidental demotion, disabling, or deletion of the last remaining active Super Admin.
- **Aggregate Reference Dataset RPC:** High-performance PostgreSQL RPC (`get_reference_datasets_summary()`) calculating 31 platform and knowledge metrics across reference datasets without exposing raw rows.
- **One-Time Bootstrap CLI:** Standalone utility (`scripts/bootstrapAdmin.ts`) sealed by an exclusive single-row database lock (`platform_bootstrap_state`).

### E. AI Security Copilot
- **Dedicated Floating Trigger & Drawer:** Accessible across all workspaces without cluttering sidebar navigation.
- **Role-Tailored Prompts:** Context-aware prompts tailored for alert triage, MITRE analysis, task remediation, and platform governance.
- **Advisory Badges & Disclaimers:** Every AI turn is labeled `AI ADVISORY — VERIFY BEFORE ACTION` to enforce human-in-the-loop validation.

### F. Modern Enterprise Workspace Shell & Navigation
- **Synchronized Visual Identity:** Deep obsidian theme (`#070914`), backdrop-filtered glass header, refined `rounded-xl` geometry, and high-contrast typography matching the public website.
- **Refined Branding & Compact WORKSPACE Badge:** Neatly aligned WORKSPACE badge with balanced horizontal spacing (`gap-2.5 sm:gap-3`), vertical alignment (`leading-none`, `self-center`), compact padding (`px-2 py-0.5`), and robust wrap prevention.
- **Dual-Format Live IST Clock:** Dynamic ticking header clock formatted in Indian Standard Time (IST, UTC+05:30) with synchronized UTC ISO-8601 hover tooltip, powered by `src/utils/timeUtils.ts`.
- **Clean, Uncluttered Workspace Experience:** Removed redundant visual database mode indicators from the top header and sidebar footer to eliminate UI noise, while preserving authoritative connection monitoring, repository-mode detection, and error diagnostics.
- **Storage Banner Error-Only Filtering:** Repetitive healthy storage notices suppressed from normal workflows (`showErrorOnly={true}`), reserving intrusive alerts strictly for real connectivity failures.
- **Collapsible Navigation Rail & Mobile Drawer:** Desktop toggleable sidebar collapsing to a 16-column icon rail and a full mobile slide-out drawer with backdrop blur, preserving all 18 role views.
- **Streamlined Profile & Public Navigation:** Modern z-50 profile dropdown with user role badge, dedicated "Visit Public Website" link (without signing out), and non-disruptive Dev Role Simulator.

### G. Public Enterprise CyberOps Portal & Responsive Navigation (Phases 2A & 2B)
- **Standardized KRYPTION Identity:** Unified, professional platform name across all public pages, headers, footers, and modal dialogues.
- **Persistent Fixed Header & Scrolling Transition:** Header reliably pinned at `fixed top-0 left-0 right-0 w-full z-50` with an exact 64px (`h-16`) layout flow spacer preventing content overlap and layout jumps across all public routes. Seamless scroll listener transitions background from subtle translucency to elevated contrast after 12px scroll depth.
- **Modern Overflow Clipping Architecture:** Layout and global styles utilize modern `overflow-x: clip` rather than `overflow-x: hidden`, eliminating fragile scroll-container issues while keeping horizontal viewports perfectly contained.
- **Constrained Responsive Mobile Drawer:** Viewport-bounded mobile menu (`max-h-[calc(100vh-4rem)]`) with independent vertical scrolling, outside-tap backdrop dismissal, Escape key handling, and touch-accessible controls ($\ge 44\text{px}$) preventing CTA occlusion on compact mobile and landscape screens.
- **Responsive Footer Architecture:** Modern 4-column responsive grid (`grid-cols-1 sm:grid-cols-2 lg:grid-cols-4`) detailing all four operational defense roles without inventing unmapped preview routes.
- **Four Operational Roles Documented:** Transparent public representation of all four roles—SOC Analyst, Security Engineer, IT Operations, and Super Admin—with explicit callouts on zero-trust governance and administrative isolation (zero access to private security alerts).
- **Six Verified Core Capabilities:** Accurately features Alert Triage & Investigation, Deterministic Triage Engine, MITRE ATT&CK Defense Coverage, Incident Recovery Tasks, Containment Audit Trail, and AI Copilot & RAG (with live streaming ingestion correctly positioned on the future roadmap).

### H. Application-Wide Dual-Theme Readability (Phase 4)
- **High-Contrast Light Theme Standardization:** Standardized light-theme card containers (`bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800`) and high-contrast typography (`text-slate-900 dark:text-slate-100`) across all operational workspaces.
- **Readable Telemetry & Platform Badges:** Platform pills, tactic chips, and technique IDs in IT Operations and Knowledge Hub views feature clear contrast in both light and dark themes with flex-wrapping to prevent clipping.
- **Dual-Themed Analytics & Charts:** Bar and Donut charts feature dynamically calculated track backgrounds, clear hub statistics, and high-contrast legend labels in both light and dark modes.
- **Zero Dark-Only Box Outliers:** Eliminated hardcoded dark backgrounds across modals, dialogs, drawers, and form cards while preserving intentional dark terminal and raw-log viewing blocks.

---

## 5. Technology Stack

| Layer | Technologies | Purpose |
|---|---|---|
| **Frontend Framework** | React 19.0.1, TypeScript 7.0.2 | Reactive UI components, state management, and strict type safety |
| **Styling & Design** | Tailwind CSS v4.3.3, Lucide React, Motion 12.23 | Dark/Light enterprise SOC styling, visual telemetry, and smooth transitions |
| **Build & Tooling** | Vite 8.3.4, `@vitejs/plugin-react`, `@tailwindcss/vite` | Lightning-fast ESM builds and development bundling |
| **Backend Runtime** | Node.js 22+, Express 4.21.2, TSX 4.21.0 | Server-side API endpoints, auth middleware, and Vite integration |
| **Package Management** | Bun 1.4.4 (`bun.lock`) / npm | High-speed dependency resolution and build execution |
| **Database & Auth** | Supabase PostgreSQL, `@supabase/supabase-js` 2.118 | Relational data persistence, Row-Level Security, and session management |
| **AI Integration** | Google GenAI SDK (`@google/genai` 2.4.0) | Official TypeScript SDK for server-side Gemini threat analysis |

---

## 6. System Architecture

```
                                +-----------------------------------+
                                |     Browser Client (React 19)     |
                                |  SOC Analyst / Engineer / IT Ops  |
                                +-----------------+-----------------+
                                                  |
                         HTTPS (Port 3000)        | JWT Bearer Token
                                                  v
+-----------------------------------------------------------------------------------+
|                        Server-Side Express Runtime (server.ts)                    |
|                                                                                   |
|  +--------------------+   +-----------------------+   +------------------------+  |
|  | /healthz & /status |   |  Copilot Auth Guard   |   |  Vite Dev Middleware   |  |
|  |  Health Probes     |   |  JWT & Profile Check  |   |  or dist/ Static Serv  |  |
|  +--------------------+   +-----------+-----------+   +------------------------+  |
|                                       |                                           |
|                           +-----------v-----------+                               |
|                           |  Usage Rate Limiter   |                               |
|                           |  (10 req/min, max 5)  |                               |
|                           +-----------+-----------+                               |
|                                       |                                           |
|                           +-----------v-----------+                               |
|                           | Context Assembler     |                               |
|                           | Strict Role Isolation |                               |
|                           +-----------+-----------+                               |
|                                       |                                           |
|                           +-----------v-----------+                               |
|                           | GeminiCopilotService  |                               |
|                           | Secret Redaction/WORM |                               |
|                           +-----------+-----------+                               |
+---------------------------------------|-------------------------------------------+
                                        |
                 +----------------------+----------------------+
                 |                                             |
                 v                                             v
+---------------------------------+           +---------------------------------+
|     Google GenAI Services       |           |       Supabase PostgreSQL       |
|  generativelanguage.googleapis  |           |  - user_profiles (Triggers)     |
|  Model: gemini-3.1-flash-lite   |           |  - alerts (RLS Guarded)         |
|         gemini-3.8-flash        |           |  - alert_notes (Immutable)      |
|  Advisory threat recommendations|           |  - incident_tasks (Scoped)      |
|                                 |           |  - audit_logs (WORM Storage)    |
|                                 |           |  - detection_recommendations    |
|                                 |           |  - RPC Aggregates & Knowledge   |
+---------------------------------+           +---------------------------------+
```

### Architectural Tenets
1. **Zero Client-Side AI Execution:** The client bundle contains zero references to `@google/genai` or server API keys. All model queries are mediated by the backend.
2. **Authoritative Backend Role Derivation:** Client-provided roles, query parameters, or headers are ignored. The backend retrieves roles authoritatively from PostgreSQL `user_profiles`.
3. **Dual Persistence Mode:**
   - **Live Supabase Mode:** When `VITE_SUPABASE_URL` and valid keys are configured, queries hit Supabase with cryptographic RLS.
   - **Development Demo Mode:** When unconfigured, the application falls back safely to in-memory repositories (`LocalAlertRepository`, etc.) without throwing unhandled network exceptions.

---

## 7. Application Workflow

### Complete Collaborative Lifecycle (5 Stages)

```
[ Stage 1: Threat Detection & Triage ]
  - Suspicious activity triggers alert (e.g., T1003.001 LSASS dumping).
  - Deterministic triage classifies severity (Critical) and confidence (94%).
  - SOC Analyst investigates telemetry,Sysmon Event IDs, and network flows.
  - Analyst appends immutable notes.

[ Stage 2: Remediation Task Delegation ]
  - SOC Analyst creates remediation task (e.g., "Isolate host WORKSTATION-CORP-14").
  - Task is assigned to IT Operations with priority, asset FQDN, and suggested actions.
  - Task is persisted in PostgreSQL public.incident_tasks.

[ Stage 3: IT Operations Remediation & Containment ]
  - IT Operations logs in; RLS grants access ONLY to alerts linked to assigned tasks.
  - Operator marks task "In Progress" and executes network containment.
  - Operator selects truthful completion pathway:
    * Real Endpoint Remediation (attestation required), OR
    * Simulation Verification (strictly synthetic review).
  - Operational audit log is recorded automatically.

[ Stage 4: Detection Engineering Feedback Loop ]
  - Security Engineer reviews threat trends and MITRE coverage gaps.
  - Engineer drafts Sigma detection rule and submits a Detection Improvement Recommendation.
  - SOC Analyst reviews proposal: Accepts, Rejects, or Requests Clarification with mandatory feedback.
  - Upon acceptance, Security Engineer implements rule; Analyst validates completed telemetry.

[ Stage 5: Governance & WORM Audit Trail ]
  - Super Admin reviews platform health and user account requests.
  - All actions across Stages 1–4 are immutably written to public.audit_logs.
  - Super Admin exports audit records for regulatory compliance (SOC 2, ISO 27001).
```

---

## 8. Role-Based Access and Permissions

KRYPTION enforces four distinct roles with strictly isolated operational boundaries:

| Capability / Permission | SOC Analyst | Security Engineer | IT Operations | Super Admin |
|---|:---:|:---:|:---:|:---:|
| **Read Operational Alerts** | Full Access | Full Access (Read-Only) | Task-Linked Only | **STRICTLY DENIED** |
| **Triage & Resolve Alerts** | Yes | No | No | No |
| **Write Investigation Notes** | Yes (Immutable) | No | No | No |
| **Create Incident Tasks** | Yes | No | No | No |
| **Execute Containment Actions** | No | No | Yes | No |
| **Draft Detection Rules (Sigma)**| No | Yes | No | No |
| **Submit Detection Recommendations** | Review / Validate | Create / Implement | No | No |
| **Simulate & Persist Alerts** | Yes (Database) | Local Preview Only | No | No |
| **Manage Users & Approve Roles**| No | No | No | Yes |
| **Access Platform Governance** | No | No | No | Yes |
| **Export Audit Logs (WORM)** | No | No | No | Yes |
| **AI Security Copilot Access** | Triage Scoped | Engineering Scoped | Task Scoped | Governance Scoped |

---

## 9. Database Architecture

The database architecture is built on PostgreSQL with Supabase, enforcing:
- **Zero Raw Table Access for Anonymous Users:** All public and anon privileges on core tables are revoked.
- **Cryptographic Row-Level Security:** Enforced by evaluating `auth.uid()`, `public.get_user_role()`, and `public.is_approved()`.
- **WORM Immutability Triggers:** `public.audit_logs`, `public.alert_notes`, and `public.detection_improvement_recommendations` enforce write-once integrity.
- **Anti-Self-Approval Triggers:** Enforce multi-party governance for platform elevation.

---

## 10. Database Tables and Their Purposes

### Core Operational Tables

| Table Name | Primary Key | Purpose | Key Security Rules & Triggers |
|---|---|---|---|
| `public.platform_bootstrap_state` | `id INTEGER (CHECK id=1)` | Single-row mutex locking initial Super Admin setup. | Write restricted strictly to `service_role`. |
| `public.user_profiles` | `id UUID -> auth.users(id)` | User metadata, assigned role, callsign, and approval status. | `trg_protect_user_profile_mutation` blocks self-approval & last admin demotion. |
| `public.alerts` | `id TEXT` (e.g. `ALT-2026-1049`) | Central security alerts with telemetry and MITRE mappings. | Super Admin **denied**. IT Ops scoped to assigned tasks. SOC Analyst inserts/updates. |
| `public.alert_notes` | `id UUID` | Investigation findings written by SOC Analysts. | Immutable WORM (`trg_enforce_immutable_notes`). Visible strictly to SOC Analysts. |
| `public.incident_tasks` | `id TEXT` (e.g. `TSK-2026-001`) | Remediation tasks assigned to roles for containment. | Super Admin **denied**. IT Ops updates assigned tasks only. |
| `public.audit_logs` | `id UUID` | Complete platform and operational audit trail. | Immutable WORM (`trg_enforce_worm_audit_logs`). Segregated platform vs operational views. |
| `public.detection_improvement_recommendations` | `id UUID` | Bidirectional detection enhancement recommendations. | Immutable WORM (`trg_recommendation_no_delete`). State machine transition triggers. |

### Reference Knowledge Tables
*(Queried by `public.get_reference_datasets_summary()` RPC)*
- `public.soc_analyst_knowledge`: MITRE ATT&CK reference mappings, log sources, and analytics for triage.
- `public.security_engineer_knowledge`: Enterprise detection strategies, tactics, and mitigation coverage data.
- `public.it_operations_knowledge`: Platform-specific mitigation implementations and asset configurations.

### Operational Database vs. `cybersecurity_clean` Dataset
> **CRITICAL DISTINCTION FOR EVALUATORS & DATA ENGINEERS:**  
> - **Operational Database:** Consists of the 7 relational tables above managing active users, live alerts, notes, containment tasks, and audit logs.  
> - **`cybersecurity_clean` Dataset:** Refers to the separate, static research and evaluation dataset (e.g., CIC-IDS2017 flow telemetry and MITRE ATT&CK reference matrices). These records serve as baseline telemetry models (see `src/data/networkFlows.ts` and `src/data/syntheticAlerts.ts`) and are **not** mixed with operational user profiles or stateful containment tables.

---

## 11. SQL Schema and Migration Information

The database schema is organized into four sequential migrations in `supabase/migrations/`:

1. `20261015000000_initial_cyberops_soc_schema.sql` (627 lines)
   - Creates `platform_bootstrap_state`, `user_profiles`, `alerts`, `alert_notes`, `incident_tasks`, `audit_logs`.
   - Helper functions: `get_user_role()`, `get_user_status()`, `is_approved()`, `get_it_ops_assigned_alert_ids()`.
   - Sets up triggers: `trg_new_profile_defaults`, `trg_protect_user_profile_mutation`, `trg_protect_last_admin_deletion`, `trg_enforce_worm_audit_logs`, `trg_enforce_immutable_notes`.
   - Configures granular RLS policies.
2. `20261016000000_user_registration_and_governance.sql` (371 lines)
   - Automated registration trigger `handle_new_user()` on `auth.users`.
   - Expands account status constraints (`pending`, `approved`, `disabled`, `rejected`).
   - Adds `last_audit_id` foreign key tracking on `user_profiles` for tamper-evident user governance.
   - Prevents Super Admin role creation through client UI operations.
3. `20261031021500_super_admin_reference_datasets_aggregate_rpc.sql` (704 lines)
   - Implements `public.get_reference_datasets_summary()` STABLE SECURITY DEFINER function.
   - Computes 31 distinct metrics across the three reference knowledge datasets.
   - Uses zero Cartesian products, unambiguous regex unnesting `E'[,;|\r\n]+'`, and placeholder sentinel filtering (`none`, `null`, `n/a`).
4. `20261104000000_detection_improvement_recommendations.sql` (500 lines)
   - Creates `detection_improvement_recommendations`.
   - Implements triggers for creation validation, mutation authorization, and automatic operational audit logging.
   - Grants and RLS policies isolating Security Engineers and SOC Analysts from IT Ops and Super Admin.

### Disaster Recovery & Rollback
- `supabase/rollback_strategy.sql`: Contains safe, non-destructive recovery procedures (trigger pauses and table archival). **Never executes `DROP TABLE CASCADE` or `TRUNCATE`.**
- `supabase/seed.sql`: Seeds the initial singleton bootstrap state record (`id = 1`) and platform baseline audit log.

---

## 12. Backend API Documentation

The server exposes backend routes via Express in `server.ts` and `src/server/ai/copilotRouter.ts`:

### `GET /healthz`
- **Description:** Server liveness and environment probe.
- **Authentication:** Public.
- **Response:**
  ```json
  {
    "status": "ok",
    "timestamp": "2026-11-06T11:20:00.000Z",
    "environment": "development"
  }
  ```

### `GET /api/status`
- **Description:** Basic API service status.
- **Authentication:** Public.
- **Response:**
  ```json
  {
    "service": "CyberOps SOC API",
    "status": "online",
    "version": "1.0.0"
  }
  ```

### `GET /api/copilot/status`
- **Description:** Retrieves Copilot operational status and AI model readiness.
- **Authentication:** Required (`Authorization: Bearer <JWT>`). Must be an approved account.
- **Response (Operational Roles: `soc_analyst`, `security_engineer`, `it_operations`):**
  ```json
  {
    "status": "online",
    "modelConfigured": true,
    "role": "soc_analyst"
  }
  ```
- **Response (`super_admin` only):**
  Includes platform governance metrics (`activeRequests`, `maxConcurrency`, `trackedUsers`).

### `POST /api/copilot/chat`
- **Description:** Dispatches a structured, role-scoped prompt to the server-side Gemini AI model.
- **Authentication:** Required (`Authorization: Bearer <JWT>`). Must be an approved account.
- **Rate Limit:** 10 requests / minute / user. Concurrency: Max 5 concurrent requests platform-wide.
- **Request Body:**
  ```json
  {
    "prompt": "Analyze alert telemetry and recommend immediate triage steps.",
    "contextType": "alert_triage",
    "entityId": "ALT-2026-1049"
  }
  ```
  *(Allowed `contextType`: `alert_triage`, `mitre_analysis`, `remediation_task`, `platform_health`, `general_soc`)*
- **Response:**
  ```json
  {
    "response": "Advisory recommendation: 1. Confirm process lineage of procdump_x64.exe [KNOW-SOC_ANALYST-0]...",
    "text": "Advisory recommendation: 1. Confirm process lineage of procdump_x64.exe [KNOW-SOC_ANALYST-0]...",
    "role": "soc_analyst",
    "contextType": "alert_triage",
    "entityId": "ALT-2026-1049",
    "isAdvisory": true,
    "disclaimer": "AI Copilot analysis is strictly advisory and requires human verification before operational action.",
    "model": "gemini-3.1-flash-lite",
    "retrievedKnowledgeCount": 3,
    "retrievedCitations": [
      "[ALERT-ALT-2026-1049]",
      "[KNOW-SOC_ANALYST-0]",
      "[KNOW-SOC_ANALYST-1]"
    ],
    "detectedIntent": {
      "category": "alert_triage",
      "confidence": 0.95,
      "extractedEntityId": "ALT-2026-1049"
    },
    "timestamp": "2026-11-06T11:22:00.000Z"
  }
  ```
- **Status Codes:**
  - `200 OK`: Successful generation.
  - `400 Bad Request`: Empty prompt, invalid context type, or oversized payload (>2000 chars).
  - `401 Unauthorized`: Missing, expired, or invalid session token (`UNAUTHENTICATED`, `INVALID_TOKEN`).
  - `403 Forbidden`: Account pending, disabled, or unauthorized role query (`ACCESS_DENIED`).
  - `429 Too Many Requests`: User rate limit exceeded (`Retry-After` header returned).
  - `502 Bad Gateway`: Upstream model returned empty advisory (`EMPTY_MODEL_RESPONSE`).
  - `503 Service Unavailable`: Upstream high demand or concurrency limit reached (`COPILOT_UNAVAILABLE`).
  - `504 Gateway Timeout`: Upstream model timed out after 30 seconds (`MODEL_TIMEOUT`).

---

## 13. AI Integration (Google GenAI Copilot)

KRYPTION integrates Google Gemini server-side via the modern `@google/genai` TypeScript SDK (version 2.4.0+).

### Key AI Safety Invariants
1. **Server-Side Encapsulation:** The frontend never connects directly to Google APIs. `GEMINI_API_KEY` is loaded exclusively inside Node.js `process.env`.
2. **Context Sanitization & Anti-Injection:** All untrusted telemetry, process paths, command lines, and user inputs are enclosed in XML-style boundary tags:
   ```xml
   <untrusted_security_data type="alert_triage">
     Sysmon Event ID 10: SourceImage=C:\Users\Public\procdump_x64.exe...
   </untrusted_security_data>
   <untrusted_user_input>
     Investigate this memory dump
   </untrusted_user_input>
   ```
   HTML special characters (`<`, `>`, `&`) are escaped to prevent prompt breakout attacks.
3. **Secret Redaction:** `GeminiCopilotService` automatically scans all generated model text and redacts JWT tokens, Supabase keys, API keys, and connection credentials before sending them to the client.
4. **Mandatory Advisory Disclaimers:** All model responses include an advisory flag (`isAdvisory: true`) and require human verification.
5. **Model Resilience & Recommendation:**
   - Default Model: `gemini-3.1-flash-lite` (or configurable via `COPILOT_MODEL`).
   - Verified Compatibility: High-speed threat analysis in <2 seconds.
6. **Automatic Intent & Entity Detection:**
   - Evaluates natural language queries automatically across 5 operational scopes (`alert_triage`, `mitre_analysis`, `remediation_task`, `platform_health`, `general_soc`).
   - Extracts alert (`ALT-...`), task (`TSK-...`), and MITRE (`T1...`) identifiers without manual dropdown selection.
   - Independent role authorization: intent detection never bypasses or alters server-side clearance boundaries.
7. **Safe Markdown Rendering & Dynamic UI Model Indicator:**
   - Model outputs are rendered via `CopilotMarkdown` using native React elements with 100% zero `dangerouslySetInnerHTML`.
   - Protocol sanitization neutralizes unsafe `javascript:` or `data:` links.
   - Dynamic model badges in header, greeting, and loading indicators reflect live server configuration (`gemini-3.1-flash-lite`).
8. **Role-Scoped Grounded Knowledge Retrieval (RAG):**
   - `CopilotKnowledgeRetriever.ts` fetches role-authorized operational data and knowledge guidelines prior to model dispatch.
   - Dual-mode separation guarantees live Supabase mode queries PostgreSQL tables (`soc_analyst_knowledge`, `security_engineer_knowledge`, `it_operations_knowledge`, `alerts`, `incident_tasks`) without silent mock substitution, while local demo mode uses in-memory repositories without triggering unconfigured client errors.
   - Retrieved records are delimited in `<untrusted_security_data type="retrieved_knowledge">` and assigned deterministic citation markers (`[KNOW-...]`, `[ALERT-...]`, `[TASK-...]`, `[AUDIT-...]`).
   - Grounded context assembly enforces strict negative constraints: if no operational evidence exists, the Copilot explicitly reports its absence instead of hallucinating.
   - Interactive UI drawer renders live citation chips and auto-detected intent badges alongside advisory output.

---

## 14. Project Folder Structure

```
kryptrion-cyberops-soc/
├── .env.example                    # Default template configuration file with placeholder values
├── .env.staging.example            # Public-only staging frontend template (KRYPTRION-STAGING)
├── .gitignore                      # Excludes node_modules, dist, dist-staging, .env*, and logs
├── bun.lock                        # Bun lockfile (v2 JSON)
├── CHANGELOG.md                    # Project changelog with version history
├── index.html                      # HTML entry point, SEO meta, theme initialization
├── metadata.json                   # Applet configuration & server-side Gemini capability
├── package.json                    # Dependencies, scripts, and project metadata
├── server.ts                       # Dual-mode Express server (API routes + Vite/static integration)
├── tsconfig.json                   # TypeScript compiler configuration
├── vite.config.ts                  # Vite + React + Tailwind v4 build config (dist/ & dist-staging/)
├── docs/
│   ├── ENVIRONMENT_CONFIGURATION.md # Frontend/backend env precedence, staging isolation & fail-closed rules
│   ├── REQUIREMENTS.md             # Functional, non-functional, and status specification
│   └── SUPER_ADMIN_BOOTSTRAP.md    # One-time Super Admin bootstrap manual (default & staging)
├── scripts/
│   └── bootstrapAdmin.ts           # Standalone CLI tool to initialize Super Admin
├── supabase/
│   ├── rollback_strategy.sql       # Non-destructive recovery and rollback strategy
│   ├── seed.sql                    # Initial platform bootstrap record and baseline audit log
│   └── migrations/
│       ├── 20261015000000_initial_cyberops_soc_schema.sql
│       ├── 20261016000000_user_registration_and_governance.sql
│       ├── 20261031021500_super_admin_reference_datasets_aggregate_rpc.sql
│       ├── 20261104000000_detection_improvement_recommendations.sql
│       ├── 20261113000000_account_activity_history.sql
│       ├── 20261114000000_account_activity_retention_180d.sql
│       ├── 20261114000100_auth_deletion_fk_compatibility.sql
│       ├── 20261114000200_harden_account_activity_service_role_grants.sql
│       ├── 20261114000300_secure_platform_bootstrap_state.sql
│       ├── 20261115000000_platform_identity_and_governance_upgrade.sql
│       └── 20261115000100_harden_service_role_and_security_definer_functions.sql
└── src/
    ├── App.tsx                     # Main application component and view orchestrator
    ├── index.css                   # Global Tailwind CSS v4 styling
    ├── main.tsx                    # React client DOM mount
    ├── components/
    │   ├── admin/                  # Super Admin platform governance views
    │   ├── analyst/                # SOC Analyst triage, simulation, and investigation views
    │   ├── audit/                  # WORM Audit Log viewer and export modals
    │   ├── common/                 # Reusable badges, modals, pagination, metric cards
    │   ├── copilot/                # AI Copilot drawer, trigger button, and safe CopilotMarkdown renderer
    │   ├── it-operations/          # IT Ops task management, scoped alerts, host containment
    │   ├── layout/                 # Navigation sidebar, top navbar, theme toggle
    │   ├── public/                 # Landing page, login, signup, password reset modal
    │   └── security-engineer/      # Detection workbench, MITRE matrix, recommendations
    ├── context/
    │   └── AuthContext.tsx         # Supabase auth session & dev role simulator context
    ├── data/
    │   ├── mitreData.ts            # Enterprise MITRE ATT&CK v14.1 reference dataset
    │   ├── networkFlows.ts         # Synthetic CIC-IDS2017 network flow telemetry
    │   └── syntheticAlerts.ts      # Synthetic enterprise security alerts
    ├── hooks/
    │   └── useCopilot.ts           # Copilot chat state, message history, error handling
    ├── layouts/
    │   └── WorkspaceLayout.tsx     # Modern authenticated shell with header, sidebar rail, and error banners
    ├── lib/
    │   └── supabaseClient.ts       # Supabase client instantiation with fallback guards
    ├── repositories/
    │   ├── index.ts                # Repository factory (dual-mode live vs local)
    │   ├── IAlertRepository.ts     # Abstract alert repository interface
    │   ├── IAuditLogRepository.ts  # Abstract audit log repository interface
    │   ├── IMITRERepository.ts     # Abstract MITRE repository interface
    │   ├── IDetectionRecommendationRepository.ts
    │   ├── local/                  # In-memory repositories for offline demo mode
    │   └── supabase/               # PostgreSQL Supabase live repositories
    ├── server/
    │   ├── activity/               # Server-side verified account activity API & service
    │   │   ├── accountActivityRouter.ts
    │   │   └── accountActivityService.ts
    │   ├── ai/                     # Server-side AI Copilot modules
    │   │   ├── copilotAuth.ts      # Cryptographic JWT authentication middleware
    │   │   ├── copilotContextAssembler.ts # Role-scoped prompt constructor
    │   │   ├── copilotIntentDetector.ts   # Automatic intent and entity detection
    │   │   ├── copilotRouter.ts    # Express router for /api/copilot
    │   │   ├── copilotUsageControl.ts # Concurrency & rate-limiting controllers
    │   │   ├── geminiClient.ts     # @google/genai service with secret redaction
    │   │   └── types.ts            # Shared Copilot TypeScript types
    │   └── env/
    │       └── environmentLoader.ts # Explicit KRYPTRION_ENV=staging isolation & URL parity loader
    ├── services/                   # Business logic and domain services
    │   ├── adminGovernanceService.ts
    │   ├── alertMetricsService.ts
    │   ├── auditExportService.ts
    │   ├── authorizationService.ts # Authoritative role permissions and view routing
    │   ├── copilotClientService.ts
    │   ├── deterministicTriageService.ts
    │   ├── detectionRuleService.ts
    │   ├── endpointInventoryService.ts
    │   ├── knowledgeService.ts
    │   ├── platformDiagnosticsService.ts
    │   ├── simulatedDetectionEngine.ts
    │   └── superAdminAggregateService.ts
    ├── test/                       # Automated verification and integration test suites (incl. stagingEnvironmentTest.ts)
    ├── types/                      # Domain TypeScript interfaces and types
    └── utils/
        └── timeUtils.ts            # IST timezone formatting (12-hour AM/PM) and UTC ISO converters
```

---

## 15. Prerequisites

Before installing KRYPTION, ensure the following are installed:
- **Node.js:** `v20.0.0` or higher (Node.js `v22.x` recommended).
- **Package Manager:** `npm` (v10+) or `bun` (v1.1+).
- **Git:** Version 2.30+ installed.
- **Supabase Account / Project (Optional for Live Mode):** Free or Pro tier project on [supabase.com](https://supabase.com/).
- **Google AI Studio API Key (Optional for AI Copilot):** Free API key from [aistudio.google.com](https://aistudio.google.com/).

---

## 16. Installation Instructions

1. **Clone the repository:**
   ```bash
   git clone https://github.com/RishikArjula/cyberops-soc-ai.git
   cd cyberops-soc-ai
   ```

2. **Install dependencies:**
   Using npm:
   ```bash
   npm install
   ```
   Or using Bun:
   ```bash
   bun install
   ```

3. **Configure environment variables:**
   Copy the example environment file:
   ```bash
   cp .env.example .env
   ```

---

## 17. Environment Variable Configuration

### Default Configuration (`.env`)

All default environment variables are specified in `.env.example`. Replace placeholders with your actual deployment keys:

```ini
# ==============================================================================
# KRYPTRION — Environment Configuration Specification
# ==============================================================================

# Application Runtime Port
PORT=3000

# Canonical Application URL
APP_URL="http://localhost:3000"

# Public Client Configuration (Exposed to browser via Vite)
# Safe for client use ONLY with Row-Level Security active in PostgreSQL.
VITE_SUPABASE_URL="https://your-project-id.supabase.co"
VITE_SUPABASE_ANON_KEY="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.your-anon-key"
# Alternatively, modern publishable keys are supported:
# VITE_SUPABASE_PUBLISHABLE_KEY="sb_publishable_your-key"

# Confidential Server-Only Configuration (server.ts ONLY)
# DANGER: NEVER prefix with VITE_ or import into src/ code!
SUPABASE_SERVICE_ROLE_KEY="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.your-service-role-key"

# Primary Platform Administrator Email (used by one-time bootstrap script)
INITIAL_SUPER_ADMIN_EMAIL="admin@yourdomain.com"

# Google Gemini API Key (Server-side AI threat advisory)
GEMINI_API_KEY="AIzaSyYourGeminiApiKeyHere"

# Optional Model Override (Defaults to gemini-3.1-flash-lite)
COPILOT_MODEL="gemini-3.1-flash-lite"
```

> **Default Mode Note:** When `KRYPTRION_ENV` is unset, `server.ts` loads `.env` only, `scripts/bootstrapAdmin.ts` loads `.env.bootstrap` then `.env`, and staging files (`.env.staging*`) are ignored. If `VITE_SUPABASE_URL` is omitted or set to placeholders in default development mode, the platform enters **Development Demo Mode** with local in-memory storage.

### Isolated Staging Setup (`KRYPTRION_ENV=staging`)

KRYPTRION provides an explicit, fail-closed staging environment targeting **`KRYPTRION-STAGING`** (`https://jeotpwugwxrpgnpnnlqj.supabase.co`, project ref `jeotpwugwxrpgnpnnlqj`, region `ap-south-1`):

1. **Public Frontend Variables (`.env.staging`):** Copy `.env.staging.example` to `.env.staging` and set **only** public `VITE_*` variables (`VITE_SUPABASE_URL="https://jeotpwugwxrpgnpnnlqj.supabase.co"` and `VITE_SUPABASE_ANON_KEY` or `VITE_SUPABASE_PUBLISHABLE_KEY`). Never place server secrets (`SUPABASE_SERVICE_ROLE_KEY`, `GEMINI_API_KEY`, `DATABASE_URL`, etc.) in `.env.staging`.
2. **Confidential Server Secrets (`.env.staging.server` or Host Runtime Environment):** Store `SUPABASE_URL="https://jeotpwugwxrpgnpnnlqj.supabase.co"`, `SUPABASE_SERVICE_ROLE_KEY`, `GEMINI_API_KEY`, and `INITIAL_SUPER_ADMIN_EMAIL` in `.env.staging.server` (or `.env.staging.local` / externally injected `process.env`).
3. **Precedence & Isolation:** In staging mode (`KRYPTRION_ENV=staging`), precedence is `process.env > .env.staging.local > .env.staging.server > .env.staging`. `.env` and `.env.bootstrap` are **never** loaded, Vite disables automatic env-file loading (`envDir: false`, `envPrefix: 'VITE_'`), and both `dev:staging` and `start:staging` fail closed if staging URLs are missing, malformed, mismatched, or point to any origin other than `https://jeotpwugwxrpgnpnnlqj.supabase.co`.
4. **Live Verification Status:** Staging isolation and build checks are verified locally, **but live staging database migration execution, Super Admin bootstrap, and live runtime smoke testing against `jeotpwugwxrpgnpnnlqj` have not yet occurred.**

> For the complete environment variable precedence, URL validation, secret-pattern blocking, and fail-closed specification, see [docs/ENVIRONMENT_CONFIGURATION.md](docs/ENVIRONMENT_CONFIGURATION.md).

---

## 18. Development Commands

### Default Development & Verification Commands

```bash
# Start default development server on http://localhost:3000
npm run dev
# or: bun run dev

# Run TypeScript type check (linting)
npm run lint
# or: bun run lint

# Run baseline sanity & integration test suites
npm test
# or: bun run test

# Run authentication and governance test suite
npm run test:auth

# Run server-side Copilot backend test suite
npm run test:copilot

# Run Copilot Phase 1 automatic context & UX test suite
npm run test:copilot:phase1

# Clean default build artifacts (dist/ and server.js)
npm run clean
```

### Staging Development Commands (`KRYPTRION_ENV=staging`)

> **POSIX Shell Requirement:** Staging npm scripts use inline environment assignments (`KRYPTRION_ENV=staging ...`) for Linux, macOS, Google AI Studio, and Cloud Run shells. **Windows CMD and PowerShell are not supported directly** (use WSL2 or a POSIX shell on Windows).

```bash
# Start staging development server (Express + Vite --mode staging; fails closed if staging URLs missing/invalid)
npm run dev:staging

# Run staging isolation, URL validation, secret guardrail & server fail-closed test suite (44 tests)
npm run test:staging

# Clean staging build artifacts (dist-staging/)
npm run clean:staging
```

---

## 19. Production Build Instructions

### Default Production Build & Runtime (`dist/`)

```bash
# 1. Clean prior default build outputs
npm run clean

# 2. Build default production assets with Vite into dist/
npm run build

# 3. Preview or start default production server (serves dist/ on port 3000 or Cloud Run $PORT)
npm run preview
npm start
```

### Staging Build, Preview & Runtime (`dist-staging/`)

```bash
# 1. Clean prior staging build outputs (dist-staging/)
npm run clean:staging

# 2. Build isolated staging bundle into dist-staging/ (envDir: false, --mode staging)
npm run build:staging

# 3. Preview compiled staging bundle or start staging production-like Express server (serves dist-staging/)
npm run preview:staging
npm run start:staging
```

### Build Output Separation
- Default builds (`npm run build`) emit assets to `dist/`.
- Staging builds (`npm run build:staging`) emit assets to `dist-staging/`, keeping staging and production build artifacts strictly isolated.

---

## 20. Database Setup Instructions

To provision live PostgreSQL storage on Supabase:

1. **Create a Supabase Project:**
   Navigate to [database.new](https://database.new) and create a project.
2. **Execute SQL Migrations:**
   In the Supabase Dashboard -> **SQL Editor**, run the migration files in exact numerical sequence:
   - Run `supabase/migrations/20261015000000_initial_cyberops_soc_schema.sql`
   - Run `supabase/migrations/20261016000000_user_registration_and_governance.sql`
   - Run `supabase/migrations/20261031021500_super_admin_reference_datasets_aggregate_rpc.sql`
   - Run `supabase/migrations/20261104000000_detection_improvement_recommendations.sql`
3. **Execute Seed File (Optional):**
   - Run `supabase/seed.sql` to initialize the bootstrap state record and baseline audit log.
4. **Bootstrap Initial Super Admin:**
   - Register an administrator account on the `/signup` screen using `INITIAL_SUPER_ADMIN_EMAIL`.
   - **Default / Production Target:**
     ```bash
     npm run bootstrap:admin -- --confirm-project=your-project-id.supabase.co
     ```
   - **Staging Target (`KRYPTRION-STAGING` — exact project ref confirmation required):**
     ```bash
     npm run bootstrap:admin:staging -- --confirm-project=jeotpwugwxrpgnpnnlqj
     ```
     *(Note: Live staging migration execution and staging bootstrap against `jeotpwugwxrpgnpnnlqj` have not yet been executed. See [docs/SUPER_ADMIN_BOOTSTRAP.md](docs/SUPER_ADMIN_BOOTSTRAP.md) for full staging and default bootstrap guardrails.)*
   - Sign in as the Super Admin at `/login` and access the Platform Governance dashboard at `/admin`.

---

## 21. Security Measures

- **No Public Client Secrets:** `SUPABASE_SERVICE_ROLE_KEY` and `GEMINI_API_KEY` are strictly confined to `server.ts` and Node.js runtime memory.
- **Fail-Closed Authorization:** Authorization checks fail closed (`deny by default`). If a role is missing or unapproved, all operational access is blocked.
- **Cryptographic Token Verification:** All AI Copilot endpoints cryptographically verify JWTs via `getUser()` and fetch the caller's authoritative role from `user_profiles`.
- **WORM Audit Trail Immutability:** Dedicated database triggers raise PostgreSQL exceptions on any `UPDATE` or `DELETE` attempt against `public.audit_logs`.
- **Strict Role Isolation:** Super Admins cannot read private operational alerts; IT Operations cannot access alerts outside assigned remediation tasks; SOC investigation notes are hidden from engineers and administrators.
- **Anti-Prompt-Injection Delimiters:** Telemetry strings are encoded into HTML entities and wrapped in structural boundaries before sending to Google Gemini.
- **Rate Limiting & Concurrency Throttling:** Sliding-window rate limiters prevent API abuse and denial-of-service.

---

## 22. Testing and Verification Instructions

The repository includes over 45 comprehensive test suites located in `src/test/`:

| Test Suite File | Coverage Focus | Test Count |
|---|---|:---:|
| `src/test/sanityCheck.ts` | MITRE reference data, deterministic triage rules, role capabilities | Baseline (3 Tests) |
| `src/test/authAndGovernanceTest.ts` | Triggers, anti-self-approval, password recovery, session isolation | 118 Tests |
| `src/test/copilotBackendTest.ts` | Token verification, role isolation, prompt sanitization, rate limits | 173 Tests |
| `src/test/copilotPhase1AutomaticContextTest.ts` | Automatic intent detection, role boundaries, model indicator, safe Markdown | 33 Tests |
| `src/test/copilotPhase2RagTest.ts` | Role-scoped knowledge stores, bracketed citations, anti-injection, repository mode separation | 38 Tests |
| `src/test/copilotUiTest.ts` | Client error wrapping, zero client leakage, drawer invariants | 51 Tests |
| `src/test/geminiSmokeReportingTest.ts` | Offline exit codes, 503 high demand handling, timeout resilience | 5 Tests |
| `src/test/incidentResponseLifecycleTest.ts` | 5-stage collaborative incident response lifecycle | Full Suite |
| `src/test/itOperationsKnowledgeTest.ts` | IT Operations knowledge overview, metrics, and dataset verification | Full Suite |
| `src/test/stagingEnvironmentTest.ts` | Explicit `KRYPTRION_ENV=staging` isolation, URL bypass rejection, secret guards, `dev:staging`/`runBootstrap()` fail-closed checks | 44 Tests |
| `src/test/superAdminAggregateRpcTest.ts` | RPC contract, 31 metrics, placeholder sentinels, zero Cartesian product | Full Suite |

### Running the Test Suites
```bash
# Run all primary unit, integration, and Copilot test suites
npm test

# Run explicit staging environment isolation & security suite (44 tests)
npm run test:staging

# Run Copilot Phase 2 Grounded RAG test suite (38 tests)
npm run test:copilot:phase2

# Run Copilot Phase 1 Automatic Context & UX test suite (33 tests)
npm run test:copilot:phase1

# Run complete Copilot test matrix
npm run test:copilot

# Run Auth & Governance suite
npm run test:auth

# Run Account Activity suite
npm run test:activity

# Run IT Operations knowledge verification suite
npx tsx src/test/itOperationsKnowledgeTest.ts

# Baseline sanity check
npx tsx src/test/sanityCheck.ts
```

---

## 23. Deployment Information

### Containerization & Cloud Run
KRYPTRION is container-ready and fully compatible with Google Cloud Run, AWS ECS, or Docker:
- **Port Binding:** Evaluates `PORT` (or Cloud Run default `8080`), falling back to `3000` in development.
- **Dual Process Management:** `server.ts` bootstraps TypeScript ESM execution via `tsx` or direct Node execution.
- **Static Asset Serving:** In production (`NODE_ENV=production`), Express serves `dist/` by default (`npm start`), or `dist-staging/` when `KRYPTRION_ENV=staging` (`npm run start:staging`), with an SPA HTML5 history fallback and `/healthz` environment metadata (`kryprionEnv` and `targetProjectRef` reported when staging is active).

---

## 24. Screenshots & Visual Interface Layouts

> **Notice:** Static image files (`.png`, `.jpg`) are intentionally excluded from git version control to keep repository size lean. Evaluators can view the live interfaces directly by launching `npm run dev`. Below are the documented interface layouts:

### Interface Layout Hierarchy

1. **Modern Enterprise Workspace Shell (Phase 3)**
   - *AppHeader:* Obsidian frosted glass bar (`#070914`), glowing branding mark with compact and neatly aligned WORKSPACE badge, live ticking IST clock (`formatTimeIST`) with UTC sync tooltip, operational queue counter, theme switcher, and z-50 profile menu with direct "Visit Public Website" access.
   - *AppSidebar:* Collapsible desktop icon rail (`w-16` / `w-64`) with smooth transitions, modern `rounded-xl` navigation buttons with glowing active indicators, streamlined footer with MITRE v14.1 reference, and mobile drawer with backdrop overlay.
   - *WorkspaceLayout:* Jitter-free layout architecture (`h-screen overflow-hidden`) with quiet banner handling (`showErrorOnly={true}`), suppressing repetitive healthy storage notices and keeping focus on operational dashboards.

2. **Public Authentication Portal (`/login`, `/signup`)**
   - Clean dark/light dual-theme interface with cyber grid background.
   - Quick "Demo Persona Switcher" in development mode for instantaneous role testing.
   - Password reset modal with neutral status messaging.

3. **SOC Analyst Workspace (`/analyst`)**
   - *Top Navigation:* Callsign, active role badge, threat level indicator, live IST time, and AI Copilot trigger.
   - *Alert Queue View:* Tabbed triage queue with severity badges, source/destination IPs, and confidence bars.
   - *Investigation Drawer:* Slide-out pane with full Sysmon Event telemetry, parent process lineage, and immutable analyst notes.
   - *Simulation Modal:* Synthetic event injector supporting T1047, T1053.005, and T1486 with live persistence status.

4. **Security Engineer Workspace (`/engineer`)**
   - *MITRE Matrix Visualizer:* Heatmap grid of all 14 enterprise tactics with coverage percentages.
   - *Detection Workbench:* Side-by-side Sigma YAML editor and controlled simulation preview panel.
   - *Recommendations Board:* Lifecycle cards tracking detection gaps from proposal to validation.

5. **IT Operations Workspace (`/it-operations`)**
   - *Remediation Tasks Kanban:* Pending, In-Progress, and Completed task columns.
   - *Host Containment Modal:* Emergency endpoint isolation toggle with justification prompt.
   - *Task Completion Modal:* Radio selection separating Real Endpoint Remediation from Synthetic Simulation Verification.

6. **Super Admin Platform Governance (`/admin`)**
   - *Operator Approval Table:* User directory with single-click approval, role assignment, and account locking.
   - *Reference Datasets Summary:* Visual metric cards rendering 31 KPIs computed by the PostgreSQL RPC.
   - *Audit Trail Viewer:* Filterable, paginated WORM audit logs with JSON metadata inspection and CSV export.

7. **AI Security Copilot Drawer (Floating)**
   - Slide-over panel accessible from bottom-right across all views.
   - Context tags indicating active alert or task ID.
   - Prompt suggestion chips tailored to the authenticated role.
   - Streaming/advisory response container with prominent `AI ADVISORY` banner.

---

## 25. Known Limitations and Pending Features

- **Live SIEM Agent Ingestion:** The current release processes synthetic and demonstration telemetry; live Windows Event Forwarding (WEF) and Kafka stream ingestion are planned for v2.0.
- **Model Capacity Saturation:** During peak Google Cloud hours, `gemini-3.8-flash` may return HTTP 503 high demand. The application defaults to `gemini-3.1-flash-lite` for reliable sub-second responses.
- **Single Active Tenant:** Designed for single-tenant enterprise deployments; multi-tenant database partitioning is not yet implemented.

---

## 26. Future Improvements

- **Native Sigma Engine:** Full in-memory YAML compiler for Sigma rules matching arbitrary custom fields.
- **Automated Webhook Dispatch:** Webhook triggers to PagerDuty, Slack, and Jira Service Management upon task creation.
- **Biometric WebAuthn Support:** Hardware security key (YubiKey / FIDO2) multi-factor authentication for Super Admin governance.
- **Vector Search for Investigation Notes:** Retrieval-augmented generation (RAG) across historical resolved alerts and closed incident tasks.

---

## 27. Author and Project Contribution Information

- **Project Lead & AI Data Engineer:** Rishik Arjula  
- **Email:** `rishikrishi10@gmail.com`  
- **GitHub Repository:** [https://github.com/RishikArjula/cyberops-soc-ai](https://github.com/RishikArjula/cyberops-soc-ai)  
- **License:** MIT License  
- **Contribution Guidelines:** Pull requests are welcome. Ensure all changes pass `npm run lint`, `npm test`, and `npm run build` prior to submission.
