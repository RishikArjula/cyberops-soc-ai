/**
 * KRYPTRION — Hybrid Copilot Four-Role Operational & RAG Regression Test Suite
 *
 * Fully isolated, deterministic automated regression tests (mocked Render RAG + mocked Gemini +
 * request-scoped local repositories; zero external network calls, zero live database mutations,
 * zero secrets).
 *
 * Scenarios verified across all four roles (soc_analyst, security_engineer, it_operations, super_admin):
 * 1. General cybersecurity question ("What is cybersecurity?") -> Render RAG with PDF citations.
 * 2. Alert lookup ("Explain ALT-2026-1046") & operational alert summaries -> website operational data + Gemini.
 * 3. Task lookup ("Explain TSK-2026-001"), stale workspace entityId override, & task summaries -> Gemini.
 * 4. Role & responsibility questions ("What is my role and responsibilities?") -> server-verified profile.
 * 5. Unauthorized alert & task access -> HTTP 403 ACCESS_DENIED.
 * 6. Unapproved / disabled account -> HTTP 403 ACCOUNT_NOT_APPROVED.
 * 7. Missing / invalid JWT -> HTTP 401 UNAUTHENTICATED / INVALID_TOKEN.
 * 8. Missing / nonexistent alert ("Explain ALT-9999-9999") -> clear not-found response, no fabrication.
 * 9. Cross-role boundaries preserved (Super Admin governance health vs alert isolation; IT Ops MITRE denial).
 * 10. Existing CopilotChatResponse contract & citations intact across both RAG and operational paths.
 */

import express from 'express';
import { createCopilotRouter } from '../server/ai/copilotRouter';
import { GeminiCopilotService } from '../server/ai/geminiClient';
import { ExternalRagClient } from '../server/ai/ragClient';
import { InMemoryUsageController } from '../server/ai/copilotUsageControl';
import { TokenVerifier } from '../server/ai/copilotAuth';
import { RepositoryBundle } from '../repositories';
import { LocalAlertRepository } from '../repositories/local/LocalAlertRepository';
import { LocalAuditLogRepository } from '../repositories/local/LocalAuditLogRepository';
import { LocalMITRERepository } from '../repositories/local/LocalMITRERepository';
import { LocalDetectionRecommendationRepository } from '../repositories/local/LocalDetectionRecommendationRepository';
import { UserProfile } from '../types/auth';
import { IncidentTask } from '../types/audit';

let passed = 0;
let failed = 0;

function assert(condition: boolean, testName: string, detail?: string): void {
  if (condition) {
    passed++;
    console.log(`  [PASS] Test ${passed}: ${testName}`);
  } else {
    failed++;
    console.error(`  [FAIL] Test ${passed + failed}: ${testName}${detail ? ` -> ${detail}` : ''}`);
  }
}

const TEST_USERS: Record<string, UserProfile> = {
  'jwt-soc-analyst': {
    id: 'usr-ops-analyst-01',
    name: 'Alex Mercer',
    email: 'alex@kryptrion.test',
    role: 'soc_analyst',
    callsign: 'SPECTER-1',
    title: 'Senior SOC Analyst',
    accountStatus: 'approved',
  },
  'jwt-sec-engineer': {
    id: 'usr-ops-eng-01',
    name: 'Elena Rostova',
    email: 'elena@kryptrion.test',
    role: 'security_engineer',
    callsign: 'AEGIS-4',
    title: 'Detection Engineer',
    accountStatus: 'approved',
  },
  'jwt-it-ops': {
    id: 'usr-ops-it-01',
    name: 'Marcus Vance',
    email: 'marcus@kryptrion.test',
    role: 'it_operations',
    callsign: 'FORGE-7',
    title: 'IT Operations Lead',
    accountStatus: 'approved',
  },
  'jwt-super-admin': {
    id: 'usr-ops-admin-01',
    name: 'Commander Hayes',
    email: 'hayes@kryptrion.test',
    role: 'super_admin',
    callsign: 'OVERWATCH-1',
    title: 'Platform Administrator',
    accountStatus: 'approved',
  },
  'jwt-pending-user': {
    id: 'usr-ops-pending-01',
    name: 'Pending Operator',
    email: 'pending@kryptrion.test',
    role: 'soc_analyst',
    callsign: 'PENDING-1',
    title: 'Analyst Applicant',
    accountStatus: 'pending',
  },
  'jwt-disabled-user': {
    id: 'usr-ops-disabled-01',
    name: 'Disabled Operator',
    email: 'disabled@kryptrion.test',
    role: 'it_operations',
    callsign: 'LOCKED-1',
    title: 'Former IT Operator',
    accountStatus: 'disabled',
  },
};

const mockTokenVerifier: TokenVerifier = async (token: string) => TEST_USERS[token] || null;

function createTestRepos(customTasks?: IncidentTask[]): RepositoryBundle {
  const auditRepo = new LocalAuditLogRepository();
  if (customTasks) {
    // Wrap getIncidentTasksForUser to test casing/whitespace normalization deterministically
    const baseGetTasks = auditRepo.getIncidentTasksForUser.bind(auditRepo);
    auditRepo.getIncidentTasksForUser = async (user: UserProfile) => {
      if (user.role === 'super_admin') return [];
      if (user.role === 'it_operations') {
        return customTasks.filter((t) => t.assignedRole === 'it_operations');
      }
      if (user.role === 'security_engineer') {
        return customTasks.filter((t) => t.assignedRole === 'security_engineer');
      }
      return customTasks.length > 0 ? customTasks : baseGetTasks(user);
    };
  }
  return {
    alertRepo: new LocalAlertRepository(),
    auditRepo,
    mitreRepo: new LocalMITRERepository(),
    recommendationRepo: new LocalDetectionRecommendationRepository(auditRepo),
    isLive: false,
    mode: 'development_demo',
  };
}

async function withServer(
  router: express.Router,
  fn: (baseUrl: string) => Promise<void>
): Promise<void> {
  const app = express();
  app.use(express.json());
  app.use('/api/copilot', router);

  const server = app.listen(0);
  const address = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function postChat(
  baseUrl: string,
  token: string | null,
  body: Record<string, unknown>,
  extraHeaders: Record<string, string> = {}
): Promise<{ status: number; body: Record<string, any> }> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...extraHeaders,
  };
  if (token !== null) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${baseUrl}/api/copilot/chat`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  const parsed = (await res.json()) as Record<string, any>;
  return { status: res.status, body: parsed };
}

async function runFourRoleOperationalTests(): Promise<void> {
  console.log('\n=== KRYPTRION HYBRID COPILOT — FOUR-ROLE OPERATIONAL REGRESSION SUITE ===\n');

  let ragCallCount = 0;
  let geminiCallCount = 0;
  let lastGeminiSystemInstruction = '';
  let lastGeminiUserContent = '';
  let lastRagAuthHeader = '';

  const mockRagClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async (url, init) => {
      if (String(url).endsWith('/health/ready')) {
        return new Response(
          JSON.stringify({
            status: 'ready',
            application: 'KRYPTRION Role-Based RAG API',
            checks: {
              auth_config: 'ok',
              llm_config: 'ok',
              jwks: 'ok',
              database: 'ok',
              embedding: 'ok',
            },
            knowledge_base: 'ready',
          }),
          {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }
        );
      }
      ragCallCount++;
      lastRagAuthHeader = new Headers(init?.headers).get('Authorization') || '';
      return new Response(
        JSON.stringify({
          answer:
            'Cybersecurity is the practice of protecting systems, networks, and data from unauthorized access, disruption, or compromise.',
          sources: [
            { source: 'nist-csf-2.0.pdf', page: 3 },
            { source: 'cyber-fundamentals.pdf', page: 11 },
          ],
          retrieved_chunks: 2,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    },
  });

  const mockGeminiService = new GeminiCopilotService({}, async (systemInstruction, userContent) => {
    geminiCallCount++;
    lastGeminiSystemInstruction = systemInstruction;
    lastGeminiUserContent = userContent;
    return 'Operational Gemini Copilot advisory response grounded in verified application records.';
  });

  const router = createCopilotRouter({
    geminiService: mockGeminiService,
    ragClient: mockRagClient,
    tokenVerifier: mockTokenVerifier,
    usageController: new InMemoryUsageController({
      maxConcurrentRequests: 10,
      maxRequestsPerMinutePerUser: 200,
    }),
    repositoryBundle: createTestRepos(),
  });

  await withServer(router, async (baseUrl) => {
    // =========================================================================
    // Scenario 1: General Cybersecurity Question -> Render RAG for All 4 Roles
    // =========================================================================
    console.log('-- Scenario 1: General Cybersecurity Question -> Render RAG (All 4 Roles) --');

    for (const [token, role] of [
      ['jwt-soc-analyst', 'soc_analyst'],
      ['jwt-sec-engineer', 'security_engineer'],
      ['jwt-it-ops', 'it_operations'],
      ['jwt-super-admin', 'super_admin'],
    ] as const) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, token, {
        prompt: 'What is cybersecurity?',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore + 1 &&
          geminiCallCount === gemBefore &&
          lastRagAuthHeader === `Bearer ${token}` &&
          body.model === 'kryptrion-rag' &&
          body.role === role &&
          body.isAdvisory === true &&
          Array.isArray(body.retrievedCitations) &&
          body.retrievedCitations.includes('nist-csf-2.0.pdf (p. 3)') &&
          body.retrievedCitations.includes('cyber-fundamentals.pdf (p. 11)'),
        `[${role}] "What is cybersecurity?" routes to Render RAG with PDF citations and zero Gemini calls`
      );
    }

    // =========================================================================
    // Scenario 2: Alert Lookup ("Explain ALT-2026-1046") & Alert Summaries -> Gemini
    // =========================================================================
    console.log('\n-- Scenario 2: Alert Lookup & Operational Summaries -> Gemini --');

    // 2a. SOC Analyst: full alert telemetry + private analyst notes + citation
    {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'Explain ALT-2026-1046',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.contextType === 'alert_triage' &&
          body.entityId === 'ALT-2026-1046' &&
          body.role === 'soc_analyst' &&
          lastGeminiUserContent.includes('Anomalous Volume Shadow Copy Deletion Command') &&
          lastGeminiUserContent.includes('vssadmin.exe delete shadows /all /quiet') &&
          lastGeminiUserContent.includes('Escalated to IR lead. Host isolation proposed.') &&
          Array.isArray(body.retrievedCitations) &&
          body.retrievedCitations.includes('ALERT-ALT-2026-1046'),
        '[soc_analyst] "Explain ALT-2026-1046" uses Gemini with telemetry, private analyst notes, and ALERT citation'
      );
    }

    // 2b. Security Engineer: read-only alert telemetry, private analyst notes REDACTED
    {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, 'jwt-sec-engineer', {
        prompt: 'Explain ALT-2026-1046',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.contextType === 'alert_triage' &&
          body.entityId === 'ALT-2026-1046' &&
          body.role === 'security_engineer' &&
          lastGeminiUserContent.includes('Anomalous Volume Shadow Copy Deletion Command') &&
          !lastGeminiUserContent.includes('Escalated to IR lead. Host isolation proposed.') &&
          Array.isArray(body.retrievedCitations) &&
          body.retrievedCitations.includes('ALERT-ALT-2026-1046'),
        '[security_engineer] "Explain ALT-2026-1046" succeeds with telemetry while redacting private analyst notes'
      );
    }

    // 2c. IT Operations: succeeds for ALT-2026-1046 (linked to TSK-2026-001), private analyst notes REDACTED
    {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, 'jwt-it-ops', {
        prompt: 'Explain ALT-2026-1046',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.contextType === 'alert_triage' &&
          body.entityId === 'ALT-2026-1046' &&
          body.role === 'it_operations' &&
          lastGeminiUserContent.includes('Anomalous Volume Shadow Copy Deletion Command') &&
          !lastGeminiUserContent.includes('Escalated to IR lead. Host isolation proposed.'),
        '[it_operations] "Explain ALT-2026-1046" succeeds (linked to TSK-2026-001) and redacts private analyst notes'
      );
    }

    // 2d. Operational alert summaries without an explicit alert ID
    {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'Summarize the open alerts in our queue',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.contextType === 'alert_triage' &&
          lastGeminiUserContent.includes('Authorized Security Alerts Summary') &&
          lastGeminiUserContent.includes('ALT-2026-1049') &&
          lastGeminiUserContent.includes('ALT-2026-1046'),
        '[soc_analyst] Alert summary without explicit ID retrieves live authorized alerts via Gemini'
      );
    }

    {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status } = await postChat(baseUrl, 'jwt-it-ops', {
        prompt: 'Show me the open alerts assigned to me',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          lastGeminiUserContent.includes('ALT-2026-1046') &&
          lastGeminiUserContent.includes('ALT-2026-1047') &&
          !lastGeminiUserContent.includes('ALT-2026-1049') &&
          !lastGeminiUserContent.includes('Escalated to IR lead'),
        '[it_operations] Alert summary without explicit ID returns only task-linked alerts and excludes unassigned ALT-2026-1049'
      );
    }

    // =========================================================================
    // Scenario 3: Task Lookup, Stale Workspace entityId Override & Task Summaries
    // =========================================================================
    console.log('\n-- Scenario 3: Task Lookup, Stale Entity Override & Task Summaries --');

    // 3a. IT Operations asks about TSK-2026-001 while stale workspace selectedAlertId='ALT-2026-1046' is sent
    {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, 'jwt-it-ops', {
        prompt: 'Explain TSK-2026-001',
        entityId: 'ALT-2026-1046',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.contextType === 'remediation_task' &&
          body.entityId === 'TSK-2026-001' &&
          lastGeminiUserContent.includes('Verify File Server Offline Snapshot Integrity'),
        '[it_operations] Explicit TSK-2026-001 overrides stale workspace entityId (ALT-2026-1046) without false 403'
      );
    }

    // 3b. IT Operations asks about assigned ALT-2026-1046 while stale unassigned ALT-2026-1049 is in workspace state
    {
      const { status, body } = await postChat(baseUrl, 'jwt-it-ops', {
        prompt: 'Explain ALT-2026-1046',
        entityId: 'ALT-2026-1049',
      });
      assert(
        status === 200 &&
          body.contextType === 'alert_triage' &&
          body.entityId === 'ALT-2026-1046' &&
          lastGeminiUserContent.includes('FILESERVER-01'),
        '[it_operations] Explicit ALT-2026-1046 overrides stale unassigned workspace entityId (ALT-2026-1049)'
      );
    }

    // 3c. SOC Analyst can inspect both IT Ops task (TSK-2026-001) and Security Engineer task (TSK-2026-003)
    {
      const res1 = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'Explain TSK-2026-001',
        entityId: 'ALT-2026-1049',
      });
      const res2 = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'Explain TSK-2026-003',
      });
      assert(
        res1.status === 200 &&
          res1.body.entityId === 'TSK-2026-001' &&
          res2.status === 200 &&
          res2.body.entityId === 'TSK-2026-003',
        '[soc_analyst] Can inspect all incident tasks (TSK-2026-001 and TSK-2026-003)'
      );
    }

    // 3d. Security Engineer can inspect assigned TSK-2026-003, denied on IT Ops TSK-2026-001
    {
      const resAllowed = await postChat(baseUrl, 'jwt-sec-engineer', {
        prompt: 'Explain TSK-2026-003',
      });
      const allowedOk =
        resAllowed.status === 200 &&
        resAllowed.body.contextType === 'remediation_task' &&
        resAllowed.body.entityId === 'TSK-2026-003' &&
        lastGeminiUserContent.includes('Configure Edge Firewall Rate Limiting');

      const resDenied = await postChat(baseUrl, 'jwt-sec-engineer', {
        prompt: 'Explain TSK-2026-001',
      });
      assert(
        allowedOk && resDenied.status === 403 && resDenied.body.code === 'ACCESS_DENIED',
        '[security_engineer] Allowed on assigned TSK-2026-003 and blocked (403) on IT Operations TSK-2026-001'
      );
    }

    // 3e. IT Operations denied on Security Engineer task TSK-2026-003
    {
      const resDenied = await postChat(baseUrl, 'jwt-it-ops', {
        prompt: 'Explain TSK-2026-003',
      });
      assert(
        resDenied.status === 403 && resDenied.body.code === 'ACCESS_DENIED',
        '[it_operations] Blocked (403 ACCESS_DENIED) on non-IT-Operations task TSK-2026-003'
      );
    }

    // 3f. Operational task summary without explicit task ID
    {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, 'jwt-it-ops', {
        prompt: 'What remediation tasks are assigned to me?',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.contextType === 'remediation_task' &&
          lastGeminiUserContent.includes('Authorized Remediation Tasks Summary') &&
          lastGeminiUserContent.includes('TSK-2026-001') &&
          lastGeminiUserContent.includes('TSK-2026-002') &&
          !lastGeminiUserContent.includes('TSK-2026-003'),
        '[it_operations] Task summary without explicit ID returns only IT Operations tasks'
      );
    }

    // =========================================================================
    // Scenario 4: Role & Responsibility Questions -> Server-Verified Profile
    // =========================================================================
    console.log('\n-- Scenario 4: Role & Responsibility Questions -> Verified Profile --');

    for (const [token, expectedRole, expectedEmail, expectedLabel] of [
      ['jwt-soc-analyst', 'soc_analyst', 'alex@kryptrion.test', 'SOC Analyst'],
      ['jwt-sec-engineer', 'security_engineer', 'elena@kryptrion.test', 'Security Engineer'],
      ['jwt-it-ops', 'it_operations', 'marcus@kryptrion.test', 'IT Operations'],
      ['jwt-super-admin', 'super_admin', 'hayes@kryptrion.test', 'Platform Administrator'],
    ] as const) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(
        baseUrl,
        token,
        {
          prompt: 'What is my role and responsibilities?',
          role: 'super_admin', // Spoofed body role must be ignored
        },
        { 'x-user-role': 'soc_analyst' } // Spoofed header must be ignored
      );
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.role === expectedRole &&
          lastGeminiSystemInstruction.includes(`Role: ${expectedRole}`) &&
          lastGeminiUserContent.includes('Verified Operator Profile (Server-Authenticated):') &&
          lastGeminiUserContent.includes(expectedEmail) &&
          lastGeminiUserContent.includes(expectedLabel),
        `[${expectedRole}] Role/responsibility query routes to website Gemini with server-verified profile (ignoring spoofed role)`
      );
    }

    // =========================================================================
    // Scenario 5: Unauthorized Alert & Task Access -> HTTP 403 ACCESS_DENIED
    // =========================================================================
    console.log('\n-- Scenario 5: Unauthorized Alert & Task Access -> HTTP 403 --');

    const unauthorizedCases: Array<{ label: string; token: string; prompt: string }> = [
      {
        label: 'Super Admin querying ALT-2026-1046',
        token: 'jwt-super-admin',
        prompt: 'Explain ALT-2026-1046',
      },
      {
        label: 'Super Admin summarizing open alerts',
        token: 'jwt-super-admin',
        prompt: 'Summarize open alerts in the queue',
      },
      {
        label: 'Super Admin querying TSK-2026-001',
        token: 'jwt-super-admin',
        prompt: 'Explain TSK-2026-001',
      },
      {
        label: 'Super Admin listing remediation tasks',
        token: 'jwt-super-admin',
        prompt: 'What remediation tasks are open?',
      },
      {
        label: 'IT Operations querying unassigned alert ALT-2026-1049',
        token: 'jwt-it-ops',
        prompt: 'Explain ALT-2026-1049',
      },
    ];

    for (const tc of unauthorizedCases) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, tc.token, { prompt: tc.prompt });
      assert(
        status === 403 &&
          body.code === 'ACCESS_DENIED' &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore,
        `${tc.label} -> HTTP 403 ACCESS_DENIED without hitting RAG or Gemini`
      );
    }

    // =========================================================================
    // Scenario 6: Unapproved / Disabled Accounts -> HTTP 403 ACCOUNT_NOT_APPROVED
    // =========================================================================
    console.log('\n-- Scenario 6: Unapproved & Disabled Accounts -> Denial --');

    for (const [token, label] of [
      ['jwt-pending-user', 'Pending account'],
      ['jwt-disabled-user', 'Disabled account'],
    ] as const) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, token, {
        prompt: 'What is cybersecurity?',
      });
      assert(
        status === 403 &&
          body.code === 'ACCOUNT_NOT_APPROVED' &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore,
        `${label} is denied with HTTP 403 ACCOUNT_NOT_APPROVED`
      );
    }

    // =========================================================================
    // Scenario 7: Missing / Invalid JWT -> HTTP 401
    // =========================================================================
    console.log('\n-- Scenario 7: Missing & Invalid JWT -> HTTP 401 --');

    {
      const missingRes = await postChat(baseUrl, null, { prompt: 'Explain ALT-2026-1046' });
      const invalidRes = await postChat(baseUrl, 'jwt-invalid-forged-token', {
        prompt: 'Explain ALT-2026-1046',
      });
      assert(
        missingRes.status === 401 && missingRes.body.code === 'UNAUTHENTICATED',
        'Missing Authorization header returns HTTP 401 UNAUTHENTICATED'
      );
      assert(
        invalidRes.status === 401 && invalidRes.body.code === 'INVALID_TOKEN',
        'Invalid Bearer JWT returns HTTP 401 INVALID_TOKEN'
      );
    }

    // =========================================================================
    // Scenario 8: Missing / Nonexistent Alert -> Clear Not-Found, No Fabrication
    // =========================================================================
    console.log('\n-- Scenario 8: Missing / Nonexistent Alert -> No Fabricated Data --');

    for (const [token, role] of [
      ['jwt-soc-analyst', 'soc_analyst'],
      ['jwt-sec-engineer', 'security_engineer'],
    ] as const) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, token, {
        prompt: 'Explain ALT-9999-9999',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.contextType === 'alert_triage' &&
          body.entityId === 'ALT-9999-9999' &&
          lastGeminiUserContent.includes('Alert "ALT-9999-9999" was not found') &&
          lastGeminiUserContent.includes('Do not fabricate or speculate about alert details') &&
          (!Array.isArray(body.retrievedCitations) ||
            !body.retrievedCitations.includes('ALERT-ALT-9999-9999')),
        `[${role}] Nonexistent ALT-9999-9999 produces explicit not-found context with zero fabricated citation`
      );
    }

    // =========================================================================
    // Scenario 9: Role-Specific Boundaries (Super Admin Health & IT Ops MITRE Denial)
    // =========================================================================
    console.log('\n-- Scenario 9: Cross-Role Boundaries Preserved --');

    // 9a. Super Admin authorized platform health & governance audit logs
    {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const { status, body } = await postChat(baseUrl, 'jwt-super-admin', {
        prompt: 'Summarize platform health and governance audit logs',
      });
      assert(
        status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          body.contextType === 'platform_health' &&
          body.role === 'super_admin' &&
          lastGeminiUserContent.includes('Platform Health: OPERATIONAL') &&
          lastGeminiUserContent.includes('AUD-GOV-001') &&
          lastGeminiUserContent.includes('platform_bootstrap') &&
          !lastGeminiUserContent.includes('AUD-SIM-001') &&
          !lastGeminiUserContent.includes('FILESERVER-01'),
        '[super_admin] Platform health query succeeds with governance audit records (AUD-GOV-001) and zero SOC telemetry'
      );
    }

    // 9b. IT Operations blocked from MITRE detection engineering workspace
    {
      const { status, body } = await postChat(baseUrl, 'jwt-it-ops', {
        prompt: 'Analyze detection coverage for T1059.001',
        contextType: 'mitre_analysis',
      });
      assert(
        status === 403 && body.code === 'ACCESS_DENIED',
        '[it_operations] Blocked (403 ACCESS_DENIED) from MITRE detection analysis workspace'
      );
    }

    // 9c. Security Engineer allowed on MITRE detection analysis workspace
    {
      const { status, body } = await postChat(baseUrl, 'jwt-sec-engineer', {
        prompt: 'Analyze detection coverage for T1059.001',
      });
      assert(
        status === 200 &&
          body.contextType === 'mitre_analysis' &&
          body.entityId === 'T1059.001' &&
          lastGeminiUserContent.includes('T1059.001'),
        '[security_engineer] Allowed on MITRE ATT&CK detection analysis for T1059.001'
      );
    }

    // =========================================================================
    // Scenario 10: Existing Copilot Contract Preserved Across Both Paths
    // =========================================================================
    console.log('\n-- Scenario 10: CopilotChatResponse Contract Compatibility --');

    {
      const opsRes = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'Explain ALT-2026-1046',
      });
      const ragRes = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'What is phishing?',
      });

      const hasContractFields = (b: Record<string, any>) =>
        typeof b.response === 'string' &&
        b.response === b.text &&
        typeof b.role === 'string' &&
        typeof b.contextType === 'string' &&
        b.isAdvisory === true &&
        typeof b.disclaimer === 'string' &&
        typeof b.timestamp === 'string' &&
        typeof b.model === 'string' &&
        Array.isArray(b.retrievedCitations) &&
        typeof b.detectedIntent?.category === 'string';

      assert(
        opsRes.status === 200 &&
          ragRes.status === 200 &&
          hasContractFields(opsRes.body) &&
          hasContractFields(ragRes.body) &&
          opsRes.body.model !== 'kryptrion-rag' &&
          ragRes.body.model === 'kryptrion-rag',
        'Both operational Gemini and external Render RAG responses satisfy the full CopilotChatResponse contract'
      );
    }

    // 10b. Stale workspace entityId mismatch must NOT cause false 403 or bogus technique lookup
    {
      const taskSummaryWithStaleAlert = await postChat(baseUrl, 'jwt-it-ops', {
        prompt: 'What remediation tasks are assigned to me?',
        entityId: 'ALT-2026-1046',
      });
      assert(
        taskSummaryWithStaleAlert.status === 200 &&
          taskSummaryWithStaleAlert.body.contextType === 'remediation_task' &&
          taskSummaryWithStaleAlert.body.entityId === undefined &&
          lastGeminiUserContent.includes('Authorized Remediation Tasks Summary') &&
          lastGeminiUserContent.includes('TSK-2026-001'),
        '[it_operations] Asking for task summary while workspace has stale ALT-2026-1046 succeeds without false 403'
      );

      const mitreWithStaleAlert = await postChat(baseUrl, 'jwt-sec-engineer', {
        prompt: 'Show me MITRE detection coverage gaps',
        entityId: 'ALT-2026-1046',
      });
      assert(
        mitreWithStaleAlert.status === 200 &&
          mitreWithStaleAlert.body.contextType === 'mitre_analysis' &&
          mitreWithStaleAlert.body.entityId === undefined &&
          lastGeminiUserContent.includes('MITRE ATT&amp;CK v14.1 Coverage Summary'),
        '[security_engineer] Asking for MITRE coverage while workspace has stale ALT-2026-1046 returns coverage summary'
      );

      const adminWithOperationalEntity = await postChat(baseUrl, 'jwt-super-admin', {
        prompt: 'Summarize platform health and governance audit logs',
        entityId: 'ALT-2026-1046',
      });
      assert(
        adminWithOperationalEntity.status === 403 &&
          adminWithOperationalEntity.body.code === 'ACCESS_DENIED',
        '[super_admin] Operational entityId ALT-2026-1046 is NEVER stripped and always returns 403 ACCESS_DENIED'
      );

      const lowercaseExplicitAlert = await postChat(baseUrl, 'jwt-soc-analyst', {
        prompt: 'Explain this alert',
        contextType: 'alert_triage',
        entityId: 'alt-2026-1046',
      });
      assert(
        lowercaseExplicitAlert.status === 200 &&
          lastGeminiUserContent.includes('Anomalous Volume Shadow Copy Deletion Command'),
        '[soc_analyst] Lowercase explicit entityId "alt-2026-1046" resolves real alert telemetry'
      );
    }
  });

  // ===========================================================================
  // Extra Case-Sensitivity / Whitespace Normalization Test for IT Ops Scoping
  // ===========================================================================
  console.log('\n-- Bonus Regression: IT Operations Case/Whitespace Alert Assignment Normalization --');

  const mixedCaseTasks: IncidentTask[] = [
    {
      id: 'TSK-2026-099',
      title: 'Verify Ransomware Containment on File Server',
      description: 'Verify containment for mixed-case linked alert ID.',
      assignedRole: 'it_operations',
      status: 'pending',
      priority: 'critical',
      createdAt: '2026-10-12T04:02:00Z',
      targetAsset: 'FILESERVER-01',
      suggestedActionType: 'isolate_host',
      associatedAlertId: '  alt-2026-1046  ',
    },
  ];

  const normalizedRouter = createCopilotRouter({
    geminiService: mockGeminiService,
    ragClient: mockRagClient,
    tokenVerifier: mockTokenVerifier,
    usageController: new InMemoryUsageController(),
    repositoryBundle: createTestRepos(mixedCaseTasks),
  });

  await withServer(normalizedRouter, async (baseUrl) => {
    const { status, body } = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Explain ALT-2026-1046',
    });
    assert(
      status === 200 &&
        body.entityId === 'ALT-2026-1046' &&
        lastGeminiUserContent.includes('Anomalous Volume Shadow Copy Deletion Command') &&
        lastGeminiUserContent.includes('FILESERVER-01') &&
        !lastGeminiUserContent.includes('Escalated to IR lead') &&
        Array.isArray(body.retrievedCitations) &&
        body.retrievedCitations.includes('ALERT-ALT-2026-1046'),
      '[it_operations] Case/whitespace-padded associatedAlertId ("  alt-2026-1046  ") retrieves real ALT-2026-1046 telemetry & citation while redacting private notes'
    );
  });

  console.log(`\n=== SUMMARY: ${passed} passed, ${failed} failed ===\n`);
  if (failed > 0) {
    process.exit(1);
  }
}

runFourRoleOperationalTests().catch((err) => {
  console.error('Fatal error running four-role operational tests:', err);
  process.exit(1);
});
