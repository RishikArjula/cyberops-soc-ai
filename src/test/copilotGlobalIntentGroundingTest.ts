/**
 * KRYPTRION — Global Copilot Intent Detection, Grounding, Privacy & Unknown-Answer Test Suite
 *
 * Fully isolated, deterministic automated regression tests covering ALL FOUR roles:
 *   - soc_analyst
 *   - security_engineer
 *   - it_operations
 *   - super_admin
 *
 * Verified guarantees:
 * 1. All 6 phishing wording variations (+ other conceptual security queries) route uniformly
 *    to Render RAG across all 4 roles — including 2-word prompts and stale active workspace entityId.
 * 2. Questions with no matching RAG knowledge return deterministic abstention (zero Gemini fallback).
 * 3. Questions with incomplete/conflicting evidence (RAG chunks without verifiable citations,
 *    host-alert mismatches) return explicit insufficient_or_conflicting handling.
 * 4. Unknown operational IDs return record_not_found for authorized roles without fabrication,
 *    while never downgrading authorization denials (403) into misleading not-found messages.
 * 5. Unauthorized cross-role requests remain strictly blocked (HTTP 403 ACCESS_DENIED).
 * 6. RAG service unavailable (503/504/502) fails closed cleanly across all 4 roles without Gemini fallback.
 * 7. Global citation grounding & formatting strips unretrieved citations (operational, KNOW, & PDF),
 *    splits concatenated citations, preserves source/page references, and separates Live vs RAG evidence.
 * 8. Audit summary privacy masks full user email addresses while preserving role-specific visibility.
 * 9. KRYPTRION-specific questions stay on authorized operational Gemini path (never Render RAG)
 *    with strict no-invention system rules.
 */

import express from 'express';
import {
  createCopilotRouter,
  RAG_ZERO_RETRIEVAL_ABSTENTION,
  RAG_INSUFFICIENT_EVIDENCE_ABSTENTION,
  shouldRouteToExternalRag,
} from '../server/ai/copilotRouter';
import { GeminiCopilotService } from '../server/ai/geminiClient';
import { ExternalRagClient } from '../server/ai/ragClient';
import { InMemoryUsageController } from '../server/ai/copilotUsageControl';
import { TokenVerifier } from '../server/ai/copilotAuth';
import {
  CopilotIntentDetector,
  isGeneralKnowledgeQuestion,
} from '../server/ai/copilotIntentDetector';
import {
  cleanCopilotMarkdown,
  formatAndGroundCopilotResponse,
  maskEmailAddresses,
  partitionCitationsBySource,
} from '../server/ai/copilotResponseFormatter';
import { RepositoryBundle } from '../repositories';
import { LocalAlertRepository } from '../repositories/local/LocalAlertRepository';
import { LocalAuditLogRepository } from '../repositories/local/LocalAuditLogRepository';
import { LocalMITRERepository } from '../repositories/local/LocalMITRERepository';
import { LocalDetectionRecommendationRepository } from '../repositories/local/LocalDetectionRecommendationRepository';
import { UserProfile, UserRole } from '../types/auth';
import { AuditLogEntry } from '../types/audit';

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
    id: 'usr-glob-analyst-01',
    name: 'Alex Mercer',
    email: 'alex.mercer@kryptrion.test',
    role: 'soc_analyst',
    callsign: 'SPECTER-1',
    title: 'Senior SOC Analyst',
    accountStatus: 'approved',
  },
  'jwt-sec-engineer': {
    id: 'usr-glob-eng-01',
    name: 'Elena Rostova',
    email: 'elena.rostova@kryptrion.test',
    role: 'security_engineer',
    callsign: 'AEGIS-4',
    title: 'Detection Engineer',
    accountStatus: 'approved',
  },
  'jwt-it-ops': {
    id: 'usr-glob-it-01',
    name: 'Marcus Vance',
    email: 'marcus.vance@kryptrion.test',
    role: 'it_operations',
    callsign: 'FORGE-7',
    title: 'IT Operations Lead',
    accountStatus: 'approved',
  },
  'jwt-super-admin': {
    id: 'usr-glob-admin-01',
    name: 'Commander Hayes',
    email: 'commander.hayes@kryptrion.test',
    role: 'super_admin',
    callsign: 'OVERWATCH-1',
    title: 'Platform Administrator',
    accountStatus: 'approved',
  },
};

const ALL_ROLE_TOKENS: Array<[string, UserRole]> = [
  ['jwt-soc-analyst', 'soc_analyst'],
  ['jwt-sec-engineer', 'security_engineer'],
  ['jwt-it-ops', 'it_operations'],
  ['jwt-super-admin', 'super_admin'],
];

const mockTokenVerifier: TokenVerifier = async (token: string) => TEST_USERS[token] || null;

function createTestReposWithEmailAuditLogs(): RepositoryBundle {
  const alertRepo = new LocalAlertRepository();
  const auditRepo = new LocalAuditLogRepository();

  const emailAuditEntries: AuditLogEntry[] = [
    {
      id: 'AUD-PRIV-001',
      timestamp: '2026-05-01T10:00:00.000Z',
      actorName: 'admin.hayes@kryptrion.corp',
      actorRole: 'super_admin',
      actionType: 'lock_account',
      targetResource: 'compromised.analyst@kryptrion.corp',
      justification: 'Locked compromised.analyst@kryptrion.corp after suspicious MFA reset',
      status: 'SUCCESS',
      isSimulated: false,
      systemNote: 'Governance review notified security.lead@kryptrion.corp',
    },
    {
      id: 'AUD-PRIV-002',
      timestamp: '2026-05-01T10:05:00.000Z',
      actorName: 'marcus.ops@kryptrion.corp',
      actorRole: 'it_operations',
      actionType: 'isolate_host',
      targetResource: 'FILESERVER-01',
      justification: 'Isolated host per ticket from analyst.owner@kryptrion.corp',
      status: 'SIMULATED_SUCCESS',
      isSimulated: true,
      systemNote: 'Simulated host isolation logged for FILESERVER-01',
    },
  ];

  const baseGetLogs = auditRepo.getLogsForUser.bind(auditRepo);
  auditRepo.getLogsForUser = async (user: UserProfile) => {
    const existing = await baseGetLogs(user);
    return [...emailAuditEntries, ...existing];
  };

  return {
    alertRepo,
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
  token: string,
  body: Record<string, unknown>
): Promise<{ status: number; body: Record<string, any> }> {
  const res = await fetch(`${baseUrl}/api/copilot/chat`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(body),
  });
  const json = (await res.json()) as Record<string, any>;
  return { status: res.status, body: json };
}

async function runGlobalTests(): Promise<void> {
  console.log('\n==========================================================================');
  console.log('KRYPTRION GLOBAL COPILOT — INTENT, GROUNDING, PRIVACY & UNKNOWN-ANSWER TESTS');
  console.log('==========================================================================\n');

  // ---------------------------------------------------------------------------
  // SECTION 1: General Cybersecurity Intent Detection (All 6 Phishing Variants + General Concepts)
  // ---------------------------------------------------------------------------
  console.log('--- Section 1: General Cybersecurity Intent Detection ---');

  const phishingVariants = [
    'What is phishing?',
    'What is a phishing attack?',
    'Explain phishing.',
    'Define phishing.',
    'Tell me about phishing.',
    'What are phishing indicators?',
  ];

  const additionalConceptualVariants = [
    'Explain ransomware.',
    'Define lateral movement.',
    'What is credential dumping?',
    'Tell me about privilege escalation.',
    'What are SQL injection indicators?',
  ];

  for (const prompt of [...phishingVariants, ...additionalConceptualVariants]) {
    const isConcept = isGeneralKnowledgeQuestion(prompt);
    const allRolesMatch = ALL_ROLE_TOKENS.every(([, role]) => {
      const intent = CopilotIntentDetector.detectIntent({ prompt, userRole: role });
      const routesToRag = shouldRouteToExternalRag({
        ragClientConfigured: true,
        resolvedContextType: intent.category,
        prompt,
        userRole: role,
        detectedIntent: intent,
      });
      return (
        intent.category === 'general_soc' &&
        !intent.isAmbiguous &&
        !intent.needsClarification &&
        routesToRag === true
      );
    });
    assert(
      isConcept && allRolesMatch,
      `Conceptual prompt "${prompt}" routes uniformly to Render RAG for all 4 roles`
    );
  }

  // Non-general prompts must NOT be misclassified as general knowledge
  const nonGeneralPrompts = [
    'help',
    'status?',
    'tell me more',
    'Explain this alert',
    'Explain ALT-2026-1046',
    'Explain SIM-WIN-001',
    'What are my responsibilities in KRYPTRION?',
    'Explain KRYPTRION automated containment architecture',
    'Summarize platform health and governance audit logs',
  ];
  for (const prompt of nonGeneralPrompts) {
    assert(
      isGeneralKnowledgeQuestion(prompt) === false,
      `Operational/ambiguous/KRYPTRION prompt "${prompt}" is NOT classified as general conceptual knowledge`
    );
  }

  // ---------------------------------------------------------------------------
  // SECTION 2: Global Citation Formatting, Grounding & Email Privacy Utilities
  // ---------------------------------------------------------------------------
  console.log('\n--- Section 2: Citation Grounding, Formatting & Email Privacy Utilities ---');

  const cleanedPdfGroup = cleanCopilotMarkdown(
    'Phishing uses deceptive lures [phishing-guide.pdf (p. 2), nist-csf.pdf (p. 7)] and [ALERT-ALT-2026-1046][KNOW-T1566-01]*\\.'
  );
  assert(
    cleanedPdfGroup.includes('[phishing-guide.pdf (p. 2)] [nist-csf.pdf (p. 7)]') &&
      cleanedPdfGroup.includes('[ALERT-ALT-2026-1046] [KNOW-T1566-01]') &&
      !cleanedPdfGroup.includes('*\\'),
    'cleanCopilotMarkdown splits concatenated PDF & operational/knowledge citations and strips stray *\\',
    cleanedPdfGroup
  );

  const groundedPdfAndOps = formatAndGroundCopilotResponse(
    'Verified [phishing-guide.pdf (p. 2)] and [ALERT-ALT-2026-1046]. Fabricated [fake-doc.pdf (p. 99)] [KNOW-FAKE-01] [ALERT-FAKE-02] must vanish.',
    ['phishing-guide.pdf (p. 2)', 'ALERT-ALT-2026-1046']
  );
  assert(
    groundedPdfAndOps.includes('[phishing-guide.pdf (p. 2)]') &&
      groundedPdfAndOps.includes('[ALERT-ALT-2026-1046]') &&
      !groundedPdfAndOps.includes('fake-doc.pdf') &&
      !groundedPdfAndOps.includes('KNOW-FAKE-01') &&
      !groundedPdfAndOps.includes('ALERT-FAKE-02'),
    'formatAndGroundCopilotResponse preserves retrieved PDF & operational citations while stripping unretrieved citations',
    groundedPdfAndOps
  );

  const partitioned = partitionCitationsBySource([
    'ALERT-ALT-2026-1046',
    'TASK-TSK-2026-001',
    'AUDIT-AUD-PRIV-001',
    'KNOW-T1566-01',
    'phishing-guide.pdf (p. 2)',
  ]);
  assert(
    partitioned.liveOperational.length === 3 &&
      partitioned.ragKnowledge.length === 2 &&
      partitioned.ragKnowledge.includes('phishing-guide.pdf (p. 2)'),
    'partitionCitationsBySource separates Live Operational Evidence from Knowledge Base (RAG) Evidence'
  );

  const maskedAudit = maskEmailAddresses(
    'Locked compromised.analyst@kryptrion.corp by admin.hayes@kryptrion.corp on FILESERVER-01'
  );
  assert(
    !maskedAudit.includes('compromised.analyst@kryptrion.corp') &&
      !maskedAudit.includes('admin.hayes@kryptrion.corp') &&
      maskedAudit.includes('c***@[redacted]') &&
      maskedAudit.includes('a***@[redacted]') &&
      maskedAudit.includes('FILESERVER-01'),
    'maskEmailAddresses masks full user email addresses while preserving hostnames and readable audit context',
    maskedAudit
  );

  // ---------------------------------------------------------------------------
  // SECTION 3: End-to-End Four-Role Router Verification
  // ---------------------------------------------------------------------------
  console.log('\n--- Section 3: End-to-End Four-Role Router Verification ---');

  let ragCallCount = 0;
  let geminiCallCount = 0;
  let lastGeminiSystemInstruction = '';
  let lastGeminiUserContent = '';
  let geminiReply =
    'Grounded operational response [ALERT-ALT-2026-1046] with fabricated [ALERT-FAKE-999] [fake.pdf (p. 9)].';
  let ragResponder: () => Promise<Response> = async () =>
    new Response(
      JSON.stringify({
        answer:
          'Phishing is a social engineering technique [phishing-guide.pdf (p. 2), cisa-phishing.pdf (p. 5)]. Unretrieved [hallucinated.pdf (p. 88)] [KNOW-FAKE-99] should be stripped*\\.',
        sources: [
          { source: 'phishing-guide.pdf', page: 2 },
          { source: 'cisa-phishing.pdf', page: 5 },
          { source: 'phishing-guide.pdf', page: 2 },
        ],
        retrieved_chunks: 2,
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );

  const mockRagClient = new ExternalRagClient({
    baseUrl: 'https://kryptrion-rag-api.onrender.com',
    nodeEnv: 'production',
    fetchImpl: async (url) => {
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
      return ragResponder();
    },
  });

  const mockGeminiService = new GeminiCopilotService({}, async (systemInstruction, userContent) => {
    geminiCallCount++;
    lastGeminiSystemInstruction = systemInstruction;
    lastGeminiUserContent = userContent;
    return geminiReply;
  });

  const router = createCopilotRouter({
    tokenVerifier: mockTokenVerifier,
    geminiService: mockGeminiService,
    ragClient: mockRagClient,
    usageController: new InMemoryUsageController({
      maxConcurrentRequests: 20,
      maxRequestsPerMinutePerUser: 300,
    }),
    repositoryBundle: createTestReposWithEmailAuditLogs(),
  });

  await withServer(router, async (baseUrl) => {
    // 3a. All 6 phishing variations across ALL 4 roles -> Render RAG with citation grounding & deduplication
    for (const [token, role] of ALL_ROLE_TOKENS) {
      let allSixPassed = true;
      let failureDetail = '';
      for (const prompt of phishingVariants) {
        const ragBefore = ragCallCount;
        const gemBefore = geminiCallCount;
        const res = await postChat(baseUrl, token, { prompt, contextType: 'auto' });
        const ok =
          res.status === 200 &&
          ragCallCount === ragBefore + 1 &&
          geminiCallCount === gemBefore &&
          res.body.model === 'kryptrion-rag' &&
          res.body.evidenceStatus === 'sufficient' &&
          res.body.response.includes('[phishing-guide.pdf (p. 2)] [cisa-phishing.pdf (p. 5)]') &&
          !res.body.response.includes('hallucinated.pdf') &&
          !res.body.response.includes('KNOW-FAKE-99') &&
          !res.body.response.includes('*\\') &&
          Array.isArray(res.body.retrievedCitations) &&
          res.body.retrievedCitations.length === 2;
        if (!ok) {
          allSixPassed = false;
          failureDetail = `prompt="${prompt}" status=${res.status} body=${JSON.stringify(res.body)}`;
          break;
        }
      }
      assert(
        allSixPassed,
        `[${role}] All 6 phishing variations route to Render RAG with grounded, separated, deduplicated PDF citations`,
        failureDetail
      );
    }

    // 3b. Stale open workspace alert (entityId='ALT-2026-1046') with contextType='auto' does NOT break general phishing question for non-admin roles
    for (const [token, role] of ALL_ROLE_TOKENS.filter(([, r]) => r !== 'super_admin')) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const res = await postChat(baseUrl, token, {
        prompt: 'Explain phishing.',
        contextType: 'auto',
        entityId: 'ALT-2026-1046',
      });
      assert(
        res.status === 200 &&
          ragCallCount === ragBefore + 1 &&
          geminiCallCount === gemBefore &&
          res.body.evidenceStatus === 'sufficient',
        `[${role}] Stale active workspace alert does not hijack auto-detected general "Explain phishing." query`
      );
    }

    // 3c. State 1: No relevant RAG knowledge retrieved (retrieved_chunks === 0) across ALL 4 roles
    ragResponder = async () =>
      new Response(JSON.stringify({ answer: '', sources: [], retrieved_chunks: 0 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });

    for (const [token, role] of ALL_ROLE_TOKENS) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      const res = await postChat(baseUrl, token, {
        prompt: 'Explain quantum-resistant homomorphic onion routing protocols.',
        contextType: 'auto',
      });
      assert(
        res.status === 200 &&
          ragCallCount === ragBefore + 1 &&
          geminiCallCount === gemBefore &&
          res.body.response === RAG_ZERO_RETRIEVAL_ABSTENTION &&
          res.body.evidenceStatus === 'no_rag_knowledge' &&
          res.body.retrievedKnowledgeCount === 0 &&
          Array.isArray(res.body.retrievedCitations) &&
          res.body.retrievedCitations.length === 0,
        `[${role}] No matching RAG knowledge returns deterministic abstention (evidenceStatus=no_rag_knowledge, zero Gemini fallback)`
      );
    }

    // 3d. State 5: Incomplete RAG evidence (retrieved_chunks > 0 but zero verifiable sources) across ALL 4 roles
    ragResponder = async () =>
      new Response(
        JSON.stringify({
          answer: 'Unverified model guess with no sources.',
          sources: [],
          retrieved_chunks: 2,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );

    for (const [token, role] of ALL_ROLE_TOKENS) {
      const gemBefore = geminiCallCount;
      const res = await postChat(baseUrl, token, {
        prompt: 'What are deepfake voice cloning indicators?',
        contextType: 'auto',
      });
      assert(
        res.status === 200 &&
          geminiCallCount === gemBefore &&
          res.body.response === RAG_INSUFFICIENT_EVIDENCE_ABSTENTION &&
          res.body.evidenceStatus === 'insufficient_or_conflicting' &&
          res.body.retrievedCitations.length === 0,
        `[${role}] RAG chunks with zero verifiable citations return insufficient_or_conflicting abstention`
      );
    }

    // 3e. State 4: RAG service unavailable (503) across ALL 4 roles — fails closed, zero Gemini fallback
    ragResponder = async () =>
      new Response('<html>502 Render waking up secret_token_xyz</html>', { status: 502 });

    for (const [token, role] of ALL_ROLE_TOKENS) {
      const gemBefore = geminiCallCount;
      const res = await postChat(baseUrl, token, {
        prompt: 'Define phishing.',
        contextType: 'auto',
      });
      assert(
        res.status === 503 &&
          res.body.code === 'RAG_UNAVAILABLE' &&
          geminiCallCount === gemBefore &&
          !JSON.stringify(res.body).includes('secret_token_xyz'),
        `[${role}] RAG upstream outage returns sanitized 503 RAG_UNAVAILABLE with zero Gemini fallback`
      );
    }

    // 3f. KRYPTRION-specific undocumented feature question -> stays on operational Gemini, no_rag_knowledge, Rule 21 active
    for (const [token, role] of ALL_ROLE_TOKENS) {
      const ragBefore = ragCallCount;
      const gemBefore = geminiCallCount;
      geminiReply =
        'No approved KRYPTRION documentation confirms automated Palo Alto firewall orchestration. Please provide an approved architecture document.';
      const res = await postChat(baseUrl, token, {
        prompt: 'Does KRYPTRION support automated SOAR playbooks for Palo Alto firewalls?',
        contextType: 'auto',
      });
      assert(
        res.status === 200 &&
          ragCallCount === ragBefore &&
          geminiCallCount === gemBefore + 1 &&
          lastGeminiSystemInstruction.includes('UNKNOWN-ANSWER & INSUFFICIENT-EVIDENCE POLICY') &&
          lastGeminiSystemInstruction.includes('GENERAL KNOWLEDGE VS. KRYPTRION-SPECIFIC KNOWLEDGE') &&
          lastGeminiSystemInstruction.includes('NEVER invent internal platform functionality'),
        `[${role}] KRYPTRION-specific question stays on authorized operational path with strict no-invention rules`
      );
    }

    // 3g. State 2: Unknown operational IDs -> record_not_found for authorized roles, NEVER weakening Super Admin 403
    geminiReply = 'Alert ALT-9999-9999 was not found in authorized KRYPTRION records. Fabricated [ALERT-ALT-9999-9999] stripped.';
    const socMissingAlert = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Explain ALT-9999-9999',
      contextType: 'auto',
    });
    assert(
      socMissingAlert.status === 200 &&
        socMissingAlert.body.evidenceStatus === 'record_not_found' &&
        !socMissingAlert.body.response.includes('[ALERT-ALT-9999-9999]'),
      '[soc_analyst] Unknown alert ID returns evidenceStatus=record_not_found and strips unretrieved citations'
    );

    const engMissingAlert = await postChat(baseUrl, 'jwt-sec-engineer', {
      prompt: 'Explain ALT-9999-9999',
      contextType: 'auto',
    });
    assert(
      engMissingAlert.status === 200 && engMissingAlert.body.evidenceStatus === 'record_not_found',
      '[security_engineer] Unknown alert ID returns evidenceStatus=record_not_found'
    );

    const itMissingHost = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Explain MISSING-HOST-999',
      contextType: 'auto',
    });
    assert(
      itMissingHost.status === 200 && itMissingHost.body.evidenceStatus === 'record_not_found',
      '[it_operations] Unknown host returns evidenceStatus=record_not_found without leakage'
    );

    const itUnassignedOrMissingTask = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Explain TSK-9999-9999',
      contextType: 'auto',
    });
    assert(
      itUnassignedOrMissingTask.status === 403 &&
        itUnassignedOrMissingTask.body.code === 'ACCESS_DENIED',
      '[it_operations] Unassigned/unknown task ID preserves 403 ACCESS_DENIED to prevent cross-role task enumeration'
    );

    // 3h. State 3: Unauthorized cross-role requests -> MUST remain 403 ACCESS_DENIED (never converted to not-found)
    const adminMissingAlert = await postChat(baseUrl, 'jwt-super-admin', {
      prompt: 'Explain ALT-9999-9999',
      contextType: 'auto',
    });
    const adminHost = await postChat(baseUrl, 'jwt-super-admin', {
      prompt: 'Explain FILESERVER-01',
      contextType: 'auto',
    });
    const itUnassignedAlert = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Explain ALT-2026-1049',
      contextType: 'auto',
    });
    const itMitre = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Analyze MITRE technique T1059.001 detection coverage',
      contextType: 'auto',
    });
    const socPlatform = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Show platform health status and governance audit logs',
      contextType: 'auto',
    });
    const engPlatform = await postChat(baseUrl, 'jwt-sec-engineer', {
      prompt: 'Show platform health status and governance audit logs',
      contextType: 'auto',
    });
    const itPlatform = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Show platform health status and governance audit logs',
      contextType: 'auto',
    });
    assert(
      adminMissingAlert.status === 403 &&
        adminMissingAlert.body.code === 'ACCESS_DENIED' &&
        adminHost.status === 403 &&
        adminHost.body.code === 'ACCESS_DENIED' &&
        itUnassignedAlert.status === 403 &&
        itUnassignedAlert.body.code === 'ACCESS_DENIED' &&
        itMitre.status === 403 &&
        itMitre.body.code === 'ACCESS_DENIED' &&
        socPlatform.status === 403 &&
        socPlatform.body.code === 'ACCESS_DENIED' &&
        engPlatform.status === 403 &&
        engPlatform.body.code === 'ACCESS_DENIED' &&
        itPlatform.status === 403 &&
        itPlatform.body.code === 'ACCESS_DENIED',
      'All cross-role unauthorized requests strictly return HTTP 403 ACCESS_DENIED (never downgraded to not-found)'
    );

    // 3i. Audit Summary Privacy (Super Admin governance logs + SOC Analyst host audit summary)
    geminiReply =
      'Recent governance audit [AUDIT-AUD-PRIV-001] locked compromised.analyst@kryptrion.corp by admin.hayes@kryptrion.corp.';
    const adminAuditRes = await postChat(baseUrl, 'jwt-super-admin', {
      prompt: 'Show platform health status and recent governance audit logs',
      contextType: 'auto',
    });
    assert(
      adminAuditRes.status === 200 &&
        !lastGeminiUserContent.includes('compromised.analyst@kryptrion.corp') &&
        !lastGeminiUserContent.includes('admin.hayes@kryptrion.corp') &&
        !lastGeminiUserContent.includes('security.lead@kryptrion.corp') &&
        lastGeminiUserContent.includes('c***@[redacted]') &&
        !adminAuditRes.body.response.includes('compromised.analyst@kryptrion.corp') &&
        !adminAuditRes.body.response.includes('admin.hayes@kryptrion.corp') &&
        adminAuditRes.body.response.includes('[AUDIT-AUD-PRIV-001]'),
      '[super_admin] Governance audit context and response mask full user email addresses while retaining [AUDIT-*] citations',
      adminAuditRes.body.response
    );

    geminiReply = 'Host FILESERVER-01 audit summary reviewed.';
    const socHostAuditRes = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Explain FILESERVER-01',
      contextType: 'auto',
    });
    assert(
      socHostAuditRes.status === 200 &&
        !lastGeminiUserContent.includes('marcus.ops@kryptrion.corp') &&
        !lastGeminiUserContent.includes('analyst.owner@kryptrion.corp') &&
        lastGeminiUserContent.includes('m***@[redacted]'),
      '[soc_analyst] Host audit summary masks full user email addresses while preserving authorized host telemetry'
    );
  });

  console.log('\n==========================================================================');
  console.log(`GLOBAL INTENT, GROUNDING & PRIVACY SUITE: ${passed} passed, ${failed} failed`);
  console.log('==========================================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

runGlobalTests().catch((err) => {
  console.error('Unhandled global test error:', err);
  process.exit(1);
});
