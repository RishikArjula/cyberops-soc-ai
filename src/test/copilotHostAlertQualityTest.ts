/**
 * KRYPTRION — Copilot Host, Alert, Citation & Formatting Quality Test Suite
 *
 * Fully isolated, deterministic automated regression tests (mocked Render RAG + mocked Gemini +
 * request-scoped local repositories; zero external network calls, zero live database mutations,
 * zero secrets).
 *
 * Categories verified:
 * 1. Host-only queries (SIM-WIN-001, FILESERVER-01, non-host general cybersecurity RAG preservation)
 * 2. Alert-only queries (ALT-SIM-T1486-MW3XGR0C-YEG8, ALT-2026-1046)
 * 3. Host plus associated alert queries (confirmed relationship & mismatch detection)
 * 4. Controlled simulation versus genuine operational incident wording & evidence discipline
 * 5. Missing host or alert records (host missing, alert missing, partial match)
 * 6. Citation formatting, source grounding, Evidence Category labeling & Markdown cleanup
 * 7. Role-based authorization across all four roles (soc_analyst, security_engineer, it_operations, super_admin)
 */

import express from 'express';
import { createCopilotRouter } from '../server/ai/copilotRouter';
import { GeminiCopilotService } from '../server/ai/geminiClient';
import { ExternalRagClient } from '../server/ai/ragClient';
import { InMemoryUsageController } from '../server/ai/copilotUsageControl';
import { TokenVerifier } from '../server/ai/copilotAuth';
import {
  CopilotContextAssembler,
  isControlledSimulationAlert,
} from '../server/ai/copilotContextAssembler';
import {
  CopilotIntentDetector,
  extractHostNameFromPrompt,
} from '../server/ai/copilotIntentDetector';
import { CopilotKnowledgeRetriever } from '../server/ai/copilotKnowledgeRetriever';
import {
  cleanCopilotMarkdown,
  formatAndGroundCopilotResponse,
  deduplicateCitations,
  partitionCitationsBySource,
} from '../server/ai/copilotResponseFormatter';
import { RepositoryBundle } from '../repositories';
import { LocalAlertRepository } from '../repositories/local/LocalAlertRepository';
import { LocalAuditLogRepository } from '../repositories/local/LocalAuditLogRepository';
import { LocalMITRERepository } from '../repositories/local/LocalMITRERepository';
import { LocalDetectionRecommendationRepository } from '../repositories/local/LocalDetectionRecommendationRepository';
import { UserProfile } from '../types/auth';
import { SecurityAlert } from '../types/alert';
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
    id: 'usr-qa-analyst-01',
    name: 'Alex Mercer',
    email: 'alex@kryptrion.test',
    role: 'soc_analyst',
    callsign: 'SPECTER-1',
    title: 'Senior SOC Analyst',
    accountStatus: 'approved',
  },
  'jwt-sec-engineer': {
    id: 'usr-qa-eng-01',
    name: 'Elena Rostova',
    email: 'elena@kryptrion.test',
    role: 'security_engineer',
    callsign: 'AEGIS-4',
    title: 'Detection Engineer',
    accountStatus: 'approved',
  },
  'jwt-it-ops': {
    id: 'usr-qa-it-01',
    name: 'Marcus Vance',
    email: 'marcus@kryptrion.test',
    role: 'it_operations',
    callsign: 'FORGE-7',
    title: 'IT Operations Lead',
    accountStatus: 'approved',
  },
  'jwt-super-admin': {
    id: 'usr-qa-admin-01',
    name: 'Commander Hayes',
    email: 'hayes@kryptrion.test',
    role: 'super_admin',
    callsign: 'OVERWATCH-1',
    title: 'Platform Administrator',
    accountStatus: 'approved',
  },
};

const mockTokenVerifier: TokenVerifier = async (token: string) => TEST_USERS[token] || null;

/**
 * Controlled simulation alert mirroring SimulatedDetectionEngine (T1486) on SIM-WIN-001.
 */
const SIM_WIN_001_ALERT: SecurityAlert = {
  id: 'ALT-SIM-T1486-MW3XGR0C-YEG8',
  title: 'Controlled Simulation: Volume Shadow Copy Deletion (vssadmin.exe)',
  description:
    'NON-DESTRUCTIVE CONTROLLED TEST TELEMETRY: Simulated Sysmon Event 1 captured vssadmin.exe delete shadows /all /quiet on SIM-WIN-001 to validate T1486 detection rule SIG-DRAFT-T1486-01.',
  severity: 'critical',
  status: 'new',
  detectedAt: '2026-05-01T08:15:00.000Z',
  sourceIp: '10.99.0.10',
  hostName: 'SIM-WIN-001',
  userName: 'NT AUTHORITY\\SYSTEM',
  mitreTacticId: 'TA0040',
  mitreTechniqueId: 'T1486',
  attack_id: 'T1486',
  confidenceScore: 96,
  isSynthetic: true,
  provenance: 'Controlled Simulation: Windows Event Detection Pipeline (T1486)',
  analystNotes: [
    '[SPECTER-1 (SOC_ANALYST)]: PRIVATE_SIM_NOTE_XYZ — Controlled purple-team validation run; do not escalate to P1 outage.',
  ],
  evidence: {
    logSource: 'Windows-Sysmon-Operational (Controlled Simulation)',
    processName: 'vssadmin.exe',
    parentProcess: 'cmd.exe',
    processCommandLine: 'C:\\Windows\\System32\\vssadmin.exe delete shadows /all /quiet',
    hostFqdn: 'SIM-WIN-001.sim.kryptrion.local',
    hostIp: '10.99.0.10',
    rawEventLog:
      '{"EventID":1,"Computer":"SIM-WIN-001","Image":"C:\\\\Windows\\\\System32\\\\vssadmin.exe","CommandLine":"vssadmin.exe delete shadows /all /quiet","RuleId":"SIG-DRAFT-T1486-01","SimulationNotice":"NON-DESTRUCTIVE CONTROLLED TEST TELEMETRY"}',
  },
};

/**
 * Operational (non-simulation) alert for genuine incident contrast.
 */
const GENUINE_OPERATIONAL_ALERT: SecurityAlert = {
  id: 'ALT-2026-8801',
  title: 'Unauthorized Shadow Copy Deletion Attempt on Production File Host',
  description:
    'Endpoint sensor observed vssadmin.exe delete shadows executed under administrative context on PROD-FS-02.',
  severity: 'high',
  status: 'in_triage',
  detectedAt: '2026-05-01T09:00:00.000Z',
  sourceIp: '10.42.8.20',
  hostName: 'PROD-FS-02',
  userName: 'CORP\\svc_backup_ops',
  mitreTacticId: 'TA0040',
  mitreTechniqueId: 'T1486',
  attack_id: 'T1486',
  confidenceScore: 88,
  isSynthetic: false as unknown as true,
  provenance: 'Production EDR Telemetry Pipeline',
  analystNotes: [
    '[SPECTER-1 (SOC_ANALYST)]: PRIVATE_PROD_NOTE_ABC — Confirming whether change ticket CHG-4410 authorized maintenance.',
  ],
  evidence: {
    logSource: 'CrowdStrike-Falcon-EDR',
    processName: 'vssadmin.exe',
    parentProcess: 'powershell.exe',
    processCommandLine: 'C:\\Windows\\System32\\vssadmin.exe delete shadows /all /quiet',
    hostFqdn: 'PROD-FS-02.corp.internal',
    hostIp: '10.42.8.20',
  },
};

async function createTestRepos(extraTasks?: IncidentTask[]): Promise<RepositoryBundle> {
  const alertRepo = new LocalAlertRepository();
  await alertRepo.addSimulatedAlert(SIM_WIN_001_ALERT);
  await alertRepo.addSimulatedAlert(GENUINE_OPERATIONAL_ALERT);

  const auditRepo = new LocalAuditLogRepository();
  if (extraTasks) {
    const baseGetTasks = auditRepo.getIncidentTasksForUser.bind(auditRepo);
    auditRepo.getIncidentTasksForUser = async (user: UserProfile) => {
      if (user.role === 'super_admin') return [];
      const existing = await baseGetTasks(user);
      const filteredExtra =
        user.role === 'it_operations'
          ? extraTasks.filter((t) => t.assignedRole === 'it_operations')
          : user.role === 'security_engineer'
          ? extraTasks.filter((t) => t.assignedRole === 'security_engineer')
          : extraTasks;
      return [...filteredExtra, ...existing];
    };
  }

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

async function runTests(): Promise<void> {
  console.log('\n======================================================================');
  console.log('KRYPTRION COPILOT — HOST, ALERT, CITATION & FORMATTING QUALITY TESTS');
  console.log('======================================================================\n');

  // ---------------------------------------------------------------------------
  // SECTION 1: Hostname Extraction & Intent Detection
  // ---------------------------------------------------------------------------
  console.log('--- Section 1: Hostname Extraction & Intent Detection ---');

  assert(
    extractHostNameFromPrompt('Explain SIM-WIN-001') === 'SIM-WIN-001',
    'extractHostNameFromPrompt extracts SIM-WIN-001 from host-only prompt'
  );
  assert(
    extractHostNameFromPrompt(
      'Explain SIM-WIN-001 and its associated alert ALT-SIM-T1486-MW3XGR0C-YEG8.'
    ) === 'SIM-WIN-001',
    'extractHostNameFromPrompt extracts SIM-WIN-001 alongside ALT-SIM-* alert ID'
  );
  assert(
    extractHostNameFromPrompt('Investigate host FILESERVER-01') === 'FILESERVER-01',
    'extractHostNameFromPrompt extracts FILESERVER-01'
  );
  assert(
    extractHostNameFromPrompt('Check endpoint fs-01.corp.internal for suspicious activity') ===
      'fs-01.corp.internal',
    'extractHostNameFromPrompt extracts internal FQDN fs-01.corp.internal'
  );
  assert(
    extractHostNameFromPrompt('What is Zero Trust?') === undefined,
    'extractHostNameFromPrompt does NOT false-positive on general concept "Zero Trust"'
  );
  assert(
    extractHostNameFromPrompt('Explain NIST SP 800-207 architecture') === undefined,
    'extractHostNameFromPrompt does NOT false-positive on standard identifier NIST SP 800-207'
  );
  assert(
    extractHostNameFromPrompt('Explain CVE-2024-3094') === undefined,
    'extractHostNameFromPrompt does NOT false-positive on CVE-2024-3094'
  );
  assert(
    extractHostNameFromPrompt('Explain ALT-2026-1046') === undefined,
    'extractHostNameFromPrompt does NOT mistake alert ID ALT-2026-1046 for a host'
  );
  assert(
    extractHostNameFromPrompt('Explain T1486 ransomware shadow copy deletion') === undefined,
    'extractHostNameFromPrompt does NOT false-positive on MITRE technique T1486'
  );

  const combinedIntent = CopilotIntentDetector.detectIntent({
    prompt: 'Explain SIM-WIN-001 and its associated alert ALT-SIM-T1486-MW3XGR0C-YEG8.',
    userRole: 'soc_analyst',
  });
  assert(
    combinedIntent.category === 'alert_triage' &&
      combinedIntent.extractedHostName === 'SIM-WIN-001' &&
      combinedIntent.extractedEntityId === 'ALT-SIM-T1486-MW3XGR0C-YEG8',
    'IntentDetector extracts BOTH extractedHostName and extractedEntityId for host+alert prompt',
    JSON.stringify(combinedIntent)
  );

  const hostOnlyIntent = CopilotIntentDetector.detectIntent({
    prompt: 'Explain SIM-WIN-001',
    userRole: 'soc_analyst',
  });
  assert(
    hostOnlyIntent.category === 'alert_triage' &&
      hostOnlyIntent.extractedHostName === 'SIM-WIN-001' &&
      !hostOnlyIntent.extractedEntityId &&
      !hostOnlyIntent.isAmbiguous,
    'IntentDetector resolves host-only prompt to high-confidence alert_triage with extractedHostName',
    JSON.stringify(hostOnlyIntent)
  );

  // ---------------------------------------------------------------------------
  // SECTION 2: Markdown Cleanup, Citation Separation & Grounding
  // ---------------------------------------------------------------------------
  console.log('\n--- Section 2: Markdown Cleanup, Citation Separation & Grounding ---');

  const dirtyMarkdown =
    '**Host Overview*\\\nObserved `C:\\Windows\\System32\\vssadmin.exe` run by `NT AUTHORITY\\SYSTEM`*\\.\nSee [ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8, KNOW-T1486-REF] and [ALERT-ALT-2026-1046][TASK-TSK-2026-001].\\*';
  const cleanedMarkdown = cleanCopilotMarkdown(dirtyMarkdown);

  assert(
    !cleanedMarkdown.includes('*\\') && !cleanedMarkdown.includes('\\*'),
    'cleanCopilotMarkdown removes stray *\\ and \\* artifacts',
    cleanedMarkdown
  );
  assert(
    cleanedMarkdown.includes('**Host Overview**'),
    'cleanCopilotMarkdown repairs broken **Heading*\\ closure to **Heading**',
    cleanedMarkdown
  );
  assert(
    cleanedMarkdown.includes('C:\\Windows\\System32\\vssadmin.exe') &&
      cleanedMarkdown.includes('NT AUTHORITY\\SYSTEM'),
    'cleanCopilotMarkdown preserves legitimate Windows file paths and NT AUTHORITY\\SYSTEM',
    cleanedMarkdown
  );
  assert(
    cleanedMarkdown.includes('[ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8] [KNOW-T1486-REF]'),
    'cleanCopilotMarkdown splits comma-concatenated bracketed citations into separate tokens',
    cleanedMarkdown
  );
  assert(
    cleanedMarkdown.includes('[ALERT-ALT-2026-1046] [TASK-TSK-2026-001]'),
    'cleanCopilotMarkdown separates adjacent bracketed citations with whitespace',
    cleanedMarkdown
  );

  const groundedOutput = formatAndGroundCopilotResponse(
    'Observed vssadmin deletion [ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8, KNOW-T1486-REF]. Fabricated evidence [ALERT-FAKE-9999] [KNOW-T9999-FAKE] should be removed*\\.',
    ['ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8', 'KNOW-T1486-REF']
  );
  assert(
    groundedOutput.includes('[ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8] [KNOW-T1486-REF]') &&
      !groundedOutput.includes('ALERT-FAKE-9999') &&
      !groundedOutput.includes('KNOW-T9999-FAKE') &&
      !groundedOutput.includes('*\\'),
    'formatAndGroundCopilotResponse retains retrieved citations and strips fabricated unretrieved citations + stray *\\',
    groundedOutput
  );

  const deduped = deduplicateCitations([
    'ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8',
    'alert-alt-sim-t1486-mw3xgr0c-yeg8',
    'KNOW-T1486-REF',
    'nist-csf-2.0.pdf (p. 3)',
  ]);
  assert(
    deduped.length === 3 &&
      deduped[0] === 'ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8' &&
      deduped[2] === 'nist-csf-2.0.pdf (p. 3)',
    'deduplicateCitations removes case-insensitive duplicates while preserving order and PDF page numbers',
    JSON.stringify(deduped)
  );

  const partitioned = partitionCitationsBySource([
    'ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8',
    'TASK-TSK-2026-001',
    'AUDIT-AUD-2026-01',
    'KNOW-T1486-REF',
    'nist-csf-2.0.pdf (p. 3)',
  ]);
  assert(
    partitioned.liveOperational.length === 3 &&
      partitioned.ragKnowledge.length === 2 &&
      partitioned.ragKnowledge.includes('nist-csf-2.0.pdf (p. 3)'),
    'partitionCitationsBySource separates Live Operational Evidence from RAG Knowledge Evidence (with page numbers)',
    JSON.stringify(partitioned)
  );

  const formattedKnowledge = CopilotKnowledgeRetriever.formatRetrievedKnowledgeForPrompt([
    {
      citationId: 'ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8',
      sourceTable: 'alerts',
      title: 'Controlled Simulation',
      details: { summary: 'Observed vssadmin.exe delete shadows' },
    },
    {
      citationId: 'KNOW-T1486-REF',
      sourceTable: 'soc_analyst_knowledge',
      title: 'T1486 Playbook',
      details: { guidance: 'Shadow copy deletion triage guidance' },
    },
  ]);
  assert(
    formattedKnowledge.includes('Evidence Category: LIVE OPERATIONAL EVIDENCE') &&
      formattedKnowledge.includes('Evidence Category: KNOWLEDGE BASE (RAG) EVIDENCE'),
    'CopilotKnowledgeRetriever.formatRetrievedKnowledgeForPrompt explicitly labels Live Operational vs RAG Evidence',
    formattedKnowledge
  );

  // ---------------------------------------------------------------------------
  // SECTION 3: Controlled Simulation vs Genuine Incident Wording
  // ---------------------------------------------------------------------------
  console.log('\n--- Section 3: Controlled Simulation vs Genuine Incident Wording ---');

  assert(
    isControlledSimulationAlert(SIM_WIN_001_ALERT) === true,
    'isControlledSimulationAlert detects ALT-SIM-* controlled simulation alert'
  );
  assert(
    isControlledSimulationAlert(GENUINE_OPERATIONAL_ALERT) === false,
    'isControlledSimulationAlert returns false for genuine operational alert'
  );

  const repos = await createTestRepos();
  const simCtx = await CopilotContextAssembler.assembleContext(
    TEST_USERS['jwt-soc-analyst'],
    {
      prompt: 'Explain SIM-WIN-001 and its associated alert ALT-SIM-T1486-MW3XGR0C-YEG8.',
      contextType: 'alert_triage',
      entityId: 'ALT-SIM-T1486-MW3XGR0C-YEG8',
      hostName: 'SIM-WIN-001',
    },
    repos
  );
  const simCitations = (simCtx.retrievedRecords || []).map((r) => r.citationId);

  assert(
    simCtx.assembledContent.includes('HOST OVERVIEW (DATABASE-BACKED ONLY)') &&
      simCtx.assembledContent.includes('ASSOCIATED ALERT ANALYSIS (LIVE OPERATIONAL EVIDENCE)'),
    'Host+Alert context includes separate Host Overview and Associated Alert Analysis sections'
  );
  assert(
    simCtx.assembledContent.includes('Host–Alert Relationship: Confirmed'),
    'Host+Alert context confirms that ALT-SIM-T1486-MW3XGR0C-YEG8 is recorded on SIM-WIN-001'
  );
  assert(
    simCtx.assembledContent.includes('CONTROLLED SIMULATION / NON-DESTRUCTIVE TEST TELEMETRY') &&
      simCtx.assembledContent.includes('Controlled Simulation: Windows Event Detection Pipeline (T1486)'),
    'Host+Alert context preserves Controlled Simulation and non-destructive test telemetry labels'
  );
  assert(
    simCtx.assembledContent.includes('Not stored as standalone host attributes in the database') &&
      simCtx.assembledContent.includes('SIM-WIN-001.sim.kryptrion.local') &&
      simCtx.assembledContent.includes('10.99.0.10'),
    'Host Overview includes ONLY DB-backed host fields and explicitly flags absent OS/environment/owner attributes'
  );
  assert(
    simCtx.systemInstruction.includes('## Host Overview') &&
      simCtx.systemInstruction.includes('## Associated Alert Analysis') &&
      simCtx.systemInstruction.includes('NEVER claim that ransomware encryption') &&
      simCtx.systemInstruction.includes('OBSERVED VS INFERRED SECURITY ANALYSIS') &&
      simCtx.systemInstruction.includes('never emit "*\\"'),
    'System instruction enforces host/alert separation, observed-vs-inferred analysis, no false ransomware encryption claim, and clean Markdown'
  );
  assert(
    simCitations.includes('ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8') &&
      simCitations.some((c) => c.startsWith('KNOW-')),
    'Host+Alert context retrieves both live alert citation and technique-matched RAG knowledge citations',
    JSON.stringify(simCitations)
  );

  const genuineCtx = await CopilotContextAssembler.assembleContext(
    TEST_USERS['jwt-soc-analyst'],
    {
      prompt: 'Explain PROD-FS-02 and ALT-2026-8801',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-8801',
      hostName: 'PROD-FS-02',
    },
    repos
  );
  assert(
    genuineCtx.assembledContent.includes('Telemetry Classification: Operational Security Telemetry') &&
      !genuineCtx.assembledContent.includes('CONTROLLED SIMULATION / NON-DESTRUCTIVE TEST TELEMETRY'),
    'Genuine operational alert is classified as Operational Security Telemetry (not Controlled Simulation)'
  );

  // ---------------------------------------------------------------------------
  // SECTION 4: Host-Only, Alert-Only, Mismatch & Missing Record Handling
  // ---------------------------------------------------------------------------
  console.log('\n--- Section 4: Host-Only, Alert-Only, Mismatch & Missing Records ---');

  const hostOnlyCtx = await CopilotContextAssembler.assembleContext(
    TEST_USERS['jwt-soc-analyst'],
    {
      prompt: 'Explain SIM-WIN-001',
      contextType: 'alert_triage',
      hostName: 'SIM-WIN-001',
    },
    repos
  );
  const hostOnlyCitations = (hostOnlyCtx.retrievedRecords || []).map((r) => r.citationId);
  assert(
    hostOnlyCtx.assembledContent.includes('HOST OVERVIEW (DATABASE-BACKED ONLY)') &&
      hostOnlyCtx.assembledContent.includes('ALT-SIM-T1486-MW3XGR0C-YEG8') &&
      hostOnlyCitations.includes('ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8'),
    'Host-only query retrieves DB-backed host facts and associated alert citations for SIM-WIN-001',
    JSON.stringify(hostOnlyCitations)
  );

  const alertOnlyCtx = await CopilotContextAssembler.assembleContext(
    TEST_USERS['jwt-soc-analyst'],
    {
      prompt: 'Explain ALT-SIM-T1486-MW3XGR0C-YEG8',
      contextType: 'alert_triage',
      entityId: 'ALT-SIM-T1486-MW3XGR0C-YEG8',
    },
    repos
  );
  assert(
    alertOnlyCtx.assembledContent.includes('Alert ID: ALT-SIM-T1486-MW3XGR0C-YEG8') &&
      alertOnlyCtx.assembledContent.includes('Telemetry Classification: CONTROLLED SIMULATION') &&
      alertOnlyCtx.assembledContent.includes('Deterministic Triage Rules:'),
    'Alert-only query retrieves full alert details, classification, and deterministic triage rules'
  );

  const mismatchCtx = await CopilotContextAssembler.assembleContext(
    TEST_USERS['jwt-soc-analyst'],
    {
      prompt: 'Explain FILESERVER-01 and ALT-SIM-T1486-MW3XGR0C-YEG8',
      contextType: 'alert_triage',
      entityId: 'ALT-SIM-T1486-MW3XGR0C-YEG8',
      hostName: 'FILESERVER-01',
    },
    repos
  );
  assert(
    mismatchCtx.assembledContent.includes('Host–Alert Relationship: Mismatch'),
    'Host+Alert query with mismatched host explicitly flags Host–Alert Relationship: Mismatch'
  );

  const missingHostCtx = await CopilotContextAssembler.assembleContext(
    TEST_USERS['jwt-soc-analyst'],
    {
      prompt: 'Explain MISSING-HOST-999',
      contextType: 'alert_triage',
      hostName: 'MISSING-HOST-999',
    },
    repos
  );
  const missingHostCitations = (missingHostCtx.retrievedRecords || []).map((r) => r.citationId);
  assert(
    missingHostCtx.assembledContent.includes('Database Lookup Result: Host "MISSING-HOST-999" was not found') &&
      missingHostCtx.assembledContent.includes('Do not invent hostname attributes') &&
      !missingHostCitations.some((c) => c.startsWith('ALERT-')),
    'Missing host-only query reports not-found with zero alert citations and no fabricated host attributes'
  );

  const missingAlertWithHostCtx = await CopilotContextAssembler.assembleContext(
    TEST_USERS['jwt-soc-analyst'],
    {
      prompt: 'Explain SIM-WIN-001 and ALT-9999-9999',
      contextType: 'alert_triage',
      entityId: 'ALT-9999-9999',
      hostName: 'SIM-WIN-001',
    },
    repos
  );
  assert(
    missingAlertWithHostCtx.assembledContent.includes('HOST OVERVIEW (DATABASE-BACKED ONLY)') &&
      missingAlertWithHostCtx.assembledContent.includes('Alert "ALT-9999-9999" was not found') &&
      missingAlertWithHostCtx.assembledContent.includes('cannot be confirmed'),
    'Existing host + missing alert query returns host data and explicit missing-alert relationship notice'
  );

  const missingHostWithAlertCtx = await CopilotContextAssembler.assembleContext(
    TEST_USERS['jwt-soc-analyst'],
    {
      prompt: 'Explain MISSING-HOST-999 and ALT-2026-1046',
      contextType: 'alert_triage',
      entityId: 'ALT-2026-1046',
      hostName: 'MISSING-HOST-999',
    },
    repos
  );
  assert(
    missingHostWithAlertCtx.assembledContent.includes('Database Lookup Result: Host "MISSING-HOST-999" was not found') &&
      missingHostWithAlertCtx.assembledContent.includes('Alert ID: ALT-2026-1046') &&
      missingHostWithAlertCtx.assembledContent.includes('Host–Alert Relationship: Mismatch'),
    'Missing host + existing alert query returns explicit missing host notice, real alert, and mismatch notice'
  );

  // ---------------------------------------------------------------------------
  // SECTION 5: End-to-End Router Pipeline & Four-Role Authorization
  // ---------------------------------------------------------------------------
  console.log('\n--- Section 5: End-to-End Router Pipeline & Four-Role Authorization ---');

  const capturedGemini: Array<{ systemInstruction: string; userContent: string }> = [];
  let ragCallCount = 0;

  // Create an IT Operations task linked specifically to ALT-2026-1046 (on FILESERVER-01), NOT to ALT-SIM-T1486-MW3XGR0C-YEG8
  const itOpsLinkedTask: IncidentTask = {
    id: 'TSK-2026-IT-LINKED',
    title: 'Validate isolation policy on FILESERVER-01',
    description: 'Confirm SMB egress restriction for ALT-2026-1046',
    assignedRole: 'it_operations',
    status: 'in_progress',
    priority: 'high',
    createdAt: '2026-05-01T07:00:00.000Z',
    targetAsset: 'FILESERVER-01',
    associatedAlertId: 'ALT-2026-1046',
  };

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
      return new Response(
        JSON.stringify({
          answer:
            'Zero Trust Architecture requires continuous verification*\\\n\nSee guidance in nist-sp-800-207.pdf (p. 4).',
          sources: [
            { source: 'nist-sp-800-207.pdf', page: 4 },
            { source: 'nist-sp-800-207.pdf', page: 4 },
            { source: 'cisa-zero-trust.pdf', page: 11 },
          ],
          retrieved_chunks: 3,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    },
  });

  const mockGeminiService = new GeminiCopilotService({}, async (systemInstruction, userContent) => {
    capturedGemini.push({ systemInstruction, userContent });
    return [
      '**Host Overview*\\',
      '- Hostname: SIM-WIN-001 [ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8, ALERT-FAKE-UNRETRIEVED]',
      '- Command path: `C:\\Windows\\System32\\vssadmin.exe delete shadows /all /quiet` under `NT AUTHORITY\\SYSTEM`*\\',
      '',
      '## Associated Alert Analysis',
      '- Controlled simulation alert [ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8][KNOW-UNRETRIEVED-999] verified.',
    ].join('\n');
  });

  const routerRepos = await createTestRepos([itOpsLinkedTask]);
  const router = createCopilotRouter({
    tokenVerifier: mockTokenVerifier,
    geminiService: mockGeminiService,
    ragClient: mockRagClient,
    usageController: new InMemoryUsageController({
      maxConcurrentRequests: 10,
      maxRequestsPerMinutePerUser: 200,
    }),
    repositoryBundle: routerRepos,
  });

  await withServer(router, async (baseUrl) => {
    // 5a. SOC Analyst — Host + Alert query
    capturedGemini.length = 0;
    ragCallCount = 0;
    const socRes = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Explain SIM-WIN-001 and its associated alert ALT-SIM-T1486-MW3XGR0C-YEG8.',
      contextType: 'auto',
    });
    assert(
      socRes.status === 200 && capturedGemini.length === 1 && ragCallCount === 0,
      'SOC Analyst host+alert query routes to website Gemini operational backend (never Render RAG)'
    );
    assert(
      socRes.body.detectedIntent?.extractedHostName === 'SIM-WIN-001' &&
        socRes.body.detectedIntent?.extractedEntityId === 'ALT-SIM-T1486-MW3XGR0C-YEG8',
      'Router exposes both extractedHostName and extractedEntityId in detectedIntent'
    );
    assert(
      !socRes.body.response.includes('*\\') &&
        !socRes.body.response.includes('ALERT-FAKE-UNRETRIEVED') &&
        !socRes.body.response.includes('KNOW-UNRETRIEVED-999') &&
        socRes.body.response.includes('[ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8]') &&
        socRes.body.response.includes('C:\\Windows\\System32\\vssadmin.exe') &&
        socRes.body.response.includes('NT AUTHORITY\\SYSTEM') &&
        typeof socRes.body.disclaimer === 'string' &&
        socRes.body.disclaimer.length > 0,
      'Router output strips stray *\\ and unretrieved citations while preserving valid paths, grounded citations, and advisory disclaimer',
      socRes.body.response
    );
    assert(
      capturedGemini[0].userContent.includes('PRIVATE_SIM_NOTE_XYZ'),
      'SOC Analyst receives private analyst investigation notes in operational context'
    );

    // 5b. SOC Analyst — Host-only query routes to operational Gemini, NOT Render RAG
    capturedGemini.length = 0;
    ragCallCount = 0;
    const socHostOnly = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Explain SIM-WIN-001',
      contextType: 'auto',
    });
    assert(
      socHostOnly.status === 200 && capturedGemini.length === 1 && ragCallCount === 0,
      'SOC Analyst host-only query ("Explain SIM-WIN-001") routes to website operational Gemini, not Render RAG'
    );

    // 5c. SOC Analyst — General cybersecurity query STILL routes to Render RAG with cleaned markdown & deduped PDF citations
    capturedGemini.length = 0;
    ragCallCount = 0;
    const generalRagRes = await postChat(baseUrl, 'jwt-soc-analyst', {
      prompt: 'Explain NIST SP 800-207 Zero Trust architecture',
      contextType: 'auto',
    });
    assert(
      generalRagRes.status === 200 &&
        ragCallCount === 1 &&
        capturedGemini.length === 0 &&
        !generalRagRes.body.response.includes('*\\') &&
        Array.isArray(generalRagRes.body.retrievedCitations) &&
        generalRagRes.body.retrievedCitations.length === 2 &&
        generalRagRes.body.retrievedCitations.includes('nist-sp-800-207.pdf (p. 4)'),
      'General cybersecurity query continues routing to Render RAG with clean Markdown and deduplicated PDF page citations',
      JSON.stringify(generalRagRes.body)
    );

    // 5d. Security Engineer — Authorized read-only host + alert with private analyst notes REDACTED
    capturedGemini.length = 0;
    const engRes = await postChat(baseUrl, 'jwt-sec-engineer', {
      prompt: 'Explain SIM-WIN-001 and its associated alert ALT-SIM-T1486-MW3XGR0C-YEG8.',
      contextType: 'auto',
    });
    assert(
      engRes.status === 200 &&
        capturedGemini.length === 1 &&
        !capturedGemini[0].userContent.includes('PRIVATE_SIM_NOTE_XYZ') &&
        capturedGemini[0].userContent.includes('HOST OVERVIEW (DATABASE-BACKED ONLY)') &&
        capturedGemini[0].userContent.includes('ALT-SIM-T1486-MW3XGR0C-YEG8'),
      'Security Engineer can inspect host + alert with private SOC analyst notes strictly redacted'
    );

    // 5e. IT Operations — Authorized host + alert linked to assigned IT Ops task (notes redacted)
    capturedGemini.length = 0;
    const itAuthRes = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Explain FILESERVER-01 and its associated alert ALT-2026-1046',
      contextType: 'auto',
    });
    assert(
      itAuthRes.status === 200 &&
        capturedGemini.length === 1 &&
        capturedGemini[0].userContent.includes('FILESERVER-01') &&
        capturedGemini[0].userContent.includes('ALT-2026-1046') &&
        capturedGemini[0].userContent.includes('Host–Alert Relationship: Confirmed') &&
        !capturedGemini[0].userContent.includes('Private Analyst Notes:'),
      'IT Operations can inspect host + alert linked to an assigned IT Ops task with private notes redacted'
    );

    // 5f. IT Operations — DENIED (403) for unlinked alert ALT-SIM-T1486-MW3XGR0C-YEG8
    capturedGemini.length = 0;
    const itDeniedRes = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Explain SIM-WIN-001 and its associated alert ALT-SIM-T1486-MW3XGR0C-YEG8.',
      contextType: 'auto',
    });
    assert(
      itDeniedRes.status === 403 &&
        itDeniedRes.body.code === 'ACCESS_DENIED' &&
        capturedGemini.length === 0,
      'IT Operations is denied (403 ACCESS_DENIED) for unlinked host+alert query without invoking Gemini',
      `status=${itDeniedRes.status} code=${itDeniedRes.body.code}`
    );

    // 5g. IT Operations — Host-only query for unlinked host SIM-WIN-001 returns NOT FOUND with ZERO leakage
    capturedGemini.length = 0;
    const itUnlinkedHostRes = await postChat(baseUrl, 'jwt-it-ops', {
      prompt: 'Explain SIM-WIN-001',
      contextType: 'auto',
    });
    assert(
      itUnlinkedHostRes.status === 200 &&
        capturedGemini.length === 1 &&
        capturedGemini[0].userContent.includes('Database Lookup Result: Host "SIM-WIN-001" was not found') &&
        !capturedGemini[0].userContent.includes('ALT-SIM-T1486-MW3XGR0C-YEG8') &&
        !capturedGemini[0].userContent.includes('PRIVATE_SIM_NOTE_XYZ') &&
        !itUnlinkedHostRes.body.retrievedCitations.includes('ALERT-ALT-SIM-T1486-MW3XGR0C-YEG8'),
      'IT Operations host-only query for unlinked host leaks ZERO unassigned alerts or private notes'
    );

    // 5h. Super Admin — DENIED (403) for host-only, alert-only, and host+alert queries
    capturedGemini.length = 0;
    const adminHostOnly = await postChat(baseUrl, 'jwt-super-admin', {
      prompt: 'Explain SIM-WIN-001',
      contextType: 'auto',
    });
    const adminHostAlert = await postChat(baseUrl, 'jwt-super-admin', {
      prompt: 'Explain SIM-WIN-001 and its associated alert ALT-SIM-T1486-MW3XGR0C-YEG8.',
      contextType: 'auto',
    });
    const adminAlertOnly = await postChat(baseUrl, 'jwt-super-admin', {
      prompt: 'Explain ALT-SIM-T1486-MW3XGR0C-YEG8',
      contextType: 'auto',
    });
    assert(
      adminHostOnly.status === 403 &&
        adminHostOnly.body.code === 'ACCESS_DENIED' &&
        adminHostAlert.status === 403 &&
        adminHostAlert.body.code === 'ACCESS_DENIED' &&
        adminAlertOnly.status === 403 &&
        adminAlertOnly.body.code === 'ACCESS_DENIED' &&
        capturedGemini.length === 0,
      'Super Admin is strictly isolated (403 ACCESS_DENIED) from host-only, alert-only, and host+alert queries'
    );

    // 5i. Super Admin — General cybersecurity RAG query STILL succeeds
    ragCallCount = 0;
    const adminRagRes = await postChat(baseUrl, 'jwt-super-admin', {
      prompt: 'What is Zero Trust security architecture?',
      contextType: 'auto',
    });
    assert(
      adminRagRes.status === 200 && ragCallCount === 1,
      'Super Admin retains access to general cybersecurity Render RAG queries'
    );
  });

  // Summary
  console.log('\n======================================================================');
  console.log(`HOST & ALERT QUALITY SUITE COMPLETE: ${passed} passed, ${failed} failed`);
  console.log('======================================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Unhandled test error:', err);
  process.exit(1);
});
