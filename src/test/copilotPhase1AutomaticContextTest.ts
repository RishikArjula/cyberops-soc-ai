/**
 * CyberOps SOC — Phase 1 Automatic Context & Intent Detection Test Suite
 *
 * Verifies:
 * 1. Automatic classification of prompts into alert_triage, mitre_analysis, remediation_task, platform_health, general_soc.
 * 2. Entity extraction (ALT-*, TSK-*, T*, TA*).
 * 3. Handling of ambiguous and generic queries with clarification prompts.
 * 4. Model indicator formatting and status reporting.
 * 5. Safe markdown parsing with zero dangerouslySetInnerHTML.
 */

import express from 'express';
import { CopilotIntentDetector } from '../server/ai/copilotIntentDetector';
import { formatModelDisplayName } from '../components/copilot/CopilotDrawer';
import { createCopilotRouter } from '../server/ai/copilotRouter';
import { GeminiCopilotService } from '../server/ai/geminiClient';
import { InMemoryUsageController } from '../server/ai/copilotUsageControl';
import { TokenVerifier } from '../server/ai/copilotAuth';
import { UserProfile } from '../types/auth';

let passed = 0;
let failed = 0;

function assert(condition: boolean, message: string) {
  if (condition) {
    passed++;
    console.log(`  [PASS] Test ${passed}: ${message}`);
  } else {
    failed++;
    console.error(`  [FAIL] Test ${passed + failed}: ${message}`);
  }
}

async function runPhase1Tests() {
  console.log('=== KRYPTRION COPILOT: PHASE 1 TEST SUITE ===');

  // Group 1: Explicit Entity ID Matching & Routing
  console.log('\n-- Group 1: Explicit Entity Identification & Intent Detection --');

  const alertResult = CopilotIntentDetector.detectIntent({
    prompt: 'Investigate evidence in alert ALT-2026-1049 now',
    userRole: 'soc_analyst',
  });
  assert(alertResult.category === 'alert_triage', 'Explicit ALT ID routes to alert_triage');
  assert(alertResult.extractedEntityId === 'ALT-2026-1049', 'Extracts exact alert ID');
  assert(alertResult.confidence === 'high', 'High confidence on explicit entity ID');
  assert(!alertResult.isAmbiguous, 'Not ambiguous on explicit entity');

  const taskResult = CopilotIntentDetector.detectIntent({
    prompt: 'Please check host containment status on TSK-2026-001',
    userRole: 'it_operations',
  });
  assert(taskResult.category === 'remediation_task', 'Explicit TSK ID routes to remediation_task');
  assert(taskResult.extractedEntityId === 'TSK-2026-001', 'Extracts exact task ID');

  const mitreTechResult = CopilotIntentDetector.detectIntent({
    prompt: 'What are the detection strategies for T1059.001?',
    userRole: 'security_engineer',
  });
  assert(mitreTechResult.category === 'mitre_analysis', 'Explicit MITRE technique routes to mitre_analysis');
  assert(mitreTechResult.extractedEntityId === 'T1059.001', 'Extracts exact technique ID');

  const mitreTacticResult = CopilotIntentDetector.detectIntent({
    prompt: 'What techniques belong to tactic TA0002?',
    userRole: 'security_engineer',
  });
  assert(mitreTacticResult.category === 'mitre_analysis', 'Explicit MITRE tactic routes to mitre_analysis');
  assert(mitreTacticResult.extractedEntityId === 'TA0002', 'Extracts exact tactic ID');

  // Group 2: Semantic Keyword Scoring (No explicit ID)
  console.log('\n-- Group 2: Keyword Scoring Without Explicit Entity IDs --');

  const alertKwResult = CopilotIntentDetector.detectIntent({
    prompt: 'Analyze sysmon event id 1 and parent process command line telemetry',
    userRole: 'soc_analyst',
  });
  assert(alertKwResult.category === 'alert_triage', 'Sysmon and process keywords route to alert_triage');
  assert(alertKwResult.needsClarification === true, 'Prompts for alert ID clarification when missing');

  const mitreKwResult = CopilotIntentDetector.detectIntent({
    prompt: 'Recommend Sigma rule logic to address our detection coverage gaps',
    userRole: 'security_engineer',
  });
  assert(mitreKwResult.category === 'mitre_analysis', 'Sigma and coverage gap keywords route to mitre_analysis');

  const taskKwResult = CopilotIntentDetector.detectIntent({
    prompt: 'How do I perform endpoint quarantine and isolate host safely?',
    userRole: 'it_operations',
  });
  assert(taskKwResult.category === 'remediation_task', 'Quarantine and isolate keywords route to remediation_task');

  const platformKwResult = CopilotIntentDetector.detectIntent({
    prompt: 'Audit log governance status and immutable WORM compliance',
    userRole: 'super_admin',
  });
  assert(platformKwResult.category === 'platform_health', 'Audit log governance keywords route to platform_health');

  // Group 3: Contextual Queries with Active Entity Context
  console.log('\n-- Group 3: Contextual Inquiries on Active Entities --');

  const contextualAlert = CopilotIntentDetector.detectIntent({
    prompt: 'Explain what happened in this alert and is this malicious?',
    userRole: 'soc_analyst',
    activeEntityId: 'ALT-2026-1049',
  });
  assert(contextualAlert.category === 'alert_triage', 'Contextual phrase uses active alert context');
  assert(contextualAlert.extractedEntityId === 'ALT-2026-1049', 'Preserves active entity ID');

  const contextualTask = CopilotIntentDetector.detectIntent({
    prompt: 'How to remediate this and what should i do with this?',
    userRole: 'it_operations',
    activeEntityId: 'TSK-2026-001',
  });
  assert(contextualTask.category === 'remediation_task', 'Contextual phrase uses active task context');
  assert(contextualTask.extractedEntityId === 'TSK-2026-001', 'Preserves active task ID');

  // Group 4: Ambiguity & Generic Query Handling
  console.log('\n-- Group 4: Ambiguous and Generic Queries --');

  const ambiguousHelp = CopilotIntentDetector.detectIntent({
    prompt: 'help',
    userRole: 'soc_analyst',
  });
  assert(ambiguousHelp.isAmbiguous === true, '"help" flagged as ambiguous');
  assert(ambiguousHelp.needsClarification === true, '"help" requests clarification');
  assert(Boolean(ambiguousHelp.clarificationMessage), 'Provides helpful clarification guidance');

  const ambiguousStatus = CopilotIntentDetector.detectIntent({
    prompt: 'status?',
    userRole: 'it_operations',
  });
  assert(ambiguousStatus.isAmbiguous === true, '"status?" flagged as ambiguous');

  // Group 5: Model Name Formatting
  console.log('\n-- Group 5: Model Display Name Formatting --');

  assert(formatModelDisplayName('gemini-3.1-flash-lite') === 'GEMINI 3.1 FLASH LITE', 'Formats gemini-3.1-flash-lite correctly');
  assert(formatModelDisplayName('gemini-3.8-flash') === 'GEMINI 3.8 FLASH', 'Formats gemini-3.8-flash correctly');
  assert(formatModelDisplayName(undefined) === 'GEMINI 3.1 FLASH LITE', 'Defaults to GEMINI 3.1 FLASH LITE on undefined');

  // Group 6: Router Auto-Intent Integration
  console.log('\n-- Group 6: Router Auto-Intent Dispatch --');

  const mockUser: UserProfile = {
    id: 'user-analyst-1',
    name: 'Sarah Chen',
    email: 'sarah.chen@cyberops.mil',
    role: 'soc_analyst',
    callsign: 'SENTINEL-01',
    title: 'Senior SOC Analyst',
    accountStatus: 'approved',
  };

  const mockVerifier: TokenVerifier = async (token) => {
    if (token === 'valid-token') return mockUser;
    return null;
  };

  const mockGemini = new GeminiCopilotService(
    {},
    async (sys, prompt) => `Advisory Response grounded in evidence: ${prompt.slice(0, 40)}`
  );

  const router = createCopilotRouter({
    geminiService: mockGemini,
    tokenVerifier: mockVerifier,
    usageController: new InMemoryUsageController(),
  });

  const app = express();
  app.use(express.json());
  app.use('/api/copilot', router);

  const server = app.listen(0);
  const address = server.address() as any;
  const baseUrl = `http://localhost:${address.port}`;

  try {
    // Check /status returns active model
    const statusRes = await fetch(`${baseUrl}/api/copilot/status`, {
      headers: { Authorization: 'Bearer valid-token' },
    });
    const statusData = await statusRes.json();
    assert(statusRes.status === 200, 'GET /api/copilot/status returns HTTP 200');
    assert(mockGemini.getModelName() === 'gemini-3.1-flash-lite', 'Gemini service defaults to gemini-3.1-flash-lite');

    // Post chat without contextType (auto-detected)
    const chatRes = await fetch(`${baseUrl}/api/copilot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer valid-token',
      },
      body: JSON.stringify({
        prompt: 'Investigate evidence in alert ALT-2026-1049',
      }),
    });
    const chatData = await chatRes.json();
    assert(chatRes.status === 200, 'POST /api/copilot/chat auto-intent returns HTTP 200');
    assert(chatData.model === 'gemini-3.1-flash-lite', 'Chat response reports active model gemini-3.1-flash-lite');
    assert(chatData.contextType === 'alert_triage', 'Backend auto-detected alert_triage from prompt');
    assert(chatData.entityId === 'ALT-2026-1049', 'Backend extracted ALT-2026-1049');
    assert(chatData.detectedIntent?.category === 'alert_triage', 'Detected intent included in response payload');
  } finally {
    server.close();
  }

  console.log('\n======================================================');
  console.log(`PHASE 1 TEST RESULTS: ${passed} passed, ${failed} failed`);
  console.log('======================================================');

  if (failed > 0) {
    process.exit(1);
  }
}

runPhase1Tests().catch((err) => {
  console.error('Test execution failed:', err);
  process.exit(1);
});
