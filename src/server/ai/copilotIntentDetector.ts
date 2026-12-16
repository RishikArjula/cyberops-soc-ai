/**
 * CyberOps SOC — Server-Side AI Copilot Intent & Context Detector
 *
 * Automatically detects the operator's analytical intent and extracts relevant entity IDs
 * (alerts, incident tasks, MITRE techniques/tactics, platform health) from natural language prompts.
 *
 * Security Invariant:
 * Intent detection purely classifies query categories and candidate entity IDs.
 * It NEVER grants or determines user permissions. Server-side role authorization
 * in CopilotContextAssembler independently enforces least-privilege boundaries.
 */

import { UserRole } from '../../types/auth';
import { CopilotContextType } from './types';

export interface IntentDetectionInput {
  prompt: string;
  userRole: UserRole;
  activeEntityId?: string;
  defaultContextType?: CopilotContextType;
}

export interface DetectedIntentResult {
  category: CopilotContextType;
  confidence: 'high' | 'medium' | 'low';
  extractedEntityId?: string;
  extractedHostName?: string;
  reason: string;
  isAmbiguous: boolean;
  needsClarification: boolean;
  clarificationMessage?: string;
}

// Regex patterns for entity identification
const ALERT_ID_REGEX = /\b(ALT-\d{4}-\d{3,6}|ALT-[A-Za-z0-9_-]+)\b/i;
const TASK_ID_REGEX = /\b(TSK-\d{4}-\d{3,6}|TSK-[A-Za-z0-9_-]+)\b/i;
const MITRE_TECHNIQUE_REGEX = /\b(T\d{4}(?:\.\d{3})?)\b/i;
const MITRE_TACTIC_REGEX = /\b(TA\d{4})\b/i;

const NON_HOST_PREFIXES = new Set([
  'ALT',
  'TSK',
  'AUD',
  'KNOW',
  'SIG',
  'DET',
  'ANA',
  'MIT',
  'CVE',
  'CWE',
  'CAPEC',
  'ISO',
  'NIST',
  'RFC',
  'SP',
  'IR',
  'FLOW',
  'UTF',
  'SHA',
  'TLS',
  'SSL',
  'HTTP',
  'HTTPS',
  'AES',
  'RSA',
  'MD',
  'PHASE',
  'STAGE',
  'TIER',
  'LAYER',
  'STEP',
  'PART',
  'LEVEL',
  'VERSION',
  'REV',
  'DOC',
  'SEC',
  'PLAYBOOK',
  'RULE',
  'POLICY',
  'GROUP',
  'TEST',
]);

const HOST_KEYWORD_STOPWORDS = new Set([
  'is',
  'are',
  'was',
  'were',
  'has',
  'have',
  'with',
  'and',
  'for',
  'the',
  'this',
  'that',
  'from',
  'not',
  'isolation',
  'containment',
  'quarantine',
  'activity',
  'telemetry',
  'status',
  'overview',
  'analysis',
  'compromise',
  'alert',
  'alerts',
  'task',
  'tasks',
  'details',
  'info',
  'information',
  'inventory',
  'security',
  'recovery',
  'logs',
  'events',
  'name',
  'hostname',
  'endpoint',
  'server',
]);

/**
 * Conservatively extracts an explicit endpoint/host identifier from natural-language prompts
 * (e.g., `SIM-WIN-001`, `FILESERVER-01`, `WORKSTATION-CORP-14`, `WEB-PROXY-DMZ`, `fs-01.corp.internal`)
 * while strictly ignoring alert/task/MITRE/standard IDs and hyphenated English cybersecurity terms.
 */
export function extractHostNameFromPrompt(prompt: string): string | undefined {
  const clean = (prompt || '').trim();
  if (!clean) return undefined;

  const isDisallowedToken = (candidate: string): boolean => {
    const trimmed = candidate.replace(/^[("'`:;]+|[)"'`:;,.?!]+$/g, '').trim();
    if (!trimmed || trimmed.length < 3 || trimmed.length > 64) return true;
    const lower = trimmed.toLowerCase();
    if (HOST_KEYWORD_STOPWORDS.has(lower)) return true;
    if (/^(?:ALT|TSK|AUD|KNOW|SIG|DET|ANA)-/i.test(trimmed)) return true;
    if (/^(?:T\d{4}(?:\.\d{3})?|TA\d{4}|M\d{4})$/i.test(trimmed)) return true;
    const firstSeg = trimmed.split('-')[0].toUpperCase();
    if (NON_HOST_PREFIXES.has(firstSeg)) return true;
    return false;
  };

  // 1. Explicit host/endpoint keyword followed by an asset-like identifier
  const keywordMatch = clean.match(
    /\b(?:host(?:name)?|endpoint|asset|server|workstation|machine|computer|node)\s*(?::|=|named|called)?\s*([A-Za-z][A-Za-z0-9._-]{2,63})\b/i
  );
  if (keywordMatch && keywordMatch[1]) {
    const candidate = keywordMatch[1].replace(/[.,;:?!]+$/, '');
    const looksLikeAsset =
      /\d/.test(candidate) ||
      candidate.includes('.') ||
      /^[A-Z0-9]+(?:-[A-Z0-9]+)+$/.test(candidate);
    if (looksLikeAsset && !isDisallowedToken(candidate)) {
      return candidate.includes('.') ? candidate.toLowerCase() : candidate.toUpperCase();
    }
  }

  // 2. Explicit internal FQDN (e.g. fs-01.corp.internal, sim-win-001.corp.internal)
  const fqdnMatch = clean.match(
    /\b([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.(?:corp|internal|local|lan|intranet)(?:\.[A-Za-z0-9-]+)*)\b/i
  );
  if (fqdnMatch && fqdnMatch[1] && !isDisallowedToken(fqdnMatch[1])) {
    return fqdnMatch[1].toLowerCase();
  }

  // 3. Hyphenated hostnames containing numeric segment (e.g. SIM-WIN-001, FILESERVER-01, WS-CORP-14)
  const numericHostRegex = /\b([A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*-\d{1,4}(?:-[A-Za-z0-9]+)?)\b/g;
  for (const match of clean.matchAll(numericHostRegex)) {
    const candidate = match[1];
    if (candidate && !isDisallowedToken(candidate)) {
      return candidate.toUpperCase();
    }
  }

  // 4. Explicit ALL-CAPS known infrastructure hostname without trailing digits (e.g. PRIMARY-DC, WEB-PROXY-DMZ, SIM-WIN11-HOST)
  const capsHostMatch = clean.match(
    /\b((?:SIM|PRIMARY|SECONDARY|CORP|PROD|DEV|STG|DMZ|WEB|APP|DB|FILE|MAIL|AUTH|AD|DC|WS|SRV|HOST|ENDPOINT|FILESERVER|WORKSTATION|LAPTOP|SERVER|PROXY|BASTION)(?:-[A-Z0-9]{2,})+)\b/
  );
  if (capsHostMatch && capsHostMatch[1] && !isDisallowedToken(capsHostMatch[1])) {
    return capsHostMatch[1].toUpperCase();
  }

  return undefined;
}

// Keyword sets for category identification
const ALERT_KEYWORDS = [
  'alert',
  'alerts',
  'triage',
  'investigate',
  'investigation',
  'sysmon',
  'event id',
  'eventid',
  'parent process',
  'process lineage',
  'command line',
  'commandline',
  'cmdline',
  'procdump',
  'lsass',
  'ransomware',
  'suspicious process',
  'malicious ip',
  'network flow',
  'beaconing',
  'powershell cradle',
  'encodedcommand',
  'c2 traffic',
  'lateral movement',
  'credential dump',
  'mimikatz',
  'privilege escalation',
  'endpoint telemetry',
];

const MITRE_KEYWORDS = [
  'mitre',
  'att&ck',
  'attack matrix',
  'technique',
  'tactic',
  'sigma',
  'sigma rule',
  'detection rule',
  'detection coverage',
  'coverage gap',
  'mitigation',
  'mitigations',
  'detection gap',
  'detection improvement',
  'recommendation',
  'rule tuning',
  'sub-technique',
  'enterprise matrix',
];

const TASK_KEYWORDS = [
  'task',
  'tasks',
  'remediation',
  'containment',
  'isolate host',
  'host containment',
  'isolate endpoint',
  'un-isolate',
  'patching',
  'patch',
  'quarantine',
  'remediate',
  'contain host',
  'contain asset',
  'incident task',
  'completion notes',
  'endpoint containment',
];

export const USER_DIRECTORY_PHRASES = [
  'user list',
  'list users',
  'all users',
  'user accounts',
  'platform users',
  'registered users',
  'operator list',
  'user directory',
] as const;

const USER_DIRECTORY_REGEX =
  /\b(?:user\s+list|list\s+(?:of\s+|all\s+(?:the\s+)?)?(?:registered\s+|platform\s+)?users|show\s+(?:me\s+)?(?:all\s+(?:the\s+)?|the\s+)?(?:registered\s+|platform\s+)?users|all\s+(?:the\s+)?(?:registered\s+|platform\s+)?users|user\s+accounts|platform\s+users|registered\s+users|operator\s+list|user\s+directory|user\s+names?(?:\s+and\s+(?:their\s+)?roles?)?|names\s+and\s+roles(?:\s+of\s+(?:all\s+|the\s+)?users)?|who\s+are\s+(?:all\s+)?(?:the\s+)?(?:registered\s+|platform\s+)?users(?:\s+(?:in|on)\s+(?:the\s+)?(?:platform|system|kryptrion))?|users\s+(?:in|on)\s+(?:the\s+)?(?:platform|system|kryptrion))\b/i;

const OPERATIONAL_USER_SCOPE_EXCLUSION_REGEX =
  /\b(?:in|for|from|on|triggered|observed\s+in|associated\s+with|referenced\s+in)\s+(?:an?\s+|the\s+|high\s+severity\s+|open\s+|active\s+|failed\s+)?(?:alerts?|incidents?|tasks?|remediation\s+tasks?|hosts?|endpoints?|telemetry|sysmon)\b/i;

const LOGIN_OR_ACTIVITY_REGEX =
  /\b(?:login\s+(?:activity|history|events?|logs?|records?)|recent\s+logins?|sign[- ]?in\s+(?:activity|history|events?|logs?|records?)|account\s+activity|my\s+recent\s+(?:logins?|activity)|authentication\s+(?:activity|history|events?|logs?))\b/i;

const AUDIT_OR_GOVERNANCE_LOG_REGEX =
  /\b(?:audit\s+(?:logs?|records?|trail|events?)|governance\s+(?:logs?|events?|actions?|audit)|(?:lock|unlock)\s+account\s+(?:logs?|events?|history))\b/i;

const OPERATOR_RESPONSIBILITIES_REGEX =
  /\b(?:my\s+(?:role(?:\s+responsibilit(?:y|ies))?|responsibilit(?:y|ies)|permissions?|capabilities|access|scope)|what\s+(?:are|is)\s+my\s+(?:role|responsibilit(?:y|ies)|permissions?)|who\s+am\s+i)\b/i;

/**
 * Determines whether a prompt is requesting the KRYPTRION platform user directory.
 * Explicitly excludes alert/task/MITRE/host-scoped queries and never matches standalone "user"/"users".
 */
export function isUserDirectoryQuestion(prompt: string): boolean {
  const clean = (prompt || '').trim();
  if (!clean) return false;
  if (
    ALERT_ID_REGEX.test(clean) ||
    TASK_ID_REGEX.test(clean) ||
    MITRE_TECHNIQUE_REGEX.test(clean) ||
    MITRE_TACTIC_REGEX.test(clean) ||
    Boolean(extractHostNameFromPrompt(clean)) ||
    OPERATIONAL_USER_SCOPE_EXCLUSION_REGEX.test(clean)
  ) {
    return false;
  }
  return USER_DIRECTORY_REGEX.test(clean);
}

/**
 * Determines whether a prompt explicitly requests login, sign-in, or personal account activity.
 */
export function isLoginOrActivityQuestion(prompt: string): boolean {
  const clean = (prompt || '').trim();
  if (!clean) return false;
  return LOGIN_OR_ACTIVITY_REGEX.test(clean);
}

/**
 * Determines whether a prompt explicitly requests governance or operational audit logs.
 */
export function isAuditOrGovernanceLogQuestion(prompt: string): boolean {
  const clean = (prompt || '').trim();
  if (!clean) return false;
  return AUDIT_OR_GOVERNANCE_LOG_REGEX.test(clean);
}

/**
 * Determines whether a prompt asks about the signed-in operator's own role or responsibilities.
 */
export function isOperatorResponsibilitiesQuestion(prompt: string): boolean {
  const clean = (prompt || '').trim();
  if (!clean) return false;
  return OPERATOR_RESPONSIBILITIES_REGEX.test(clean);
}

const PLATFORM_KEYWORDS = [
  'platform health',
  'platform diagnostics',
  'governance',
  'audit log',
  'audit logs',
  'worm',
  'immutable log',
  'admin policy',
  'concurrency limit',
  'rate limits',
  'database state',
  'bootstrap',
  'system status',
  'user approval',
  'account status',
  'platform metrics',
  'operator approval',
  ...USER_DIRECTORY_PHRASES,
];

/**
 * Shared operational, workspace, account, and KRYPTRION-specific patterns.
 * Any prompt matching these MUST stay on the website operational Copilot path (never Render RAG).
 */
export const APPLICATION_OR_LIVE_DATA_PATTERNS: RegExp[] = [
  /\b(kryptrion|cyberops)\b/i,
  /\b(my|our|this|the|current)\s+(account|role|profile|permissions?|responsibilit(?:y|ies)|capabilities|access|scope|tasks?|alerts?|dashboard|workspace|queue|session|login|environment|platform|portal|app|application|project|tenant|database|system|soc|incidents?|audit\s+(?:logs?|records?|trail|events?)|telemetry|findings?|hosts?|assets?|endpoints?|network|users?)\b/i,
  /\b(who\s+am\s+i|what\s+(?:is|are)\s+my\s+(?:role|email|name|callsign|status|permissions?|responsibilit(?:y|ies)|capabilities|access|scope)|what\s+permissions?\s+do\s+i\s+have|am\s+i\s+(?:approved|admin|super_admin))\b/i,
  /\b(live|active|open|recent|latest|pending|assigned|current|real[- ]?time)\s+(alerts?|tasks?|incidents?|telemetry|logs?|audit\s+(?:logs?|records?|events?)|users?|accounts?|status|data|metrics|activity|findings?|tickets?)\b/i,
  /\b(isolate|un-?isolate|quarantine|lock\s+account|unlock\s+account|disable\s+user|approve\s+user|close\s+alert|assign\s+task|create\s+task|update\s+task|deploy\s+rule|block\s+ip|reset\s+password|revoke\s+session|delete\s+record|execute\s+command|run\s+scan)\b/i,
  /\b(this\s+(?:alert|task|event|evidence|incident|host|asset|endpoint|ip|log|finding|screen|page|view|panel|record)|what\s+happened\s+here|right\s+now|currently\s+open|in\s+the\s+queue|on\s+(?:my|the)\s+dashboard|awaiting\s+approval)\b/i,
  /\b(ALT-[A-Za-z0-9_-]+|TSK-[A-Za-z0-9_-]+|T\d{4}(?:\.\d{3})?|TA\d{4}|AUD-[A-Za-z0-9_-]+)\b/i,
  USER_DIRECTORY_REGEX,
  LOGIN_OR_ACTIVITY_REGEX,
];

/**
 * Operational workflow terms that indicate a SOC/engineering/IT/admin workspace query rather than
 * a general educational cybersecurity concept question.
 */
const OPERATIONAL_WORKFLOW_EXCLUSION_REGEX =
  /\b(alerts?|triage|incident\s+tasks?|remediation\s+tasks?|sigma\s+rules?|detection\s+(?:coverage|gaps?|rules?)|coverage\s+gaps?|sysmon|event\s*id|parent\s+process|command\s*line|cmdline|audit\s+logs?|platform\s+(?:health|diagnostics|metrics)|governance|host\s+containment|endpoint\s+containment|isolate\s+(?:host|endpoint)|un-?isolate|completion\s+notes|worm|immutable\s+log|user\s+approval|operator\s+approval|database\s+state)\b/i;

/**
 * General conceptual/educational question forms (e.g. "What is phishing?", "What is a phishing attack?",
 * "Explain phishing.", "Define phishing.", "Tell me about phishing.", "What are phishing indicators?").
 */
const CONCEPTUAL_KNOWLEDGE_LEAD_REGEX =
  /^(?:what(?:'s|\s+is|\s+are)|explain|define|describe|tell\s+me\s+about|overview\s+of|give\s+(?:me\s+)?(?:an?\s+)?(?:overview|explanation|definition|summary)\s+of|how\s+(?:does|do)\s+.+\s+work|what\s+(?:does|do)\s+.+\s+mean)\b/i;

const GENERIC_NON_TOPIC_WORDS = new Set([
  'a',
  'an',
  'the',
  'this',
  'that',
  'these',
  'those',
  'it',
  'its',
  'here',
  'there',
  'more',
  'me',
  'my',
  'you',
  'your',
  'we',
  'our',
  'us',
  'about',
  'of',
  'to',
  'in',
  'on',
  'for',
  'with',
  'is',
  'are',
  'was',
  'were',
  'do',
  'does',
  'did',
  'can',
  'could',
  'should',
  'would',
  'help',
  'status',
  'next',
  'anything',
  'something',
  'everything',
  'nothing',
  'else',
  'what',
  'how',
  'why',
  'when',
  'where',
  'who',
]);

/**
 * Determines whether a prompt is a general cybersecurity knowledge/conceptual question
 * (regardless of minor wording variations such as "What is X?", "Explain X.", "Define X.",
 * "Tell me about X.", or "What are X indicators?").
 *
 * Strictly returns false when any explicit entity ID, hostname, contextual workspace pronoun,
 * KRYPTRION/application/live-data reference, or operational workflow term is present.
 */
export function isGeneralKnowledgeQuestion(prompt: string): boolean {
  const clean = (prompt || '').trim();
  if (!clean || clean.length < 8) return false;

  if (
    ALERT_ID_REGEX.test(clean) ||
    TASK_ID_REGEX.test(clean) ||
    MITRE_TECHNIQUE_REGEX.test(clean) ||
    MITRE_TACTIC_REGEX.test(clean) ||
    Boolean(extractHostNameFromPrompt(clean))
  ) {
    return false;
  }

  if (APPLICATION_OR_LIVE_DATA_PATTERNS.some((pattern) => pattern.test(clean))) {
    return false;
  }

  if (OPERATIONAL_WORKFLOW_EXCLUSION_REGEX.test(clean)) {
    return false;
  }

  // Reject deictic/contextual references to an active workspace item ("explain this", "define that", "tell me about it")
  if (/\b(?:this|that|these|those|here)\b/i.test(clean)) {
    return false;
  }

  const leadMatch = clean.match(CONCEPTUAL_KNOWLEDGE_LEAD_REGEX);
  if (!leadMatch) {
    return false;
  }

  // Ensure a concrete topic remains after stripping the leading conceptual phrase
  const remainder = clean
    .slice(leadMatch[0].length)
    .replace(/[?!.,;:'"()]/g, ' ')
    .trim();
  const topicWords = remainder
    .split(/\s+/)
    .map((w) => w.toLowerCase())
    .filter((w) => w.length >= 2 && !GENERIC_NON_TOPIC_WORDS.has(w));

  return topicWords.length >= 1;
}

export class CopilotIntentDetector {
  /**
   * Analyzes prompt text and optional active context to determine category and entity.
   */
  public static detectIntent(input: IntentDetectionInput): DetectedIntentResult {
    const { prompt, activeEntityId, defaultContextType } = input;
    const cleanPrompt = (prompt || '').trim();
    const lowerPrompt = cleanPrompt.toLowerCase();

    // 1. Extract explicit entity IDs and optional hostnames from the prompt text
    const alertMatch = cleanPrompt.match(ALERT_ID_REGEX);
    const taskMatch = cleanPrompt.match(TASK_ID_REGEX);
    const techniqueMatch = cleanPrompt.match(MITRE_TECHNIQUE_REGEX);
    const tacticMatch = cleanPrompt.match(MITRE_TACTIC_REGEX);
    const extractedHostName = extractHostNameFromPrompt(cleanPrompt);

    // Explicit entity extraction priority
    let extractedEntityId: string | undefined;
    if (alertMatch) {
      extractedEntityId = alertMatch[1].toUpperCase();
    } else if (taskMatch) {
      extractedEntityId = taskMatch[1].toUpperCase();
    } else if (techniqueMatch) {
      extractedEntityId = techniqueMatch[1].toUpperCase();
    } else if (tacticMatch) {
      extractedEntityId = tacticMatch[1].toUpperCase();
    } else if (activeEntityId) {
      extractedEntityId = activeEntityId;
    }

    // 2. High-confidence explicit entity match routing
    if (alertMatch) {
      return {
        category: 'alert_triage',
        confidence: 'high',
        extractedEntityId,
        extractedHostName,
        reason: extractedHostName
          ? `Explicit host "${extractedHostName}" and alert identifier "${extractedEntityId}" found in prompt.`
          : `Explicit alert identifier "${extractedEntityId}" found in prompt.`,
        isAmbiguous: false,
        needsClarification: false,
      };
    }

    if (taskMatch) {
      return {
        category: 'remediation_task',
        confidence: 'high',
        extractedEntityId,
        extractedHostName,
        reason: `Explicit incident task identifier "${extractedEntityId}" found in prompt.`,
        isAmbiguous: false,
        needsClarification: false,
      };
    }

    if (techniqueMatch || tacticMatch) {
      return {
        category: 'mitre_analysis',
        confidence: 'high',
        extractedEntityId,
        extractedHostName,
        reason: `Explicit MITRE ATT&CK identifier "${extractedEntityId}" found in prompt.`,
        isAmbiguous: false,
        needsClarification: false,
      };
    }

    // 3. Keyword scoring across the five categories
    const alertScore = this.calculateKeywordScore(lowerPrompt, ALERT_KEYWORDS);
    const mitreScore = this.calculateKeywordScore(lowerPrompt, MITRE_KEYWORDS);
    const taskScore = this.calculateKeywordScore(lowerPrompt, TASK_KEYWORDS);
    const basePlatformScore = this.calculateKeywordScore(lowerPrompt, PLATFORM_KEYWORDS);
    const matchesPlatformDirectoryOrAdminActivity =
      isUserDirectoryQuestion(cleanPrompt) ||
      (input.userRole === 'super_admin' && isLoginOrActivityQuestion(cleanPrompt));
    const platformScore = matchesPlatformDirectoryOrAdminActivity
      ? Math.max(basePlatformScore, 2)
      : basePlatformScore;

    // 3b. Host-only operational query routing (e.g. "Explain SIM-WIN-001", "What alerts exist for FILESERVER-01?")
    if (extractedHostName) {
      const routeToTask = taskScore > alertScore && taskScore > 0;
      return {
        category: routeToTask ? 'remediation_task' : 'alert_triage',
        confidence: 'high',
        extractedEntityId: undefined,
        extractedHostName,
        reason: `Explicit host identifier "${extractedHostName}" found in prompt.`,
        isAmbiguous: false,
        needsClarification: false,
      };
    }

    // 3c. General conceptual/educational cybersecurity knowledge questions
    //     Handles phrasing variants uniformly ("What is phishing?", "What is a phishing attack?",
    //     "Explain phishing.", "Define phishing.", "Tell me about phishing.", "What are phishing indicators?")
    //     regardless of word count or conceptual security words overlapping telemetry keywords.
    if (isGeneralKnowledgeQuestion(cleanPrompt)) {
      return {
        category: 'general_soc',
        confidence: 'high',
        extractedEntityId: undefined,
        reason: 'General cybersecurity knowledge question.',
        isAmbiguous: false,
        needsClarification: false,
      };
    }

    // Check if prompt specifically relates to active entity context
    if (activeEntityId) {
      const isAlertEntity = activeEntityId.startsWith('ALT-');
      const isTaskEntity = activeEntityId.startsWith('TSK-');
      const isMitreEntity = activeEntityId.startsWith('T') || activeEntityId.startsWith('TA');

      if (isAlertEntity && (alertScore > 0 || this.isContextualQuery(lowerPrompt))) {
        return {
          category: 'alert_triage',
          confidence: 'high',
          extractedEntityId: activeEntityId,
          reason: `Query relates to active alert "${activeEntityId}".`,
          isAmbiguous: false,
          needsClarification: false,
        };
      }

      if (isTaskEntity && (taskScore > 0 || this.isContextualQuery(lowerPrompt))) {
        return {
          category: 'remediation_task',
          confidence: 'high',
          extractedEntityId: activeEntityId,
          reason: `Query relates to active incident task "${activeEntityId}".`,
          isAmbiguous: false,
          needsClarification: false,
        };
      }

      if (isMitreEntity && (mitreScore > 0 || this.isContextualQuery(lowerPrompt))) {
        return {
          category: 'mitre_analysis',
          confidence: 'high',
          extractedEntityId: activeEntityId,
          reason: `Query relates to active MITRE technique "${activeEntityId}".`,
          isAmbiguous: false,
          needsClarification: false,
        };
      }
    }

    // 4. Select top scoring category
    const maxScore = Math.max(alertScore, mitreScore, taskScore, platformScore);

    if (maxScore > 0) {
      if (alertScore === maxScore) {
        return {
          category: 'alert_triage',
          confidence: alertScore >= 2 ? 'high' : 'medium',
          extractedEntityId,
          reason: `Prompt contains security telemetry and triage indicators.`,
          isAmbiguous: false,
          needsClarification: !extractedEntityId,
          clarificationMessage: !extractedEntityId
            ? 'To examine specific alert evidence, please specify an alert ID (e.g., ALT-2026-1049) or select an alert from the queue.'
            : undefined,
        };
      }

      if (mitreScore === maxScore) {
        return {
          category: 'mitre_analysis',
          confidence: mitreScore >= 2 ? 'high' : 'medium',
          extractedEntityId,
          reason: `Prompt contains MITRE ATT&CK or detection engineering terminology.`,
          isAmbiguous: false,
          needsClarification: false,
        };
      }

      if (taskScore === maxScore) {
        return {
          category: 'remediation_task',
          confidence: taskScore >= 2 ? 'high' : 'medium',
          extractedEntityId,
          reason: `Prompt contains endpoint containment or remediation task terminology.`,
          isAmbiguous: false,
          needsClarification: !extractedEntityId,
          clarificationMessage: !extractedEntityId
            ? 'To review remediation specifics for a task, please specify a task ID (e.g., TSK-2026-001) or open a task in IT Operations.'
            : undefined,
        };
      }

      if (platformScore === maxScore) {
        return {
          category: 'platform_health',
          confidence: platformScore >= 2 ? 'high' : 'medium',
          extractedEntityId,
          reason: `Prompt inquiries relate to platform governance, health, or audit trails.`,
          isAmbiguous: false,
          needsClarification: false,
        };
      }
    }

    // 5. Ambiguity check: very short or generic query without context
    const isVeryShort = cleanPrompt.split(/\s+/).length <= 2;
    const isGenericGreetingOrHelp = /^(help|hello|hi|hey|what can you do|who are you|status|what's next|options)\??$/i.test(
      cleanPrompt
    );

    if ((isVeryShort || isGenericGreetingOrHelp) && maxScore === 0 && !activeEntityId) {
      return {
        category: defaultContextType || 'general_soc',
        confidence: 'low',
        extractedEntityId,
        reason: 'Ambiguous or generic query with no explicit threat entity or category.',
        isAmbiguous: true,
        needsClarification: true,
        clarificationMessage:
          'Please specify an alert ID (e.g., ALT-2026-1049), task ID (e.g., TSK-2026-001), MITRE technique (e.g., T1059), or provide additional detail.',
      };
    }

    // 6. Default to General SOC Advisory
    return {
      category: defaultContextType || 'general_soc',
      confidence: defaultContextType ? 'medium' : 'high',
      extractedEntityId,
      reason: defaultContextType
        ? `Categorized under active workspace scope (${defaultContextType}).`
        : 'General cybersecurity advisory query.',
      isAmbiguous: false,
      needsClarification: false,
    };
  }

  /**
   * Evaluates if a query refers implicitly to currently active context.
   */
  private static isContextualQuery(lowerPrompt: string): boolean {
    const contextualPhrases = [
      'this alert',
      'this task',
      'this event',
      'this evidence',
      'this incident',
      'the command line',
      'the process',
      'the host',
      'the asset',
      'the ip',
      'how to remediate this',
      'how do i fix this',
      'what should i do with this',
      'investigate this',
      'triage this',
      'explain this',
      'is this malicious',
      'what happened here',
    ];
    return contextualPhrases.some((phrase) => lowerPrompt.includes(phrase));
  }

  /**
   * Computes score based on matching keywords in prompt.
   */
  private static calculateKeywordScore(lowerPrompt: string, keywords: string[]): number {
    let score = 0;
    for (const kw of keywords) {
      if (lowerPrompt.includes(kw)) {
        score += kw.includes(' ') ? 2 : 1; // Multi-word matches carry higher weight
      }
    }
    return score;
  }
}
