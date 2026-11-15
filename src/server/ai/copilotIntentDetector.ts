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
];

export class CopilotIntentDetector {
  /**
   * Analyzes prompt text and optional active context to determine category and entity.
   */
  public static detectIntent(input: IntentDetectionInput): DetectedIntentResult {
    const { prompt, activeEntityId, defaultContextType } = input;
    const cleanPrompt = (prompt || '').trim();
    const lowerPrompt = cleanPrompt.toLowerCase();

    // 1. Extract explicit entity IDs from the prompt text
    const alertMatch = cleanPrompt.match(ALERT_ID_REGEX);
    const taskMatch = cleanPrompt.match(TASK_ID_REGEX);
    const techniqueMatch = cleanPrompt.match(MITRE_TECHNIQUE_REGEX);
    const tacticMatch = cleanPrompt.match(MITRE_TACTIC_REGEX);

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
        reason: `Explicit alert identifier "${extractedEntityId}" found in prompt.`,
        isAmbiguous: false,
        needsClarification: false,
      };
    }

    if (taskMatch) {
      return {
        category: 'remediation_task',
        confidence: 'high',
        extractedEntityId,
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
        reason: `Explicit MITRE ATT&CK identifier "${extractedEntityId}" found in prompt.`,
        isAmbiguous: false,
        needsClarification: false,
      };
    }

    // 3. Keyword scoring across the five categories
    const alertScore = this.calculateKeywordScore(lowerPrompt, ALERT_KEYWORDS);
    const mitreScore = this.calculateKeywordScore(lowerPrompt, MITRE_KEYWORDS);
    const taskScore = this.calculateKeywordScore(lowerPrompt, TASK_KEYWORDS);
    const platformScore = this.calculateKeywordScore(lowerPrompt, PLATFORM_KEYWORDS);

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
