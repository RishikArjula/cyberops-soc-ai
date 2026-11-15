/**
 * CyberOps SOC — Server-Side AI Copilot Types & Interfaces
 *
 * Defines request/response contracts, context types, safety envelopes,
 * and RAG retrieval records.
 */

import { UserRole } from '../../types/auth';

export type CopilotContextType =
  | 'alert_triage'
  | 'mitre_analysis'
  | 'remediation_task'
  | 'platform_health'
  | 'general_soc';

export interface RetrievedKnowledgeRecord {
  citationId: string;
  sourceTable:
    | 'soc_analyst_knowledge'
    | 'security_engineer_knowledge'
    | 'it_operations_knowledge'
    | 'alerts'
    | 'incident_tasks'
    | 'mitre_catalog';
  techniqueId?: string;
  title: string;
  details: Record<string, string | number | boolean | null | undefined>;
  confidence?: 'high' | 'medium' | 'low';
}

export interface CopilotChatRequest {
  prompt: string;
  contextType?: CopilotContextType | 'auto';
  entityId?: string;
}

export interface DetectedIntentMeta {
  category: CopilotContextType;
  confidence: 'high' | 'medium' | 'low';
  extractedEntityId?: string;
  reason: string;
}

export interface CopilotChatResponse {
  response: string;
  text?: string;
  role: UserRole;
  contextType: CopilotContextType;
  entityId?: string;
  isAdvisory: true;
  disclaimer: string;
  timestamp: string;
  model?: string;
  detectedIntent?: DetectedIntentMeta;
  retrievedKnowledgeCount?: number;
  retrievedCitations?: string[];
}

export interface AssembledContext {
  systemInstruction: string;
  assembledContent: string;
  redactedFields: string[];
  retrievedRecords?: RetrievedKnowledgeRecord[];
}

export interface CopilotBaseStatusResponse {
  status: 'online';
  modelConfigured: boolean;
  role: UserRole;
  model?: string;
}

export interface CopilotAdminStatusResponse extends CopilotBaseStatusResponse {
  metrics: {
    activeRequests: number;
    maxConcurrency: number;
    trackedUsers: number;
  };
}

export type CopilotStatusResponse = CopilotBaseStatusResponse | CopilotAdminStatusResponse;
