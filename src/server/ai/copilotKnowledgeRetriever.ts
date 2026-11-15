/**
 * CyberOps SOC — Server-Side Knowledge Retrieval Service (RAG)
 *
 * Implements role-scoped, least-privilege retrieval of security knowledge records,
 * MITRE ATT&CK mappings, detection strategies, mitigations, and operational telemetry.
 *
 * Security & Governance Invariants:
 * 1. Super Admin is STRICTLY DENIED access to operational alerts, telemetry, or incident tasks.
 * 2. IT Operations is strictly scoped to assigned tasks and their linked alerts (analyst notes REDACTED).
 * 3. Security Engineer receives MITRE ATT&CK, detection engineering, and read-only alert context (analyst notes REDACTED).
 * 4. SOC Analyst receives authorized alert triage and full investigation notes.
 * 5. Repository Mode Invariant:
 *    - In live Supabase mode: Queries PostgreSQL tables (soc_analyst_knowledge, security_engineer_knowledge, it_operations_knowledge).
 *      Never silently substitutes mock/demo data on live database errors.
 *    - In local demo mode: Uses local repositories (LocalMITRERepository, LocalAlertRepository, LocalAuditLogRepository).
 *      Never attempts live Supabase calls when credentials are unconfigured.
 * 6. Bounded output: Returns top 3–5 relevant knowledge records to prevent prompt bloat.
 * 7. Zero hallucination: Generates deterministic citations and explicitly indicates when no records match or when repository is unavailable.
 */

import { UserProfile, AccessDeniedError } from '../../types/auth';
import { getSupabaseClient, isSupabaseConfigured } from '../../lib/supabaseClient';
import { RepositoryBundle, getRepositories } from '../../repositories';
import { RetrievedKnowledgeRecord, CopilotContextType } from './types';
import { sanitizeUntrustedContent } from './copilotContextAssembler';
import { normalizeAttackId } from '../../utils/mitreUtils';

export interface KnowledgeQueryOptions {
  query: string;
  contextType: CopilotContextType;
  entityId?: string;
  limit?: number;
}

export class CopilotKnowledgeRetriever {
  /**
   * Retrieves role-authorized knowledge records matching the user query and threat context.
   * Strictly enforces active repository mode (live Supabase vs local demo).
   */
  public static async retrieveKnowledge(
    user: UserProfile,
    options: KnowledgeQueryOptions,
    customBundle?: RepositoryBundle
  ): Promise<RetrievedKnowledgeRecord[]> {
    const { role } = user;
    const { query, contextType, entityId } = options;
    const limit = Math.min(Math.max(options.limit || 5, 1), 5); // Bound between 1 and 5
    const repos = customBundle || getRepositories();

    // 1. Super Admin Isolation Guard: Platform governance only
    if (role === 'super_admin') {
      if (contextType === 'alert_triage' || contextType === 'remediation_task') {
        throw new AccessDeniedError(
          'Access Denied: Super Admin role is strictly isolated from private SOC alerts, telemetry, and remediation tasks.',
          'platform:admin',
          role
        );
      }
      if (entityId && (entityId.startsWith('ALT-') || entityId.startsWith('TSK-'))) {
        throw new AccessDeniedError(
          `Access Denied: Super Admin cannot query operational entity "${entityId}". Platform administration and governance only.`,
          'platform:admin',
          role
        );
      }
      return this.retrieveSuperAdminGovernanceKnowledge(user, repos, limit);
    }

    // 2. Extract potential search keys
    const cleanQuery = query.trim();
    const techMatch = cleanQuery.match(/\b(T\d{4}(?:\.\d{3})?)\b/i);
    const alertMatch = cleanQuery.match(/\b(ALT-\d{4}-\d{3,6}|ALT-[A-Za-z0-9_-]+)\b/i);
    const taskMatch = cleanQuery.match(/\b(TSK-\d{4}-\d{3,6}|TSK-[A-Za-z0-9_-]+)\b/i);

    const targetTechId = techMatch
      ? (normalizeAttackId(techMatch[1]) || undefined)
      : entityId && entityId.startsWith('T')
        ? (normalizeAttackId(entityId) || undefined)
        : undefined;
    const targetAlertId = alertMatch
      ? alertMatch[1].toUpperCase()
      : entityId && entityId.startsWith('ALT-')
        ? entityId.toUpperCase()
        : undefined;
    const targetTaskId = taskMatch
      ? taskMatch[1].toUpperCase()
      : entityId && entityId.startsWith('TSK-')
        ? entityId.toUpperCase()
        : undefined;

    const results: RetrievedKnowledgeRecord[] = [];

    // 3. Dispatch to Role-Scoped Knowledge Store
    if (role === 'soc_analyst') {
      const socRecords = await this.retrieveSocAnalystKnowledge(
        user,
        targetTechId,
        cleanQuery,
        targetAlertId,
        repos,
        limit
      );
      results.push(...socRecords);
    } else if (role === 'security_engineer') {
      const secRecords = await this.retrieveSecurityEngineerKnowledge(
        user,
        targetTechId,
        cleanQuery,
        targetAlertId,
        repos,
        limit
      );
      results.push(...secRecords);
    } else if (role === 'it_operations') {
      const itRecords = await this.retrieveItOperationsKnowledge(
        user,
        targetTechId,
        cleanQuery,
        targetTaskId,
        targetAlertId,
        repos,
        limit
      );
      results.push(...itRecords);
    }

    return results.slice(0, limit);
  }

  /**
   * SOC Analyst Knowledge Store:
   * - In Live Supabase mode: Queries public.soc_analyst_knowledge and alerts table.
   * - In Local Demo mode: Queries local alertRepo and mitreRepo.
   * Never silently mixes local and live database records.
   */
  private static async retrieveSocAnalystKnowledge(
    user: UserProfile,
    techniqueId: string | undefined,
    query: string,
    alertId: string | undefined,
    repos: RepositoryBundle,
    limit: number
  ): Promise<RetrievedKnowledgeRecord[]> {
    const records: RetrievedKnowledgeRecord[] = [];

    // Query alert if referenced
    if (alertId) {
      try {
        const alert = await repos.alertRepo.getAlertByIdForUser(user, alertId);
        if (alert) {
          records.push({
            citationId: `ALERT-${alert.id}`,
            sourceTable: 'alerts',
            techniqueId: alert.mitreTechniqueId,
            title: alert.title,
            confidence: 'high',
            details: {
              severity: alert.severity,
              status: alert.status,
              targetHost: alert.hostName,
              technique: alert.mitreTechniqueId,
              tactic: alert.mitreTacticId,
              analystNotes:
                Array.isArray(alert.analystNotes) && alert.analystNotes.length > 0
                  ? alert.analystNotes.join('; ')
                  : 'None',
              evidence: typeof alert.evidence === 'object' ? JSON.stringify(alert.evidence) : alert.evidence,
            },
          });
        }
      } catch (alertErr) {
        if (repos.isLive) {
          throw alertErr;
        }
      }
    }

    // LIVE SUPABASE MODE: Queries public.soc_analyst_knowledge
    if (repos.isLive) {
      if (!isSupabaseConfigured()) {
        throw new Error('[CopilotKnowledgeRetriever] Live Supabase repository mode active but credentials are not configured.');
      }
      const client = getSupabaseClient();
      let dbQuery = client
        .from('soc_analyst_knowledge')
        .select(
          'techniques_id, techniques_name, techniques_tactics, detection_strategy_name, analytic_id, analytic_name, log_source_name, data_components_name'
        )
        .limit(limit);

      if (techniqueId) {
        dbQuery = dbQuery.ilike('techniques_id', `%${techniqueId}%`);
      } else {
        const firstWord = query.split(/\s+/)[0]?.trim();
        if (firstWord && firstWord.length > 2) {
          dbQuery = dbQuery.or(
            `techniques_name.ilike.%${firstWord}%,techniques_tactics.ilike.%${firstWord}%,log_source_name.ilike.%${firstWord}%`
          );
        }
      }

      const { data, error } = await dbQuery;
      if (error) {
        throw new Error(`[CopilotKnowledgeRetriever] Live Supabase query error: ${error.message}`);
      }

      if (Array.isArray(data) && data.length > 0) {
        for (let i = 0; i < data.length; i++) {
          const row = data[i];
          const techId = row.techniques_id || 'TXXXX';
          const anaId = row.analytic_id ? `ANA-${row.analytic_id}` : `ROW-${i + 1}`;
          records.push({
            citationId: `KNOW-${techId}-${anaId}`,
            sourceTable: 'soc_analyst_knowledge',
            techniqueId: techId,
            title: row.techniques_name || `Technique ${techId}`,
            confidence: techniqueId ? 'high' : 'medium',
            details: {
              tactic: row.techniques_tactics,
              detectionStrategy: row.detection_strategy_name,
              analytic: row.analytic_name,
              logSource: row.log_source_name,
              dataComponent: row.data_components_name,
            },
          });
        }
      }
      return records;
    }

    // LOCAL DEMO MODE: Queries Local Repository
    if (techniqueId) {
      const tech = await repos.mitreRepo.getTechniqueById(techniqueId);
      if (tech) {
        records.push({
          citationId: `KNOW-${tech.id}-REF`,
          sourceTable: 'soc_analyst_knowledge',
          techniqueId: tech.id,
          title: tech.name,
          confidence: 'high',
          details: {
            tactics: tech.tactics.join(', '),
            description: tech.description,
            dataSources: tech.dataSources.join(', '),
            detectionGuidance: Array.isArray(tech.detectionGuidance)
              ? tech.detectionGuidance.join('; ')
              : tech.detectionGuidance,
          },
        });
      }
    } else {
      const tactics = await repos.mitreRepo.getTactics();
      const matchingTactic = tactics.find((t) => query.toLowerCase().includes(t.name.toLowerCase()));
      if (matchingTactic) {
        records.push({
          citationId: `KNOW-${matchingTactic.id}`,
          sourceTable: 'soc_analyst_knowledge',
          title: `MITRE Tactic: ${matchingTactic.name}`,
          confidence: 'medium',
          details: {
            tacticId: matchingTactic.id,
            description: matchingTactic.description,
          },
        });
      }
    }

    return records;
  }

  /**
   * Security Engineer Knowledge Store:
   * - In Live Supabase mode: Queries public.security_engineer_knowledge and read-only alerts.
   * - In Local Demo mode: Queries local mitreRepo and alertRepo.
   * Private analyst notes are strictly REDACTED in all modes.
   */
  private static async retrieveSecurityEngineerKnowledge(
    user: UserProfile,
    techniqueId: string | undefined,
    query: string,
    alertId: string | undefined,
    repos: RepositoryBundle,
    limit: number
  ): Promise<RetrievedKnowledgeRecord[]> {
    const records: RetrievedKnowledgeRecord[] = [];

    // Query read-only alert if requested, with notes REDACTED
    if (alertId) {
      try {
        const alert = await repos.alertRepo.getAlertByIdForUser(user, alertId);
        if (alert) {
          records.push({
            citationId: `ALERT-${alert.id}`,
            sourceTable: 'alerts',
            techniqueId: alert.mitreTechniqueId,
            title: alert.title,
            confidence: 'high',
            details: {
              severity: alert.severity,
              status: alert.status,
              targetHost: alert.hostName,
              technique: alert.mitreTechniqueId,
              tactic: alert.mitreTacticId,
              analystNotes: '[REDACTED: Private analyst notes restricted to SOC Analyst]',
              evidence: typeof alert.evidence === 'object' ? JSON.stringify(alert.evidence) : alert.evidence,
            },
          });
        }
      } catch (alertErr) {
        if (repos.isLive) {
          throw alertErr;
        }
      }
    }

    // LIVE SUPABASE MODE: Queries public.security_engineer_knowledge
    if (repos.isLive) {
      if (!isSupabaseConfigured()) {
        throw new Error('[CopilotKnowledgeRetriever] Live Supabase repository mode active but credentials are not configured.');
      }
      const client = getSupabaseClient();
      let dbQuery = client
        .from('security_engineer_knowledge')
        .select(
          'technique_id, technique_name, technique_tactics, matched_platform_names, mitigation_id, mitigation_name, mitigation_description'
        )
        .limit(limit);

      if (techniqueId) {
        dbQuery = dbQuery.ilike('technique_id', `%${techniqueId}%`);
      } else {
        const firstWord = query.split(/\s+/)[0]?.trim();
        if (firstWord && firstWord.length > 2) {
          dbQuery = dbQuery.or(
            `technique_name.ilike.%${firstWord}%,mitigation_name.ilike.%${firstWord}%`
          );
        }
      }

      const { data, error } = await dbQuery;
      if (error) {
        throw new Error(`[CopilotKnowledgeRetriever] Live Supabase query error: ${error.message}`);
      }

      if (Array.isArray(data) && data.length > 0) {
        for (let i = 0; i < data.length; i++) {
          const row = data[i];
          const techId = row.technique_id || 'TXXXX';
          const mitId = row.mitigation_id || `M-${i + 1}`;
          records.push({
            citationId: `KNOW-${techId}-${mitId}`,
            sourceTable: 'security_engineer_knowledge',
            techniqueId: techId,
            title: row.technique_name || `Technique ${techId}`,
            confidence: techniqueId ? 'high' : 'medium',
            details: {
              mitigationId: row.mitigation_id,
              mitigationName: row.mitigation_name,
              mitigationDescription: row.mitigation_description,
              tactics: row.technique_tactics,
              platforms: row.matched_platform_names,
            },
          });
        }
      }
      return records;
    }

    // LOCAL DEMO MODE: Queries Local Repository
    if (techniqueId) {
      const tech = await repos.mitreRepo.getTechniqueById(techniqueId);
      if (tech) {
        let mitigationDetails = 'None documented.';
        if (tech.mitigationIds.length > 0) {
          const mits = await Promise.all(
            tech.mitigationIds.map((id) => repos.mitreRepo.getMitigationById(id))
          );
          mitigationDetails = mits
            .filter(Boolean)
            .map((m) => `${m?.id}: ${m?.name} - ${m?.description}`)
            .join('; ');
        }

        records.push({
          citationId: `KNOW-${tech.id}-MIT`,
          sourceTable: 'security_engineer_knowledge',
          techniqueId: tech.id,
          title: tech.name,
          confidence: 'high',
          details: {
            tactics: tech.tactics.join(', '),
            description: tech.description,
            mitigations: mitigationDetails,
          },
        });
      }
    }

    return records;
  }

  /**
   * IT Operations Knowledge Store:
   * - Scoped strictly to assigned incident tasks and their associated alerts.
   * - In Live Supabase mode: Queries public.it_operations_knowledge.
   * - In Local Demo mode: Queries local mitreRepo and auditRepo tasks.
   * Private analyst notes are strictly REDACTED in all modes.
   */
  private static async retrieveItOperationsKnowledge(
    user: UserProfile,
    techniqueId: string | undefined,
    query: string,
    taskId: string | undefined,
    alertId: string | undefined,
    repos: RepositoryBundle,
    limit: number
  ): Promise<RetrievedKnowledgeRecord[]> {
    const records: RetrievedKnowledgeRecord[] = [];

    // Query assigned tasks for user
    const assignedTasks = await repos.auditRepo.getIncidentTasksForUser(user);

    if (taskId) {
      const task = assignedTasks.find((t) => t.id === taskId);
      if (task) {
        records.push({
          citationId: `TASK-${task.id}`,
          sourceTable: 'incident_tasks',
          title: task.title,
          confidence: 'high',
          details: {
            status: task.status,
            priority: task.priority,
            targetAsset: task.targetAsset,
            suggestedAction: task.suggestedActionType || 'None',
            associatedAlert: task.associatedAlertId || 'None',
            completionNotes: task.completionNotes || 'None',
          },
        });
      } else {
        throw new AccessDeniedError(
          `Access Denied: Task "${taskId}" is not assigned to IT Operations or does not exist.`,
          'incident:read',
          user.role
        );
      }
    }

    // Query linked alert if requested (must be associated with an assigned task)
    if (alertId) {
      const isLinkedToAssignedTask = assignedTasks.some((t) => t.associatedAlertId === alertId);
      if (!isLinkedToAssignedTask) {
        throw new AccessDeniedError(
          `Access Denied: IT Operations can only query alerts associated with assigned remediation tasks. Alert "${alertId}" is not assigned.`,
          'alert:read_scoped_only',
          user.role
        );
      }

      const alert = await repos.alertRepo.getAlertByIdForUser(user, alertId);
      if (alert) {
        records.push({
          citationId: `ALERT-${alert.id}`,
          sourceTable: 'alerts',
          techniqueId: alert.mitreTechniqueId,
          title: alert.title,
          confidence: 'high',
          details: {
            severity: alert.severity,
            status: alert.status,
            targetHost: alert.hostName,
            technique: alert.mitreTechniqueId,
            analystNotes: '[REDACTED: Private analyst notes restricted to SOC Analyst]',
            evidence: typeof alert.evidence === 'object' ? JSON.stringify(alert.evidence) : alert.evidence,
          },
        });
      }
    }

    // LIVE SUPABASE MODE: Queries public.it_operations_knowledge
    if (repos.isLive) {
      if (!isSupabaseConfigured()) {
        throw new Error('[CopilotKnowledgeRetriever] Live Supabase repository mode active but credentials are not configured.');
      }
      const client = getSupabaseClient();
      let dbQuery = client
        .from('it_operations_knowledge')
        .select(
          'technique_id, technique_name, tactic_name, platform_name, mitigation_id, mitigation_name, mitigation_description'
        )
        .limit(limit);

      if (techniqueId) {
        dbQuery = dbQuery.ilike('technique_id', `%${techniqueId}%`);
      } else {
        const firstWord = query.split(/\s+/)[0]?.trim();
        if (firstWord && firstWord.length > 2) {
          dbQuery = dbQuery.or(
            `technique_name.ilike.%${firstWord}%,platform_name.ilike.%${firstWord}%,mitigation_name.ilike.%${firstWord}%`
          );
        }
      }

      const { data, error } = await dbQuery;
      if (error) {
        throw new Error(`[CopilotKnowledgeRetriever] Live Supabase query error: ${error.message}`);
      }

      if (Array.isArray(data) && data.length > 0) {
        for (let i = 0; i < data.length; i++) {
          const row = data[i];
          const techId = row.technique_id || 'TXXXX';
          const mitId = row.mitigation_id || `M-${i + 1}`;
          records.push({
            citationId: `KNOW-${techId}-${mitId}`,
            sourceTable: 'it_operations_knowledge',
            techniqueId: techId,
            title: row.technique_name || `Technique ${techId}`,
            confidence: techniqueId ? 'high' : 'medium',
            details: {
              mitigationId: row.mitigation_id,
              mitigationName: row.mitigation_name,
              mitigationDescription: row.mitigation_description,
              platform: row.platform_name,
              tactic: row.tactic_name,
            },
          });
        }
      }
      return records;
    }

    // LOCAL DEMO MODE: Queries Local Repository
    if (techniqueId) {
      const tech = await repos.mitreRepo.getTechniqueById(techniqueId);
      if (tech) {
        let mitText = 'None documented.';
        if (tech.mitigationIds.length > 0) {
          const mits = await Promise.all(
            tech.mitigationIds.map((id) => repos.mitreRepo.getMitigationById(id))
          );
          mitText = mits
            .filter(Boolean)
            .map((m) => `${m?.id}: ${m?.name}`)
            .join('; ');
        }
        records.push({
          citationId: `KNOW-${tech.id}-ITOPS`,
          sourceTable: 'it_operations_knowledge',
          techniqueId: tech.id,
          title: tech.name,
          confidence: 'high',
          details: {
            tactics: tech.tactics.join(', '),
            platforms: 'Windows, Linux, macOS',
            recommendedMitigations: mitText,
          },
        });
      }
    }

    return records;
  }

  /**
   * Super Admin Governance Knowledge Store:
   * Administrative audit logs and system governance context only.
   */
  private static async retrieveSuperAdminGovernanceKnowledge(
    user: UserProfile,
    repos: RepositoryBundle,
    limit: number
  ): Promise<RetrievedKnowledgeRecord[]> {
    const logs = await repos.auditRepo.getLogsForUser(user);
    const governanceLogs = logs
      .filter((l) => l.actionType === 'lock_account' || l.actionType === 'unlock_account' || l.systemNote)
      .slice(0, limit);

    return governanceLogs.map((log) => ({
      citationId: `AUDIT-${log.id}`,
      sourceTable: 'incident_tasks',
      title: `Governance Event: ${log.actionType}`,
      confidence: 'high',
      details: {
        timestamp: log.timestamp,
        targetResource: log.targetResource,
        actor: log.actorName,
        justification: log.justification,
        systemNote: log.systemNote,
      },
    }));
  }

  /**
   * Formats retrieved knowledge records into structured XML blocks for prompt inclusion.
   * All field values are sanitized to prevent prompt boundary breaking.
   */
  public static formatRetrievedKnowledgeForPrompt(records: RetrievedKnowledgeRecord[]): string {
    if (!records || records.length === 0) {
      return 'No matching knowledge base records or telemetry found for this query in the authorized knowledge base.';
    }

    return records
      .map((r, index) => {
        const detailsLines = Object.entries(r.details)
          .map(([key, val]) => `  ${key}: ${sanitizeUntrustedContent(String(val ?? 'None'))}`)
          .join('\n');

        return [
          `[Record ${index + 1}] Citation ID: [${r.citationId}]`,
          `Source Table: ${r.sourceTable}`,
          `Title: ${sanitizeUntrustedContent(r.title)}`,
          r.techniqueId ? `Technique ID: ${r.techniqueId}` : null,
          `Details:\n${detailsLines}`,
        ]
          .filter(Boolean)
          .join('\n');
      })
      .join('\n\n---\n\n');
  }
}
