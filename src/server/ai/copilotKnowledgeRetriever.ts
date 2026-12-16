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
import { RepositoryBundle, getRepositories } from '../../repositories';
import { RetrievedKnowledgeRecord, CopilotContextType } from './types';
import {
  sanitizeUntrustedContent,
  evaluateDeterministicTriageSummary,
} from './copilotContextAssembler';
import {
  isAuditOrGovernanceLogQuestion,
  isLoginOrActivityQuestion,
  isOperatorResponsibilitiesQuestion,
  isUserDirectoryQuestion,
} from './copilotIntentDetector';
import { maskEmailAddresses } from './copilotResponseFormatter';
import { normalizeAttackId } from '../../utils/mitreUtils';

const SAFE_TECHNIQUE_ID_REGEX = /^T\d{4}(?:\.\d{3})?$/i;
const POSTGREST_FORBIDDEN_CHARS_REGEX = /[.,()*%\\"'=:;|<>]/;
const SAFE_SEARCH_TERM_REGEX = /^[A-Za-z0-9_-]{3,48}$/;
const SAFE_ID_SEGMENT_REGEX = /^[A-Za-z0-9._-]{1,64}$/;
const SAFE_CITATION_ID_REGEX = /^(KNOW|ALERT|TASK|AUDIT)-[A-Za-z0-9._-]+$/;

const SEARCH_STOPWORDS = new Set([
  'what', 'which', 'where', 'when', 'who', 'whom', 'whose', 'why', 'how',
  'explain', 'describe', 'tell', 'show', 'list', 'find', 'give', 'provide',
  'summarize', 'analyze', 'review', 'investigate', 'check', 'can', 'could',
  'would', 'should', 'does', 'did', 'are', 'was', 'were', 'will', 'have',
  'has', 'had', 'the', 'this', 'that', 'these', 'those', 'for', 'from',
  'with', 'about', 'into', 'onto', 'over', 'under', 'and', 'but', 'not',
  'all', 'any', 'our', 'your', 'please', 'help', 'exists', 'exist',
  'using', 'used', 'there', 'here', 'some', 'more', 'most', 'only',
]);

/**
 * Validates and normalizes an ATT&CK technique or sub-technique ID.
 * Returns undefined if missing or malformed so synthetic IDs like 'TXXXX' are never fabricated.
 */
export function validateTechniqueId(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const normalized = normalizeAttackId(raw.trim());
  if (!normalized || !SAFE_TECHNIQUE_ID_REGEX.test(normalized)) {
    return undefined;
  }
  return normalized.toUpperCase();
}

/**
 * Validates an identifier segment used to construct deterministic citations.
 */
export function validateCitationSegment(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed || !SAFE_ID_SEGMENT_REGEX.test(trimmed)) {
    return undefined;
  }
  return trimmed;
}

/**
 * Validates a full citation ID before exposing it in prompts or API responses.
 */
export function isValidCitationId(citationId: unknown): citationId is string {
  return typeof citationId === 'string' && SAFE_CITATION_ID_REGEX.test(citationId);
}

/**
 * Extracts bounded, non-stopword search keywords from query text while strictly
 * rejecting tokens containing PostgREST filter metacharacters or injection syntax.
 */
export function sanitizePostgrestSearchTerms(rawQuery: string, maxTerms = 3): string[] {
  if (!rawQuery || typeof rawQuery !== 'string') {
    return [];
  }

  const results: string[] = [];
  const seen = new Set<string>();
  const tokens = rawQuery.trim().split(/\s+/);

  for (const token of tokens) {
    const cleaned = token.replace(/^[?!:;]+|[?!:;]+$/g, '');
    if (!cleaned || POSTGREST_FORBIDDEN_CHARS_REGEX.test(cleaned)) {
      continue;
    }
    if (!SAFE_SEARCH_TERM_REGEX.test(cleaned)) {
      continue;
    }
    const lower = cleaned.toLowerCase();
    if (SEARCH_STOPWORDS.has(lower) || seen.has(lower)) {
      continue;
    }
    seen.add(lower);
    results.push(cleaned);
    if (results.length >= maxTerms) {
      break;
    }
  }

  return results;
}

/**
 * Sanitizes user-supplied query text before constructing a PostgREST .or() ilike filter.
 * Strips harmless trailing sentence punctuation, skips generic stopwords, and rejects any token
 * containing PostgREST filter metacharacters or operators so filter injection is impossible.
 */
export function sanitizePostgrestSearchTerm(rawQuery: string): string | null {
  const terms = sanitizePostgrestSearchTerms(rawQuery, 1);
  return terms.length > 0 ? terms[0] : null;
}

function rankKnowledgeRows<T>(
  rows: T[],
  searchTerms: string[],
  extractFields: (row: T) => Array<{ text: string | null | undefined; weight: number }>
): T[] {
  if (rows.length <= 1 || searchTerms.length === 0) {
    return rows;
  }

  const lowerTerms = searchTerms.map((t) => t.toLowerCase());

  return rows
    .map((row, index) => {
      const fields = extractFields(row);
      let score = 0;
      const matchedTerms = new Set<string>();

      for (const term of lowerTerms) {
        for (const { text, weight } of fields) {
          if (typeof text === 'string' && text.toLowerCase().includes(term)) {
            score += weight;
            matchedTerms.add(term);
          }
        }
      }

      // Reward matching multiple distinct query keywords
      score += matchedTerms.size * 10;
      return { row, score, index };
    })
    .sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      return a.index - b.index;
    })
    .map((entry) => entry.row);
}

export interface KnowledgeQueryOptions {
  query: string;
  contextType: CopilotContextType;
  entityId?: string;
  hostName?: string;
  limit?: number;
}

function normalizeHostToken(raw?: string): string {
  if (!raw) return '';
  return raw.replace(/^[A-Za-z0-9_-]+\\/, '').split(' ')[0].trim().toUpperCase().split('.')[0];
}

function matchesRequestedHost(candidate: string | undefined, hostName: string, fqdn?: string): boolean {
  const target = normalizeHostToken(hostName);
  if (!target) return false;
  return normalizeHostToken(candidate) === target || normalizeHostToken(fqdn) === target;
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
    const { query, contextType, entityId, hostName } = options;
    const trimmedHostName = hostName?.trim() || undefined;
    const limit = Math.min(Math.max(options.limit || 5, 1), 5); // Bound between 1 and 5
    const repos = customBundle || getRepositories();

    if (repos.isLive && !repos.supabaseClient) {
      throw new Error(
        '[CopilotKnowledgeRetriever] Live Supabase repository mode requires a request-scoped Supabase client.'
      );
    }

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
      if (trimmedHostName) {
        throw new AccessDeniedError(
          `Access Denied: Super Admin cannot query operational host "${trimmedHostName}". Platform administration and governance only.`,
          'platform:admin',
          role
        );
      }
      const requestsAuditOrActivity =
        isAuditOrGovernanceLogQuestion(query) || isLoginOrActivityQuestion(query);
      if (isUserDirectoryQuestion(query) && !requestsAuditOrActivity) {
        return [];
      }
      if (
        contextType === 'general_soc' &&
        isOperatorResponsibilitiesQuestion(query) &&
        !requestsAuditOrActivity
      ) {
        return [];
      }
      return this.retrieveSuperAdminGovernanceKnowledge(user, repos, limit);
    }

    // 2. Extract potential search keys
    const cleanQuery = query.trim();
    const techMatch = cleanQuery.match(/\b(T\d{4}(?:\.\d{3})?)\b/i);
    const alertMatch = cleanQuery.match(/\b(ALT-\d{4}-\d{3,6}|ALT-[A-Za-z0-9_-]+)\b/i);
    const taskMatch = cleanQuery.match(/\b(TSK-\d{4}-\d{3,6}|TSK-[A-Za-z0-9_-]+)\b/i);

    const targetTechId = techMatch
      ? validateTechniqueId(techMatch[1])
      : entityId && /^t\d{4}/i.test(entityId.trim())
        ? validateTechniqueId(entityId)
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
        trimmedHostName,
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
        trimmedHostName,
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
        trimmedHostName,
        repos,
        limit
      );
      results.push(...itRecords);
    }

    const deduped: RetrievedKnowledgeRecord[] = [];
    const seenCitations = new Set<string>();
    for (const rec of results) {
      if (!isValidCitationId(rec.citationId)) {
        continue;
      }
      if (seenCitations.has(rec.citationId)) {
        continue;
      }
      seenCitations.add(rec.citationId);
      deduped.push(rec);
      if (deduped.length >= limit) {
        break;
      }
    }

    return deduped;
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
    hostName: string | undefined,
    repos: RepositoryBundle,
    limit: number
  ): Promise<RetrievedKnowledgeRecord[]> {
    const records: RetrievedKnowledgeRecord[] = [];
    let effectiveTechniqueId = techniqueId;

    // Query alert if referenced
    if (alertId) {
      try {
        const alert = await repos.alertRepo.getAlertByIdForUser(user, alertId);
        if (alert) {
          if (!effectiveTechniqueId) {
            effectiveTechniqueId = validateTechniqueId(alert.mitreTechniqueId);
          }
          const citationId = `ALERT-${alert.id}`;
          if (isValidCitationId(citationId)) {
            const hasEvidence =
              alert.evidence &&
              typeof alert.evidence === 'object' &&
              Object.keys(alert.evidence).length > 0;
            records.push({
              citationId,
              sourceTable: 'alerts',
              techniqueId: validateTechniqueId(alert.mitreTechniqueId),
              title: alert.title?.trim() || 'Unavailable',
              confidence: 'high',
              details: {
                severity: alert.severity || 'Unavailable',
                status: alert.status || 'Unavailable',
                targetHost: alert.hostName?.trim() || 'Unavailable',
                technique: validateTechniqueId(alert.mitreTechniqueId) || 'Unavailable',
                tactic: alert.mitreTacticId?.trim() || 'Unavailable',
                provenance: alert.provenance?.trim() || 'Not recorded',
                analystNotes: alert.analystNotesUnavailable
                  ? 'Unavailable (analyst investigation notes could not be retrieved due to a repository error)'
                  : Array.isArray(alert.analystNotes) && alert.analystNotes.length > 0
                    ? alert.analystNotes.join('; ')
                    : 'None',
                evidence: hasEvidence ? JSON.stringify(alert.evidence) : 'Unavailable',
                deterministicTriageRules: evaluateDeterministicTriageSummary(alert),
              },
            });
          }
        }
      } catch (alertErr) {
        if (repos.isLive) {
          throw alertErr;
        }
      }
    }

    // Query host-matched authorized alerts when a host was requested without an explicit alert ID
    if (hostName && !alertId) {
      try {
        const alerts = await repos.alertRepo.getAlertsForUser(user);
        const hostAlerts = alerts
          .filter((a) => matchesRequestedHost(a.hostName, hostName, a.evidence?.hostFqdn))
          .slice(0, 3);
        for (const alert of hostAlerts) {
          if (!effectiveTechniqueId) {
            effectiveTechniqueId = validateTechniqueId(alert.mitreTechniqueId);
          }
          const citationId = `ALERT-${alert.id}`;
          if (isValidCitationId(citationId)) {
            records.push({
              citationId,
              sourceTable: 'alerts',
              techniqueId: validateTechniqueId(alert.mitreTechniqueId),
              title: alert.title?.trim() || 'Unavailable',
              confidence: 'high',
              details: {
                severity: alert.severity || 'Unavailable',
                status: alert.status || 'Unavailable',
                targetHost: alert.hostName?.trim() || 'Unavailable',
                technique: validateTechniqueId(alert.mitreTechniqueId) || 'Unavailable',
                provenance: alert.provenance?.trim() || 'Not recorded',
              },
            });
          }
        }
      } catch (hostErr) {
        if (repos.isLive) {
          throw hostErr;
        }
      }
    }

    // LIVE SUPABASE MODE: Queries public.soc_analyst_knowledge using request-scoped client
    if (repos.isLive) {
      const client = repos.supabaseClient;
      if (!client) {
        throw new Error(
          '[CopilotKnowledgeRetriever] Live Supabase repository mode requires a request-scoped Supabase client.'
        );
      }

      const validFilterTechId = validateTechniqueId(effectiveTechniqueId);
      const searchTerms = validFilterTechId ? [] : sanitizePostgrestSearchTerms(query, 3);

      // Fail closed on vague/invalid queries: do NOT return arbitrary first rows of the table
      if (!validFilterTechId && searchTerms.length === 0) {
        return records;
      }

      const fetchLimit = validFilterTechId ? limit : Math.min(limit * 4, 20);
      let dbQuery = client
        .from('soc_analyst_knowledge')
        .select(
          'techniques_id, techniques_name, techniques_tactics, detection_strategy_name, analytic_id, analytic_name, log_source_name, data_components_name'
        )
        .order('techniques_id', { ascending: true })
        .order('analytic_id', { ascending: true, nullsFirst: false })
        .limit(fetchLimit);

      if (validFilterTechId) {
        dbQuery = dbQuery.ilike('techniques_id', `%${validFilterTechId}%`);
      } else {
        const orClauses = searchTerms.flatMap((term) => [
          `techniques_name.ilike.%${term}%`,
          `techniques_tactics.ilike.%${term}%`,
          `detection_strategy_name.ilike.%${term}%`,
          `analytic_name.ilike.%${term}%`,
          `log_source_name.ilike.%${term}%`,
          `data_components_name.ilike.%${term}%`,
        ]);
        dbQuery = dbQuery.or(orClauses.join(','));
      }

      const { data, error } = await dbQuery;
      if (error) {
        throw new Error(`[CopilotKnowledgeRetriever] Live Supabase query error: ${error.message}`);
      }

      if (Array.isArray(data) && data.length > 0) {
        const rankedRows = validFilterTechId
          ? data
          : rankKnowledgeRows(data, searchTerms, (row) => [
              { text: row.techniques_name, weight: 5 },
              { text: row.analytic_name, weight: 4 },
              { text: row.detection_strategy_name, weight: 3 },
              { text: row.log_source_name, weight: 2 },
              { text: row.data_components_name, weight: 2 },
              { text: row.techniques_tactics, weight: 1 },
            ]);

        for (const row of rankedRows) {
          const validRowTech = validateTechniqueId(row.techniques_id);
          if (!validRowTech) {
            continue;
          }

          const hasRawAnalytic =
            typeof row.analytic_id === 'string' && row.analytic_id.trim().length > 0;
          const validAnalyticId = validateCitationSegment(row.analytic_id);
          if (hasRawAnalytic && !validAnalyticId) {
            continue;
          }

          const anaSegment = validAnalyticId
            ? validAnalyticId.toUpperCase().startsWith('ANA-')
              ? validAnalyticId
              : `ANA-${validAnalyticId}`
            : undefined;
          const citationId = anaSegment ? `KNOW-${validRowTech}-${anaSegment}` : `KNOW-${validRowTech}`;
          if (!isValidCitationId(citationId)) {
            continue;
          }

          records.push({
            citationId,
            sourceTable: 'soc_analyst_knowledge',
            techniqueId: validRowTech,
            title: row.techniques_name || `Technique ${validRowTech}`,
            confidence: validFilterTechId ? 'high' : 'medium',
            details: {
              tactic: row.techniques_tactics,
              detectionStrategy: row.detection_strategy_name,
              analytic: row.analytic_name,
              logSource: row.log_source_name,
              dataComponent: row.data_components_name,
            },
          });

          if (records.length >= limit + (alertId ? 1 : 0)) {
            break;
          }
        }
      }
      return records;
    }

    // LOCAL DEMO MODE: Queries Local Repository
    if (effectiveTechniqueId) {
      const tech = await repos.mitreRepo.getTechniqueById(effectiveTechniqueId);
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
    hostName: string | undefined,
    repos: RepositoryBundle,
    limit: number
  ): Promise<RetrievedKnowledgeRecord[]> {
    const records: RetrievedKnowledgeRecord[] = [];
    let effectiveTechniqueId = techniqueId;

    // Query read-only alert if requested, with notes REDACTED
    if (alertId) {
      try {
        const alert = await repos.alertRepo.getAlertByIdForUser(user, alertId);
        if (alert) {
          if (!effectiveTechniqueId) {
            effectiveTechniqueId = validateTechniqueId(alert.mitreTechniqueId);
          }
          const citationId = `ALERT-${alert.id}`;
          if (isValidCitationId(citationId)) {
            const hasEvidence =
              alert.evidence &&
              typeof alert.evidence === 'object' &&
              Object.keys(alert.evidence).length > 0;
            records.push({
              citationId,
              sourceTable: 'alerts',
              techniqueId: validateTechniqueId(alert.mitreTechniqueId),
              title: alert.title?.trim() || 'Unavailable',
              confidence: 'high',
              details: {
                severity: alert.severity || 'Unavailable',
                status: alert.status || 'Unavailable',
                targetHost: alert.hostName?.trim() || 'Unavailable',
                technique: validateTechniqueId(alert.mitreTechniqueId) || 'Unavailable',
                tactic: alert.mitreTacticId?.trim() || 'Unavailable',
                provenance: alert.provenance?.trim() || 'Not recorded',
                analystNotes: '[REDACTED: Private analyst notes restricted to SOC Analyst]',
                evidence: hasEvidence ? JSON.stringify(alert.evidence) : 'Unavailable',
                deterministicTriageRules: evaluateDeterministicTriageSummary(alert),
              },
            });
          }
        }
      } catch (alertErr) {
        if (repos.isLive) {
          throw alertErr;
        }
      }
    }

    // Query host-matched read-only alerts when a host was requested without an explicit alert ID (notes redacted)
    if (hostName && !alertId) {
      try {
        const alerts = await repos.alertRepo.getAlertsForUser(user);
        const hostAlerts = alerts
          .filter((a) => matchesRequestedHost(a.hostName, hostName, a.evidence?.hostFqdn))
          .slice(0, 3);
        for (const alert of hostAlerts) {
          if (!effectiveTechniqueId) {
            effectiveTechniqueId = validateTechniqueId(alert.mitreTechniqueId);
          }
          const citationId = `ALERT-${alert.id}`;
          if (isValidCitationId(citationId)) {
            records.push({
              citationId,
              sourceTable: 'alerts',
              techniqueId: validateTechniqueId(alert.mitreTechniqueId),
              title: alert.title?.trim() || 'Unavailable',
              confidence: 'high',
              details: {
                severity: alert.severity || 'Unavailable',
                status: alert.status || 'Unavailable',
                targetHost: alert.hostName?.trim() || 'Unavailable',
                technique: validateTechniqueId(alert.mitreTechniqueId) || 'Unavailable',
                provenance: alert.provenance?.trim() || 'Not recorded',
                analystNotes: '[REDACTED: Private analyst notes restricted to SOC Analyst]',
              },
            });
          }
        }
      } catch (hostErr) {
        if (repos.isLive) {
          throw hostErr;
        }
      }
    }

    // LIVE SUPABASE MODE: Queries public.security_engineer_knowledge using request-scoped client
    if (repos.isLive) {
      const client = repos.supabaseClient;
      if (!client) {
        throw new Error(
          '[CopilotKnowledgeRetriever] Live Supabase repository mode requires a request-scoped Supabase client.'
        );
      }

      const validFilterTechId = validateTechniqueId(effectiveTechniqueId);
      const searchTerms = validFilterTechId ? [] : sanitizePostgrestSearchTerms(query, 3);

      // Fail closed on vague/invalid queries: do NOT return arbitrary first rows of the table
      if (!validFilterTechId && searchTerms.length === 0) {
        return records;
      }

      const fetchLimit = validFilterTechId ? limit : Math.min(limit * 4, 20);
      let dbQuery = client
        .from('security_engineer_knowledge')
        .select(
          'technique_id, technique_name, technique_tactics, matched_platform_names, mitigation_id, mitigation_name, mitigation_description'
        )
        .order('technique_id', { ascending: true })
        .order('mitigation_id', { ascending: true, nullsFirst: false })
        .limit(fetchLimit);

      if (validFilterTechId) {
        dbQuery = dbQuery.ilike('technique_id', `%${validFilterTechId}%`);
      } else {
        const orClauses = searchTerms.flatMap((term) => [
          `technique_name.ilike.%${term}%`,
          `mitigation_name.ilike.%${term}%`,
          `mitigation_description.ilike.%${term}%`,
          `technique_tactics.ilike.%${term}%`,
          `matched_platform_names.ilike.%${term}%`,
        ]);
        dbQuery = dbQuery.or(orClauses.join(','));
      }

      const { data, error } = await dbQuery;
      if (error) {
        throw new Error(`[CopilotKnowledgeRetriever] Live Supabase query error: ${error.message}`);
      }

      if (Array.isArray(data) && data.length > 0) {
        const rankedRows = validFilterTechId
          ? data
          : rankKnowledgeRows(data, searchTerms, (row) => [
              { text: row.technique_name, weight: 5 },
              { text: row.mitigation_name, weight: 4 },
              { text: row.mitigation_description, weight: 2 },
              { text: row.matched_platform_names, weight: 2 },
              { text: row.technique_tactics, weight: 1 },
            ]);

        for (const row of rankedRows) {
          const validRowTech = validateTechniqueId(row.technique_id);
          if (!validRowTech) {
            continue;
          }

          const hasRawMitId =
            typeof row.mitigation_id === 'string' && row.mitigation_id.trim().length > 0;
          const validMitId = validateCitationSegment(row.mitigation_id);
          if (hasRawMitId && !validMitId) {
            continue;
          }

          const citationId = validMitId ? `KNOW-${validRowTech}-${validMitId}` : `KNOW-${validRowTech}`;
          if (!isValidCitationId(citationId)) {
            continue;
          }

          records.push({
            citationId,
            sourceTable: 'security_engineer_knowledge',
            techniqueId: validRowTech,
            title: row.technique_name || `Technique ${validRowTech}`,
            confidence: validFilterTechId ? 'high' : 'medium',
            details: {
              mitigationId: row.mitigation_id,
              mitigationName: row.mitigation_name,
              mitigationDescription: row.mitigation_description,
              tactics: row.technique_tactics,
              platforms: row.matched_platform_names,
            },
          });

          if (records.length >= limit + (alertId ? 1 : 0)) {
            break;
          }
        }
      }
      return records;
    }

    // LOCAL DEMO MODE: Queries Local Repository
    if (effectiveTechniqueId) {
      const tech = await repos.mitreRepo.getTechniqueById(effectiveTechniqueId);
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
   * - Assigned incident tasks & linked alerts remain strictly scoped by assigned_role and associated_alert_id.
   * - Role-wide IT Operations reference mitigation knowledge is retrieved from public.it_operations_knowledge
   *   and explicitly labeled as general reference guidance rather than an individually assigned task.
   * - Private analyst notes are strictly REDACTED in all modes.
   */
  private static async retrieveItOperationsKnowledge(
    user: UserProfile,
    techniqueId: string | undefined,
    query: string,
    taskId: string | undefined,
    alertId: string | undefined,
    hostName: string | undefined,
    repos: RepositoryBundle,
    limit: number
  ): Promise<RetrievedKnowledgeRecord[]> {
    const records: RetrievedKnowledgeRecord[] = [];

    // Query assigned tasks for user
    const assignedTasks = await repos.auditRepo.getIncidentTasksForUser(user);
    const normalizedTaskId = taskId?.trim().toUpperCase();
    const matchedTask = normalizedTaskId
      ? assignedTasks.find((t) => t.id.trim().toUpperCase() === normalizedTaskId)
      : undefined;

    if (taskId) {
      if (matchedTask) {
        const citationId = `TASK-${matchedTask.id}`;
        if (isValidCitationId(citationId)) {
          records.push({
            citationId,
            sourceTable: 'incident_tasks',
            title: matchedTask.title?.trim() || 'Unavailable',
            confidence: 'high',
            details: {
              status: matchedTask.status || 'Unavailable',
              priority: matchedTask.priority || 'Unavailable',
              targetAsset: matchedTask.targetAsset?.trim() || 'Unavailable',
              suggestedAction: matchedTask.suggestedActionType || 'None',
              associatedAlert: matchedTask.associatedAlertId || 'None',
              completionNotes: matchedTask.completionNotes || 'None',
            },
          });
        }
      } else {
        throw new AccessDeniedError(
          `Access Denied: Task "${taskId}" is not assigned to IT Operations or does not exist.`,
          'incident:read',
          user.role
        );
      }
    }

    const assignedAlertIds = assignedTasks
      .map((t) => t.associatedAlertId?.trim())
      .filter((id): id is string => Boolean(id));
    const normalizedAssignedAlertIds = new Set(assignedAlertIds.map((id) => id.toUpperCase()));

    // Host-scoped IT Operations tasks (strictly within assignedTasks)
    let hostMatchedAlertId: string | undefined;
    if (hostName && !taskId) {
      const hostTasks = assignedTasks
        .filter((t) => matchesRequestedHost(t.targetAsset, hostName))
        .slice(0, 2);
      for (const ht of hostTasks) {
        const citationId = `TASK-${ht.id}`;
        if (isValidCitationId(citationId)) {
          records.push({
            citationId,
            sourceTable: 'incident_tasks',
            title: ht.title?.trim() || 'Unavailable',
            confidence: 'high',
            details: {
              status: ht.status || 'Unavailable',
              priority: ht.priority || 'Unavailable',
              targetAsset: ht.targetAsset?.trim() || 'Unavailable',
              suggestedAction: ht.suggestedActionType || 'None',
              associatedAlert: ht.associatedAlertId || 'None',
            },
          });
        }
        if (!hostMatchedAlertId && ht.associatedAlertId) {
          hostMatchedAlertId = ht.associatedAlertId.trim();
        }
      }
    }

    const effectiveAlertId =
      alertId?.trim() || matchedTask?.associatedAlertId?.trim() || hostMatchedAlertId;
    let effectiveTechniqueId = techniqueId;

    // Query linked alert if requested or associated with the assigned task (notes always redacted)
    if (effectiveAlertId) {
      const normalizedEffectiveAlertId = effectiveAlertId.toUpperCase();
      const isLinkedToAssignedTask = normalizedAssignedAlertIds.has(normalizedEffectiveAlertId);
      if (alertId && !isLinkedToAssignedTask) {
        throw new AccessDeniedError(
          `Access Denied: IT Operations can only query alerts associated with assigned remediation tasks. Alert "${alertId}" is not assigned.`,
          'alert:read_scoped_only',
          user.role
        );
      }

      if (isLinkedToAssignedTask) {
        try {
          const matchedExactAlertId =
            assignedAlertIds.find((id) => id.toUpperCase() === normalizedEffectiveAlertId) ||
            effectiveAlertId;
          const assignedAlertIdsForRepo = Array.from(
            new Set([...assignedAlertIds, ...assignedAlertIds.map((id) => id.toUpperCase())])
          );
          let alert = await repos.alertRepo.getAlertByIdForUser(
            user,
            normalizedEffectiveAlertId,
            assignedAlertIdsForRepo
          );
          if (!alert && matchedExactAlertId !== normalizedEffectiveAlertId) {
            alert = await repos.alertRepo.getAlertByIdForUser(
              user,
              matchedExactAlertId,
              assignedAlertIdsForRepo
            );
          }
          if (alert) {
            if (!effectiveTechniqueId) {
              effectiveTechniqueId = validateTechniqueId(alert.mitreTechniqueId);
            }
            const citationId = `ALERT-${alert.id}`;
            if (isValidCitationId(citationId)) {
              const hasEvidence =
                alert.evidence &&
                typeof alert.evidence === 'object' &&
                Object.keys(alert.evidence).length > 0;
              records.push({
                citationId,
                sourceTable: 'alerts',
                techniqueId: validateTechniqueId(alert.mitreTechniqueId),
                title: alert.title?.trim() || 'Unavailable',
                confidence: 'high',
                details: {
                  severity: alert.severity || 'Unavailable',
                  status: alert.status || 'Unavailable',
                  targetHost: alert.hostName?.trim() || 'Unavailable',
                  technique: validateTechniqueId(alert.mitreTechniqueId) || 'Unavailable',
                  analystNotes: '[REDACTED: Private analyst notes restricted to SOC Analyst]',
                  evidence: hasEvidence ? JSON.stringify(alert.evidence) : 'Unavailable',
                  deterministicTriageRules: evaluateDeterministicTriageSummary(alert),
                },
              });
            }
          }
        } catch (alertErr) {
          if (alertErr instanceof AccessDeniedError || (repos.isLive && alertId)) {
            throw alertErr;
          }
        }
      }
    }

    // LIVE SUPABASE MODE: Queries public.it_operations_knowledge using request-scoped client
    if (repos.isLive) {
      const client = repos.supabaseClient;
      if (!client) {
        throw new Error(
          '[CopilotKnowledgeRetriever] Live Supabase repository mode requires a request-scoped Supabase client.'
        );
      }

      const validFilterTechId = validateTechniqueId(effectiveTechniqueId);
      const searchTerms = validFilterTechId ? [] : sanitizePostgrestSearchTerms(query, 3);

      // Fail closed on vague/invalid queries: do NOT return arbitrary first rows of the table
      if (!validFilterTechId && searchTerms.length === 0) {
        return records;
      }

      const fetchLimit = validFilterTechId ? limit : Math.min(limit * 4, 20);
      let dbQuery = client
        .from('it_operations_knowledge')
        .select(
          'technique_id, technique_name, tactic_name, platform_name, mitigation_id, mitigation_name, mitigation_description'
        )
        .order('technique_id', { ascending: true })
        .order('mitigation_id', { ascending: true, nullsFirst: false })
        .limit(fetchLimit);

      if (validFilterTechId) {
        dbQuery = dbQuery.ilike('technique_id', `%${validFilterTechId}%`);
      } else {
        const orClauses = searchTerms.flatMap((term) => [
          `technique_name.ilike.%${term}%`,
          `platform_name.ilike.%${term}%`,
          `mitigation_name.ilike.%${term}%`,
          `mitigation_description.ilike.%${term}%`,
          `tactic_name.ilike.%${term}%`,
        ]);
        dbQuery = dbQuery.or(orClauses.join(','));
      }

      const { data, error } = await dbQuery;
      if (error) {
        throw new Error(`[CopilotKnowledgeRetriever] Live Supabase query error: ${error.message}`);
      }

      if (Array.isArray(data) && data.length > 0) {
        const rankedRows = validFilterTechId
          ? data
          : rankKnowledgeRows(data, searchTerms, (row) => [
              { text: row.technique_name, weight: 5 },
              { text: row.mitigation_name, weight: 4 },
              { text: row.mitigation_description, weight: 2 },
              { text: row.platform_name, weight: 2 },
              { text: row.tactic_name, weight: 1 },
            ]);

        for (const row of rankedRows) {
          const validRowTech = validateTechniqueId(row.technique_id);
          if (!validRowTech) {
            continue;
          }

          const hasRawMitId =
            typeof row.mitigation_id === 'string' && row.mitigation_id.trim().length > 0;
          const validMitId = validateCitationSegment(row.mitigation_id);
          if (hasRawMitId && !validMitId) {
            continue;
          }

          const citationId = validMitId ? `KNOW-${validRowTech}-${validMitId}` : `KNOW-${validRowTech}`;
          if (!isValidCitationId(citationId)) {
            continue;
          }

          records.push({
            citationId,
            sourceTable: 'it_operations_knowledge',
            techniqueId: validRowTech,
            title: row.technique_name || `Technique ${validRowTech}`,
            confidence: validFilterTechId ? 'high' : 'medium',
            details: {
              scope:
                'Role-wide IT Operations mitigation reference guidance (distinct from individually assigned incident tasks)',
              mitigationId: row.mitigation_id,
              mitigationName: row.mitigation_name,
              mitigationDescription: row.mitigation_description,
              platform: row.platform_name,
              tactic: row.tactic_name,
            },
          });

          if (records.length >= limit + (taskId ? 1 : 0) + (effectiveAlertId ? 1 : 0)) {
            break;
          }
        }
      }
      return records;
    }

    // LOCAL DEMO MODE: Queries Local Repository
    if (effectiveTechniqueId) {
      const tech = await repos.mitreRepo.getTechniqueById(effectiveTechniqueId);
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
            scope:
              'Role-wide IT Operations mitigation reference guidance (distinct from individually assigned incident tasks)',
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

    return governanceLogs
      .map((log) => ({
        citationId: `AUDIT-${log.id}`,
        sourceTable: 'audit_logs' as const,
        title: `Governance Event: ${log.actionType}`,
        confidence: 'high' as const,
        details: {
          timestamp: log.timestamp,
          targetResource: maskEmailAddresses(log.targetResource || ''),
          actor: maskEmailAddresses(log.actorName || ''),
          justification: maskEmailAddresses(log.justification || ''),
          systemNote: maskEmailAddresses(log.systemNote || ''),
        },
      }))
      .filter((r) => isValidCitationId(r.citationId));
  }

  /**
   * Formats retrieved knowledge records into structured XML blocks for prompt inclusion.
   * Validates citation/technique IDs and sanitizes every field name and value to prevent prompt boundary breaking.
   */
  public static formatRetrievedKnowledgeForPrompt(records: RetrievedKnowledgeRecord[]): string {
    const validRecords = (records || []).filter((r) => isValidCitationId(r?.citationId));
    if (validRecords.length === 0) {
      return 'No matching knowledge base records or telemetry found for this query in the authorized knowledge base.';
    }

    return validRecords
      .map((r, index) => {
        const validTech = validateTechniqueId(r.techniqueId);
        const detailsLines = Object.entries(r.details || {})
          .map(
            ([key, val]) =>
              `  ${sanitizeUntrustedContent(key)}: ${sanitizeUntrustedContent(String(val ?? 'Unavailable'))}`
          )
          .join('\n');

        const isLiveOperational =
          r.sourceTable === 'alerts' ||
          r.sourceTable === 'incident_tasks' ||
          r.sourceTable === 'audit_logs';
        const evidenceCategory = isLiveOperational
          ? 'LIVE OPERATIONAL EVIDENCE'
          : 'KNOWLEDGE BASE (RAG) EVIDENCE';

        return [
          `[Record ${index + 1}] Citation ID: [${sanitizeUntrustedContent(r.citationId)}]`,
          `Evidence Category: ${evidenceCategory}`,
          `Source Table: ${sanitizeUntrustedContent(r.sourceTable)}`,
          `Title: ${sanitizeUntrustedContent(r.title)}`,
          validTech ? `Technique ID: ${validTech}` : null,
          `Details:\n${detailsLines}`,
        ]
          .filter(Boolean)
          .join('\n');
      })
      .join('\n\n---\n\n');
  }
}
