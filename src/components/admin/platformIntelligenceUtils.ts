import { AccessDeniedError, UserProfile } from '../../types/auth';
import {
  MitigationMappingBuckets,
  ReferenceDatasetsSummaryResponse,
  Top5DetectionStrategyByTechniques,
  Top5MitigationByTechniques,
} from '../../types/superAdminAggregate';
import { SAFE_RPC_ERROR_MESSAGE } from '../../services/superAdminAggregateService';

export interface TopRankedBarItem {
  id: string;
  primaryLabel: string;
  secondaryId?: string;
  count: number;
}

export interface DonutSegment {
  id: string;
  label: string;
  count: number;
  pct: number;
  color: string;
}

export interface IntelligenceLoadState {
  summary: ReferenceDatasetsSummaryResponse | null;
  isLoading: boolean;
  errorMessage: string | null;
  isStaleSnapshot: boolean;
}

export interface IntelligenceLoadController {
  mount: () => void;
  unmount: () => void;
  load: (user: UserProfile) => Promise<void>;
  getState: () => IntelligenceLoadState;
}

/**
 * Formats integer counts consistently using US locale grouping.
 */
export function formatCount(value: number): string {
  if (!Number.isFinite(value)) return '0';
  return Math.max(0, Math.round(value)).toLocaleString('en-US');
}

/**
 * Formats mitigation coverage percentage cleanly without floating-point noise.
 * Preserves visibility of small positive non-zero values (<0.05%) as `<0.1%` rather than `0%`.
 */
export function formatCoveragePct(value: number): string {
  if (!Number.isFinite(value)) return '0%';
  const clamped = Math.min(100, Math.max(0, value));
  if (clamped === 0) return '0%';
  if (Number.isInteger(clamped)) return `${clamped}%`;
  const rounded = Number(clamped.toFixed(1));
  if (rounded === 0) return '<0.1%';
  return `${rounded}%`;
}

/**
 * Formats the authoritative RPC `summary_generated_at` timestamp for display.
 * Returns both a concise UTC readout and the raw ISO value for tooltip inspection.
 */
export function formatSummaryTimestamp(isoTimestamp: string): {
  display: string;
  utcTitle: string;
} {
  const trimmed = typeof isoTimestamp === 'string' ? isoTimestamp.trim() : '';
  if (!trimmed) {
    return {
      display: 'Unavailable',
      utcTitle: 'Unavailable',
    };
  }

  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    return {
      display: trimmed,
      utcTitle: trimmed,
    };
  }

  const formattedUtc = new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  }).format(parsed);

  return {
    display: `${formattedUtc} UTC`,
    utcTitle: parsed.toISOString(),
  };
}

/**
 * Normalizes Top-5 detection strategy entries with null-safe label fallback.
 * If `detection_strategy_name` is null or blank, displays `detection_strategy_attack_id` directly.
 */
export function buildTopDetectionStrategyItems(
  items: Top5DetectionStrategyByTechniques[]
): TopRankedBarItem[] {
  return items.slice(0, 5).map((item) => {
    const trimmedName =
      typeof item.detection_strategy_name === 'string'
        ? item.detection_strategy_name.trim()
        : '';
    const hasDistinctName =
      trimmedName.length > 0 && trimmedName !== item.detection_strategy_attack_id;

    return {
      id: item.detection_strategy_attack_id,
      primaryLabel: hasDistinctName ? trimmedName : item.detection_strategy_attack_id,
      secondaryId: hasDistinctName ? item.detection_strategy_attack_id : undefined,
      count: Number.isFinite(item.techniques) ? Math.max(0, item.techniques) : 0,
    };
  });
}

/**
 * Normalizes Top-5 mitigation entries with null-safe label fallback.
 * If `mitigation_name` is null or blank, displays `mitigation_id` directly.
 */
export function buildTopMitigationItems(
  items: Top5MitigationByTechniques[]
): TopRankedBarItem[] {
  return items.slice(0, 5).map((item) => {
    const trimmedName =
      typeof item.mitigation_name === 'string' ? item.mitigation_name.trim() : '';
    const hasDistinctName = trimmedName.length > 0 && trimmedName !== item.mitigation_id;

    return {
      id: item.mitigation_id,
      primaryLabel: hasDistinctName ? trimmedName : item.mitigation_id,
      secondaryId: hasDistinctName ? item.mitigation_id : undefined,
      count: Number.isFinite(item.techniques) ? Math.max(0, item.techniques) : 0,
    };
  });
}

function toNonNegativeFinite(value: number): number {
  return Number.isFinite(value) ? Math.max(0, value) : 0;
}

/**
 * Builds Security Engineer mitigation coverage donut segments directly from RPC fields.
 */
export function buildMitigationCoverageSegments(
  mitigatedCount: number,
  unmitigatedCount: number
): DonutSegment[] {
  const safeMitigated = toNonNegativeFinite(mitigatedCount);
  const safeUnmitigated = toNonNegativeFinite(unmitigatedCount);
  const total = safeMitigated + safeUnmitigated;

  return [
    {
      id: 'mitigated',
      label: 'Mitigated Techniques',
      count: safeMitigated,
      pct: total > 0 ? (safeMitigated / total) * 100 : 0,
      color: '#10b981', // Emerald 500
    },
    {
      id: 'unmitigated',
      label: 'Unmitigated Techniques',
      count: safeUnmitigated,
      pct: total > 0 ? (safeUnmitigated / total) * 100 : 0,
      color: '#f59e0b', // Amber 500
    },
  ];
}

/**
 * Builds 4-bucket mitigation mapping distribution donut segments from `mitigation_mapping_buckets`.
 */
export function buildMitigationBucketSegments(
  buckets: MitigationMappingBuckets
): DonutSegment[] {
  const zero = toNonNegativeFinite(buckets.zero_mitigations);
  const one = toNonNegativeFinite(buckets.one_mitigation);
  const two = toNonNegativeFinite(buckets.two_mitigations);
  const threePlus = toNonNegativeFinite(buckets.three_plus_mitigations);
  const total = zero + one + two + threePlus;

  const pctFor = (n: number) => (total > 0 ? (n / total) * 100 : 0);

  return [
    {
      id: 'zero_mitigations',
      label: '0 Mitigations',
      count: zero,
      pct: pctFor(zero),
      color: '#94a3b8', // Slate 400
    },
    {
      id: 'one_mitigation',
      label: '1 Mitigation',
      count: one,
      pct: pctFor(one),
      color: '#06b6d4', // Cyan 500
    },
    {
      id: 'two_mitigations',
      label: '2 Mitigations',
      count: two,
      pct: pctFor(two),
      color: '#6366f1', // Indigo 500
    },
    {
      id: 'three_plus_mitigations',
      label: '3+ Mitigations',
      count: threePlus,
      pct: pctFor(threePlus),
      color: '#10b981', // Emerald 500
    },
  ];
}

/**
 * Checks whether all three reference datasets currently hold zero rows.
 */
export function areAllReferenceDatasetsEmpty(
  summary: ReferenceDatasetsSummaryResponse
): boolean {
  return (
    summary.soc_analyst.total_rows === 0 &&
    summary.security_engineer.total_rows === 0 &&
    summary.it_operations.total_rows === 0
  );
}

/**
 * Maps caught errors to a clean, non-sensitive UI message without exposing SQL,
 * table identifiers, or internal validation stack traces.
 */
export function toSafeIntelligenceErrorMessage(err: unknown): string {
  if (err instanceof AccessDeniedError) {
    return 'Access denied: Platform Intelligence is restricted to approved Super Administrators.';
  }
  return SAFE_RPC_ERROR_MESSAGE;
}

function getCallerIdentityKey(user: UserProfile): string {
  return `${user.id}:${user.role}:${user.accountStatus ?? 'pending'}`;
}

/**
 * Creates a concurrency-safe coordinator for loading reference datasets summary.
 * - Deduplicates concurrent calls for the identical caller identity.
 * - Allows a changed `currentUser` identity/role/status to supersede an in-flight call.
 * - Ignores stale responses and suppresses state updates after unmount.
 * - Preserves prior data marked `isStaleSnapshot: true` on transient refresh failure,
 *   while clearing cached data on `AccessDeniedError` or caller identity change.
 */
export function createIntelligenceLoadController(
  fetcher: (user: UserProfile) => Promise<ReferenceDatasetsSummaryResponse>,
  onStateChange: (state: IntelligenceLoadState) => void
): IntelligenceLoadController {
  let state: IntelligenceLoadState = {
    summary: null,
    isLoading: true,
    errorMessage: null,
    isStaleSnapshot: false,
  };

  let mounted = true;
  let inFlight = false;
  let inFlightUserKey: string | null = null;
  let lastCallerKey: string | null = null;
  let requestSeq = 0;

  const emit = (next: Partial<IntelligenceLoadState>) => {
    state = { ...state, ...next };
    if (mounted) {
      onStateChange(state);
    }
  };

  return {
    mount: () => {
      mounted = true;
    },
    unmount: () => {
      mounted = false;
    },
    getState: () => state,
    load: async (user: UserProfile) => {
      const callerKey = getCallerIdentityKey(user);

      // Deduplicate simultaneous calls for the same caller identity,
      // while never dropping requests when caller identity/role/status changed.
      if (inFlight && inFlightUserKey === callerKey) {
        return;
      }

      const callerChanged = lastCallerKey !== null && lastCallerKey !== callerKey;
      lastCallerKey = callerKey;
      inFlight = true;
      inFlightUserKey = callerKey;
      const currentSeq = ++requestSeq;

      emit({
        isLoading: true,
        errorMessage: null,
        ...(callerChanged ? { summary: null, isStaleSnapshot: false } : {}),
      });

      try {
        const result = await fetcher(user);
        if (mounted && currentSeq === requestSeq) {
          emit({
            summary: result,
            errorMessage: null,
            isStaleSnapshot: false,
          });
        }
      } catch (err: unknown) {
        if (mounted && currentSeq === requestSeq) {
          const safeMessage = toSafeIntelligenceErrorMessage(err);
          if (err instanceof AccessDeniedError) {
            emit({
              summary: null,
              errorMessage: safeMessage,
              isStaleSnapshot: false,
            });
          } else {
            emit({
              errorMessage: safeMessage,
              isStaleSnapshot: state.summary !== null,
            });
          }
        }
      } finally {
        if (currentSeq === requestSeq) {
          inFlight = false;
          inFlightUserKey = null;
          if (mounted) {
            emit({ isLoading: false });
          }
        }
      }
    },
  };
}
