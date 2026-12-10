import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Clock,
  Info,
  RefreshCw,
  Shield,
  ShieldCheck,
  Server,
  Activity,
} from 'lucide-react';
import { UserProfile } from '../../types/auth';
import { fetchReferenceDatasetsSummary } from '../../services/superAdminAggregateService';
import {
  AggregateDonutChart,
  AggregateTopBarChart,
  IntelligenceKpiCard,
  IntelligenceLoadingSkeleton,
} from './IntelligenceCharts';
import {
  IntelligenceLoadController,
  IntelligenceLoadState,
  areAllReferenceDatasetsEmpty,
  buildMitigationBucketSegments,
  buildMitigationCoverageSegments,
  buildTopDetectionStrategyItems,
  buildTopMitigationItems,
  createIntelligenceLoadController,
  formatCount,
  formatCoveragePct,
  formatSummaryTimestamp,
} from './platformIntelligenceUtils';

interface PlatformIntelligenceDashboardProps {
  currentUser: UserProfile;
}

export const PlatformIntelligenceDashboard: React.FC<
  PlatformIntelligenceDashboardProps
> = ({ currentUser }) => {
  const [loadState, setLoadState] = useState<IntelligenceLoadState>({
    summary: null,
    isLoading: true,
    errorMessage: null,
    isStaleSnapshot: false,
  });

  const { summary, isLoading, errorMessage, isStaleSnapshot } = loadState;

  const controllerRef = useRef<IntelligenceLoadController | null>(null);
  if (!controllerRef.current) {
    controllerRef.current = createIntelligenceLoadController(
      (user) => fetchReferenceDatasetsSummary(user),
      (nextState) => setLoadState(nextState)
    );
  }

  useEffect(() => {
    const controller = controllerRef.current;
    if (!controller) return;
    controller.mount();
    void controller.load(currentUser);
    return () => {
      controller.unmount();
    };
  }, [currentUser]);

  const handleRefresh = useCallback(() => {
    void controllerRef.current?.load(currentUser);
  }, [currentUser]);

  const timestampMeta = useMemo(
    () => (summary ? formatSummaryTimestamp(summary.summary_generated_at) : null),
    [summary]
  );

  const isCompletelyEmpty = useMemo(
    () => (summary ? areAllReferenceDatasetsEmpty(summary) : false),
    [summary]
  );

  const scrollToSection = (sectionId: string) => {
    if (typeof document === 'undefined') return;
    document.getElementById(sectionId)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div className="space-y-8">
      {/* Header & Metadata Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl sm:text-2xl font-bold text-slate-900 dark:text-slate-100 font-heading tracking-tight">
              Platform Intelligence
            </h1>
            <span className="px-2 py-0.5 text-[11px] font-mono font-semibold bg-purple-50 text-purple-700 dark:bg-purple-950/70 dark:text-purple-300 border border-purple-200 dark:border-purple-800 rounded">
              Super Admin Aggregate Summary
            </span>
            {isStaleSnapshot && !isLoading && (
              <span className="px-2 py-0.5 text-[11px] font-mono font-semibold bg-amber-50 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300 border border-amber-300 dark:border-amber-800 rounded">
                Stale Snapshot · Refresh Failed
              </span>
            )}
          </div>
          <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400">
            Cross-dataset operational intelligence aggregated across SOC Analyst, Security Engineer, and IT Operations reference datasets.
          </p>
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 pt-0.5 text-xs font-mono text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5" title={timestampMeta?.utcTitle}>
              <Clock
                className={`w-3.5 h-3.5 shrink-0 ${
                  isStaleSnapshot && !isLoading
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-cyan-600 dark:text-cyan-400'
                }`}
                aria-hidden="true"
              />
              <span>
                {isStaleSnapshot && !isLoading ? 'Last Successful Snapshot:' : 'Generated:'}{' '}
                <strong className="text-slate-800 dark:text-slate-200 font-semibold">
                  {timestampMeta ? timestampMeta.display : isLoading ? 'Loading…' : 'Unavailable'}
                </strong>
              </span>
            </span>
            <span aria-hidden="true">·</span>
            <nav aria-label="Dataset sections" className="inline-flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => scrollToSection('intel-soc-analyst')}
                className="hover:text-indigo-600 dark:hover:text-cyan-400 transition-colors cursor-pointer"
              >
                SOC Analyst
              </button>
              <span aria-hidden="true">/</span>
              <button
                type="button"
                onClick={() => scrollToSection('intel-security-engineer')}
                className="hover:text-indigo-600 dark:hover:text-cyan-400 transition-colors cursor-pointer"
              >
                Security Engineer
              </button>
              <span aria-hidden="true">/</span>
              <button
                type="button"
                onClick={() => scrollToSection('intel-it-operations')}
                className="hover:text-indigo-600 dark:hover:text-cyan-400 transition-colors cursor-pointer"
              >
                IT Operations
              </button>
            </nav>
          </div>
        </div>

        <div className="flex items-center gap-2.5 shrink-0 self-start lg:self-center">
          <button
            type="button"
            onClick={handleRefresh}
            disabled={isLoading}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed transition cursor-pointer shadow-xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{isLoading ? 'Refreshing…' : 'Refresh Summary'}</span>
          </button>
        </div>
      </div>

      {/* Initial Loading State */}
      {isLoading && !summary && <IntelligenceLoadingSkeleton />}

      {/* Error State (Safe Message + Retry) */}
      {errorMessage && !isLoading && (
        <div
          role="alert"
          className="bg-white dark:bg-slate-900 border border-rose-200 dark:border-rose-900/70 rounded-xl p-6 shadow-xs flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        >
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg bg-rose-50 dark:bg-rose-950/60 text-rose-600 dark:text-rose-400 shrink-0">
              <AlertTriangle className="w-5 h-5" aria-hidden="true" />
            </div>
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 font-heading">
                {isStaleSnapshot
                  ? 'Refresh Failed — Displaying Previously Loaded Snapshot'
                  : 'Unable to Retrieve Platform Intelligence'}
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">{errorMessage}</p>
              {isStaleSnapshot && timestampMeta && (
                <p className="text-[11px] font-mono text-amber-700 dark:text-amber-300">
                  The sections below retain previously loaded metrics from {timestampMeta.display} and do not reflect a successful refresh.
                </p>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={handleRefresh}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-rose-600 hover:bg-rose-700 text-white transition cursor-pointer shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{isStaleSnapshot ? 'Retry Refresh' : 'Retry'}</span>
          </button>
        </div>
      )}

      {/* Loaded Summary Sections */}
      {summary && (
        <div
          className={
            isStaleSnapshot && !isLoading
              ? 'space-y-10 rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/20 dark:bg-amber-950/10 p-4 sm:p-5 opacity-90'
              : 'space-y-10'
          }
          aria-label={isStaleSnapshot && !isLoading ? 'Previously loaded stale intelligence snapshot' : undefined}
        >
          {/* Empty Dataset Banner (when all 3 tables have 0 rows) */}
          {isCompletelyEmpty && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 flex items-start gap-3 shadow-xs">
              <Info className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-0.5">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Reference Datasets Currently Empty
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  The aggregated RPC summary succeeded, and all three reference datasets currently report 0 ingested rows. Zeroed metrics and empty chart states below reflect the live database state.
                </p>
              </div>
            </div>
          )}

          {/* ================================================================= */}
          {/* SECTION A: SOC ANALYST INTELLIGENCE                               */}
          {/* ================================================================= */}
          <section id="intel-soc-analyst" className="space-y-4 scroll-mt-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 border border-indigo-200 dark:border-indigo-800/70 text-indigo-600 dark:text-indigo-400">
                  <Activity className="w-4 h-4" />
                </div>
                <div>
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 font-heading">
                    A. SOC Analyst Intelligence
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Detection strategy, analytic rule, log source, and telemetry component coverage across ATT&amp;CK tactics and platforms.
                  </p>
                </div>
              </div>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Dataset: soc_analyst
              </span>
            </div>

            {/* 6 KPI Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3.5">
              <IntelligenceKpiCard
                label="Total Rows"
                value={formatCount(summary.soc_analyst.total_rows)}
                subtitle="Catalog records"
                tone="slate"
              />
              <IntelligenceKpiCard
                label="Distinct Techniques"
                value={formatCount(summary.soc_analyst.distinct_techniques)}
                subtitle="ATT&CK technique IDs"
                tone="indigo"
              />
              <IntelligenceKpiCard
                label="Detection Strategies"
                value={formatCount(summary.soc_analyst.distinct_detection_strategies)}
                subtitle="Distinct strategy IDs"
                tone="purple"
              />
              <IntelligenceKpiCard
                label="Distinct Analytics"
                value={formatCount(summary.soc_analyst.distinct_analytics)}
                subtitle="Detection analytics"
                tone="cyan"
              />
              <IntelligenceKpiCard
                label="Data Components"
                value={formatCount(summary.soc_analyst.distinct_data_components)}
                subtitle="Telemetry components"
                tone="emerald"
              />
              <IntelligenceKpiCard
                label="Log Sources"
                value={formatCount(summary.soc_analyst.distinct_log_sources)}
                subtitle="Distinct event sources"
                tone="amber"
              />
            </div>

            {/* 4 Top-5 Visualizations */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <AggregateTopBarChart
                title="Top 5 Techniques by Tactic"
                subtitle="Enterprise tactics ranked by distinct SOC Analyst technique coverage."
                items={summary.soc_analyst.top_5_techniques_by_tactic.slice(0, 5).map((item) => ({
                  id: item.tactic,
                  primaryLabel: item.tactic,
                  count: item.techniques,
                }))}
                metricLabel="techniques"
                tone="indigo"
              />

              <AggregateTopBarChart
                title="Top 5 Analytics by Log Source"
                subtitle="Telemetry log sources ranked by distinct mapped detection analytics."
                items={summary.soc_analyst.top_5_analytics_by_log_source
                  .slice(0, 5)
                  .map((item) => ({
                    id: item.log_source,
                    primaryLabel: item.log_source,
                    count: item.analytics,
                  }))}
                metricLabel="analytics"
                tone="cyan"
              />

              <AggregateTopBarChart
                title="Top 5 Techniques by Platform"
                subtitle="Target computing platforms ranked by distinct mapped techniques."
                items={summary.soc_analyst.top_5_techniques_by_platform
                  .slice(0, 5)
                  .map((item) => ({
                    id: item.platform,
                    primaryLabel: item.platform,
                    count: item.techniques,
                  }))}
                metricLabel="techniques"
                tone="emerald"
              />

              <AggregateTopBarChart
                title="Top 5 Detection Strategies by Techniques"
                subtitle="Detection strategies ranked by distinct covered ATT&CK techniques."
                items={buildTopDetectionStrategyItems(
                  summary.soc_analyst.top_5_detection_strategies_by_techniques
                )}
                metricLabel="techniques"
                tone="purple"
              />
            </div>
          </section>

          {/* ================================================================= */}
          {/* SECTION B: SECURITY ENGINEER INTELLIGENCE                         */}
          {/* ================================================================= */}
          <section
            id="intel-security-engineer"
            className="space-y-4 pt-6 border-t border-slate-200 dark:border-slate-800 scroll-mt-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800/70 text-emerald-600 dark:text-emerald-400">
                  <ShieldCheck className="w-4 h-4" />
                </div>
                <div>
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 font-heading">
                    B. Security Engineer Intelligence
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Defensive mitigation coverage posture, mapping density buckets, and tactic/platform distributions.
                  </p>
                </div>
              </div>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Dataset: security_engineer
              </span>
            </div>

            {/* 8 KPI Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
              <IntelligenceKpiCard
                label="Total Rows"
                value={formatCount(summary.security_engineer.total_rows)}
                subtitle="Catalog records"
                tone="slate"
              />
              <IntelligenceKpiCard
                label="Distinct Techniques"
                value={formatCount(summary.security_engineer.distinct_techniques)}
                subtitle="ATT&CK technique IDs"
                tone="indigo"
              />
              <IntelligenceKpiCard
                label="Distinct Mitigations"
                value={formatCount(summary.security_engineer.distinct_mitigations)}
                subtitle="Defensive controls"
                tone="cyan"
              />
              <IntelligenceKpiCard
                label="Distinct Tactics"
                value={formatCount(summary.security_engineer.distinct_tactics)}
                subtitle="Attack lifecycle stages"
                tone="purple"
              />
              <IntelligenceKpiCard
                label="Distinct Platforms"
                value={formatCount(summary.security_engineer.distinct_platforms)}
                subtitle="Covered environments"
                tone="slate"
              />
              <IntelligenceKpiCard
                label="Mitigated Techniques"
                value={formatCount(summary.security_engineer.mitigated_techniques_count)}
                subtitle="With ≥ 1 mitigation"
                tone="emerald"
              />
              <IntelligenceKpiCard
                label="Unmitigated Techniques"
                value={formatCount(summary.security_engineer.unmitigated_techniques_count)}
                subtitle="With 0 mitigations"
                tone="amber"
              />
              <IntelligenceKpiCard
                label="Mitigation Coverage"
                value={formatCoveragePct(summary.security_engineer.mitigation_coverage_pct)}
                subtitle="Share of distinct techniques"
                tone="emerald"
              />
            </div>

            {/* 2 Donut Charts */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <AggregateDonutChart
                title="Mitigation Coverage Ratio"
                subtitle="Distinct techniques with at least one mapped defensive mitigation vs unmitigated techniques."
                segments={buildMitigationCoverageSegments(
                  summary.security_engineer.mitigated_techniques_count,
                  summary.security_engineer.unmitigated_techniques_count
                )}
                centerValue={formatCoveragePct(
                  summary.security_engineer.mitigation_coverage_pct
                )}
                centerLabel="Coverage"
              />

              <AggregateDonutChart
                title="Mitigation Mapping Distribution"
                subtitle="Distribution of distinct techniques grouped by mapped mitigation count."
                segments={buildMitigationBucketSegments(
                  summary.security_engineer.mitigation_mapping_buckets
                )}
                centerValue={formatCount(summary.security_engineer.distinct_techniques)}
                centerLabel="Techniques"
              />
            </div>

            {/* 3 Top-5 Visualizations */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <AggregateTopBarChart
                title="Top 5 Mitigations by Techniques"
                subtitle="Preventative controls ranked by distinct mitigated techniques."
                items={buildTopMitigationItems(
                  summary.security_engineer.top_5_mitigations_by_techniques
                )}
                metricLabel="techniques"
                tone="emerald"
              />

              <AggregateTopBarChart
                title="Top 5 Techniques by Tactic"
                subtitle="Enterprise tactics ranked by distinct technique coverage."
                items={summary.security_engineer.top_5_techniques_by_tactic
                  .slice(0, 5)
                  .map((item) => ({
                    id: item.tactic,
                    primaryLabel: item.tactic,
                    count: item.techniques,
                  }))}
                metricLabel="techniques"
                tone="indigo"
              />

              <AggregateTopBarChart
                title="Top 5 Techniques by Platform"
                subtitle="Computing platforms ranked by distinct technique coverage."
                items={summary.security_engineer.top_5_techniques_by_platform
                  .slice(0, 5)
                  .map((item) => ({
                    id: item.platform,
                    primaryLabel: item.platform,
                    count: item.techniques,
                  }))}
                metricLabel="techniques"
                tone="cyan"
              />
            </div>
          </section>

          {/* ================================================================= */}
          {/* SECTION C: IT OPERATIONS INTELLIGENCE                             */}
          {/* ================================================================= */}
          <section
            id="intel-it-operations"
            className="space-y-4 pt-6 border-t border-slate-200 dark:border-slate-800 scroll-mt-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-lg bg-amber-50 dark:bg-amber-950/60 border border-amber-200 dark:border-amber-800/70 text-amber-600 dark:text-amber-400">
                  <Server className="w-4 h-4" />
                </div>
                <div>
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 font-heading">
                    C. IT Operations Intelligence
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Platform applicability, tactic footprint, and mitigation control distribution across operational systems.
                  </p>
                </div>
              </div>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Dataset: it_operations
              </span>
            </div>

            {/* 5 KPI Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5">
              <IntelligenceKpiCard
                label="Total Rows"
                value={formatCount(summary.it_operations.total_rows)}
                subtitle="Catalog records"
                tone="slate"
              />
              <IntelligenceKpiCard
                label="Distinct Techniques"
                value={formatCount(summary.it_operations.distinct_techniques)}
                subtitle="ATT&CK technique IDs"
                tone="indigo"
              />
              <IntelligenceKpiCard
                label="Distinct Tactics"
                value={formatCount(summary.it_operations.distinct_tactics)}
                subtitle="Enterprise tactics"
                tone="purple"
              />
              <IntelligenceKpiCard
                label="Distinct Mitigations"
                value={formatCount(summary.it_operations.distinct_mitigations)}
                subtitle="Operational controls"
                tone="emerald"
              />
              <IntelligenceKpiCard
                label="Distinct Platforms"
                value={formatCount(summary.it_operations.distinct_platforms)}
                subtitle="Target host platforms"
                tone="amber"
              />
            </div>

            {/* 4 Visualizations: 1 Donut + 3 Top-5 Bar Charts */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <AggregateDonutChart
                title="Mitigation Mapping Distribution"
                subtitle="Distribution of distinct techniques grouped by mapped operational mitigation count."
                segments={buildMitigationBucketSegments(
                  summary.it_operations.mitigation_mapping_buckets
                )}
                centerValue={formatCount(summary.it_operations.distinct_techniques)}
                centerLabel="Techniques"
              />

              <AggregateTopBarChart
                title="Top 5 Platforms by Techniques"
                subtitle="Target platforms ranked by distinct applicable ATT&CK techniques."
                items={summary.it_operations.top_5_platforms_by_techniques
                  .slice(0, 5)
                  .map((item) => ({
                    id: item.platform,
                    primaryLabel: item.platform,
                    count: item.techniques,
                  }))}
                metricLabel="techniques"
                tone="amber"
              />

              <AggregateTopBarChart
                title="Top 5 Tactics by Techniques"
                subtitle="Enterprise tactics ranked by distinct technique count."
                items={summary.it_operations.top_5_tactics_by_techniques
                  .slice(0, 5)
                  .map((item) => ({
                    id: item.tactic,
                    primaryLabel: item.tactic,
                    count: item.techniques,
                  }))}
                metricLabel="techniques"
                tone="indigo"
              />

              <AggregateTopBarChart
                title="Top 5 Mitigations by Techniques"
                subtitle="Operational mitigations ranked by distinct covered techniques."
                items={buildTopMitigationItems(
                  summary.it_operations.top_5_mitigations_by_techniques
                )}
                metricLabel="techniques"
                tone="emerald"
              />
            </div>
          </section>

          {/* Footnote */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
            <Shield className="w-3.5 h-3.5 text-purple-600 dark:text-purple-400 shrink-0" />
            <span>
              Metrics are computed server-side via the authorized Super Admin reference datasets summary service without direct table queries or private alert exposure.
            </span>
          </div>
        </div>
      )}
    </div>
  );
};
