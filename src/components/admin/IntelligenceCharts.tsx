import React, { useState } from 'react';
import { BarChart3, PieChart } from 'lucide-react';
import {
  DonutSegment,
  TopRankedBarItem,
  formatCount,
  formatCoveragePct,
} from './platformIntelligenceUtils';

export type AccentTone = 'slate' | 'indigo' | 'cyan' | 'emerald' | 'amber' | 'purple';

const KPI_VALUE_CLASSES: Record<AccentTone, string> = {
  slate: 'text-slate-900 dark:text-slate-100',
  indigo: 'text-indigo-600 dark:text-indigo-400',
  cyan: 'text-cyan-600 dark:text-cyan-400',
  emerald: 'text-emerald-600 dark:text-emerald-400',
  amber: 'text-amber-600 dark:text-amber-400',
  purple: 'text-purple-600 dark:text-purple-400',
};

const BAR_FILL_CLASSES: Record<AccentTone, string> = {
  slate: 'bg-slate-600 dark:bg-slate-400',
  indigo: 'bg-indigo-600 dark:bg-indigo-400',
  cyan: 'bg-cyan-600 dark:bg-cyan-400',
  emerald: 'bg-emerald-600 dark:bg-emerald-400',
  amber: 'bg-amber-500 dark:bg-amber-400',
  purple: 'bg-purple-600 dark:bg-purple-400',
};

interface IntelligenceKpiCardProps {
  label: string;
  value: string;
  subtitle?: string;
  tone?: AccentTone;
}

export const IntelligenceKpiCard: React.FC<IntelligenceKpiCardProps> = ({
  label,
  value,
  subtitle,
  tone = 'slate',
}) => (
  <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-xs">
    <div className="text-xs font-medium text-slate-500 dark:text-slate-400 leading-snug">
      {label}
    </div>
    <div
      className={`mt-1.5 text-2xl font-bold font-mono tabular-nums tracking-tight ${KPI_VALUE_CLASSES[tone]}`}
    >
      {value}
    </div>
    {subtitle && (
      <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 truncate">
        {subtitle}
      </div>
    )}
  </div>
);

interface AggregateDonutChartProps {
  title: string;
  subtitle: string;
  segments: DonutSegment[];
  centerValue: string;
  centerLabel: string;
  emptyMessage?: string;
}

export const AggregateDonutChart: React.FC<AggregateDonutChartProps> = ({
  title,
  subtitle,
  segments,
  centerValue,
  centerLabel,
  emptyMessage = 'No distribution records available for this dataset.',
}) => {
  const [activeId, setActiveId] = useState<string | null>(null);

  const normalizedSegments = segments.map((seg) => ({
    ...seg,
    count: Number.isFinite(seg.count) ? Math.max(0, seg.count) : 0,
    pct: Number.isFinite(seg.pct) ? Math.max(0, seg.pct) : 0,
  }));

  const totalCount = normalizedSegments.reduce((sum, seg) => sum + seg.count, 0);
  const radius = 50;
  const strokeWidth = 18;
  const circumference = 2 * Math.PI * radius;

  // Precompute cumulative dash offsets for clean SVG stroke arcs
  let cumulativeOffset = 0;
  const arcSegments = normalizedSegments.map((segment) => {
    const fraction = totalCount > 0 ? segment.count / totalCount : 0;
    const arcLength = fraction * circumference;
    const offset = -cumulativeOffset;
    cumulativeOffset += arcLength;
    return {
      ...segment,
      arcLength,
      offset,
    };
  });

  const activeSegment = arcSegments.find((s) => s.id === activeId) ?? null;
  const segmentBreakdownLabel = arcSegments
    .map((s) => `${s.label} ${formatCount(s.count)} (${formatCoveragePct(s.pct)})`)
    .join(', ');
  const chartAriaLabel = `${title}: ${centerValue} ${centerLabel}. Breakdown: ${segmentBreakdownLabel}.`;

  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs flex flex-col justify-between gap-4">
      <div>
        <div className="flex items-center gap-2">
          <PieChart className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0" aria-hidden="true" />
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 font-heading">
            {title}
          </h4>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{subtitle}</p>
      </div>

      {totalCount === 0 ? (
        <div className="flex-1 min-h-[180px] flex items-center justify-center rounded-lg border border-dashed border-slate-200 dark:border-slate-800 px-4 py-8 text-center">
          <p className="text-xs text-slate-500 dark:text-slate-400">{emptyMessage}</p>
        </div>
      ) : (
        <div className="flex flex-col sm:flex-row items-center gap-6">
          {/* SVG Donut Ring */}
          <div className="relative w-36 h-36 shrink-0 flex items-center justify-center">
            <svg
              viewBox="0 0 140 140"
              className="w-full h-full -rotate-90"
              role="img"
              aria-label={chartAriaLabel}
            >
              <circle
                cx="70"
                cy="70"
                r={radius}
                fill="none"
                stroke="currentColor"
                strokeWidth={strokeWidth}
                className="text-slate-100 dark:text-slate-800"
                aria-hidden="true"
              />
              {arcSegments.map((seg) => {
                if (seg.arcLength <= 0) return null;
                const isActive = activeId === seg.id;
                const isDimmed = activeId !== null && !isActive;
                return (
                  <circle
                    key={seg.id}
                    cx="70"
                    cy="70"
                    r={radius}
                    fill="none"
                    stroke={seg.color}
                    strokeWidth={isActive ? strokeWidth + 3 : strokeWidth}
                    strokeDasharray={`${seg.arcLength} ${circumference}`}
                    strokeDashoffset={seg.offset}
                    strokeLinecap="butt"
                    opacity={isDimmed ? 0.35 : 1}
                    className="transition-all duration-150 cursor-pointer"
                    onMouseEnter={() => setActiveId(seg.id)}
                    onMouseLeave={() => setActiveId(null)}
                  >
                    <title>
                      {seg.label}: {formatCount(seg.count)} ({formatCoveragePct(seg.pct)})
                    </title>
                  </circle>
                );
              })}
            </svg>

            {/* Center Metric Readout (visual overlay; SVG aria-label & legend buttons expose metrics to AT) */}
            <div
              className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none px-4 text-center"
              aria-hidden="true"
            >
              <span className="text-lg font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 leading-none">
                {activeSegment ? formatCount(activeSegment.count) : centerValue}
              </span>
              <span className="mt-1 text-[10px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400 line-clamp-1">
                {activeSegment ? formatCoveragePct(activeSegment.pct) : centerLabel}
              </span>
            </div>
          </div>

          {/* Interactive Keyboard-Accessible Legend Table */}
          <div className="flex-1 w-full space-y-2" role="group" aria-label={`${title} segments`}>
            {arcSegments.map((seg) => {
              const isActive = activeId === seg.id;
              return (
                <button
                  key={seg.id}
                  type="button"
                  onMouseEnter={() => setActiveId(seg.id)}
                  onMouseLeave={() => setActiveId(null)}
                  onFocus={() => setActiveId(seg.id)}
                  onBlur={() => setActiveId((prev) => (prev === seg.id ? null : prev))}
                  onClick={() => setActiveId((prev) => (prev === seg.id ? null : seg.id))}
                  aria-pressed={isActive}
                  aria-label={`${seg.label}: ${formatCount(seg.count)} (${formatCoveragePct(seg.pct)})`}
                  className={`w-full flex items-center justify-between gap-3 px-2.5 py-1.5 rounded-lg text-xs text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 dark:focus-visible:ring-cyan-400 ${
                    isActive
                      ? 'bg-slate-100 dark:bg-slate-800/80'
                      : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className="w-2.5 h-2.5 rounded-xs shrink-0"
                      style={{ backgroundColor: seg.color }}
                      aria-hidden="true"
                    />
                    <span className="text-slate-700 dark:text-slate-300 font-medium truncate">
                      {seg.label}
                    </span>
                  </div>
                  <div className="flex items-center gap-2.5 font-mono tabular-nums shrink-0">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {formatCount(seg.count)}
                    </span>
                    <span className="text-[11px] text-slate-500 dark:text-slate-400 w-12 text-right">
                      {formatCoveragePct(seg.pct)}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};

interface AggregateTopBarChartProps {
  title: string;
  subtitle: string;
  items: TopRankedBarItem[];
  metricLabel: string;
  tone?: AccentTone;
  emptyMessage?: string;
}

export const AggregateTopBarChart: React.FC<AggregateTopBarChartProps> = ({
  title,
  subtitle,
  items,
  metricLabel,
  tone = 'indigo',
  emptyMessage = 'No ranked records available for this dataset.',
}) => {
  // Enforce Top-5 ceiling defensively on the client
  const topItems = items.slice(0, 5).map((item) => ({
    ...item,
    count: Number.isFinite(item.count) ? Math.max(0, item.count) : 0,
  }));
  const maxCount = topItems.reduce((max, item) => Math.max(max, item.count), 0);

  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs flex flex-col justify-between gap-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <BarChart3 className={`w-4 h-4 shrink-0 ${KPI_VALUE_CLASSES[tone]}`} aria-hidden="true" />
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 font-heading truncate">
              {title}
            </h4>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{subtitle}</p>
        </div>
        <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0 pt-0.5">
          Top {topItems.length}
        </span>
      </div>

      {topItems.length === 0 ? (
        <div className="flex-1 min-h-[180px] flex items-center justify-center rounded-lg border border-dashed border-slate-200 dark:border-slate-800 px-4 py-8 text-center">
          <p className="text-xs text-slate-500 dark:text-slate-400">{emptyMessage}</p>
        </div>
      ) : (
        <div className="space-y-3" role="list" aria-label={title}>
          {topItems.map((item, idx) => {
            const widthPct = maxCount > 0 ? Math.max(4, (item.count / maxCount) * 100) : 0;
            return (
              <div key={`${item.id}-${idx}`} role="listitem" className="space-y-1.5">
                <div className="flex items-baseline justify-between gap-3 text-xs">
                  <div className="flex items-baseline gap-2 min-w-0">
                    <span className="font-mono tabular-nums text-[11px] text-slate-400 dark:text-slate-500 shrink-0">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    <span
                      className="font-medium text-slate-800 dark:text-slate-200 truncate"
                      title={item.primaryLabel}
                    >
                      {item.primaryLabel}
                    </span>
                    {item.secondaryId && (
                      <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400 shrink-0">
                        {item.secondaryId}
                      </span>
                    )}
                  </div>
                  <div className="flex items-baseline gap-1 font-mono tabular-nums shrink-0">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {formatCount(item.count)}
                    </span>
                    <span className="text-[10px] text-slate-500 dark:text-slate-400">
                      {metricLabel}
                    </span>
                  </div>
                </div>
                <div
                  className="w-full h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
                  aria-hidden="true"
                >
                  <div
                    className={`h-full rounded-full transition-all duration-300 ${BAR_FILL_CLASSES[tone]}`}
                    style={{ width: `${item.count > 0 ? widthPct : 0}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

export const IntelligenceLoadingSkeleton: React.FC = () => (
  <div className="space-y-8 animate-pulse" aria-busy="true" aria-label="Loading Platform Intelligence">
    {[6, 8, 5].map((kpiCount, sectionIdx) => (
      <div key={sectionIdx} className="space-y-4">
        <div className="h-6 w-64 bg-slate-200 dark:bg-slate-800 rounded-md" />
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
          {Array.from({ length: kpiCount }).map((_, idx) => (
            <div
              key={idx}
              className="h-24 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3"
            >
              <div className="h-3 w-24 bg-slate-200 dark:bg-slate-800 rounded" />
              <div className="h-7 w-16 bg-slate-200 dark:bg-slate-800 rounded" />
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="h-64 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl" />
          <div className="h-64 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl" />
        </div>
      </div>
    ))}
  </div>
);
