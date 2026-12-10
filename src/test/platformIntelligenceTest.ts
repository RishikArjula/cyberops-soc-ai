import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AuthorizationService } from '../services/authorizationService';
import { AccessDeniedError, UserProfile, UserRole } from '../types/auth';
import {
  areAllReferenceDatasetsEmpty,
  buildMitigationBucketSegments,
  buildMitigationCoverageSegments,
  buildTopDetectionStrategyItems,
  buildTopMitigationItems,
  createIntelligenceLoadController,
  formatCount,
  formatCoveragePct,
  formatSummaryTimestamp,
  IntelligenceLoadState,
  toSafeIntelligenceErrorMessage,
} from '../components/admin/platformIntelligenceUtils';
import {
  AggregateDonutChart,
  AggregateTopBarChart,
} from '../components/admin/IntelligenceCharts';
import { SAFE_RPC_ERROR_MESSAGE } from '../services/superAdminAggregateService';
import { ReferenceDatasetsSummaryResponse } from '../types/superAdminAggregate';

let passed = 0;

function runTest(name: string, fn: () => void | Promise<void>): Promise<void> {
  return Promise.resolve()
    .then(() => fn())
    .then(() => {
      console.log(`  [PASS] ${name}`);
      passed++;
    });
}

function makeSampleSummary(generatedAt = '2026-10-31T02:15:00Z'): ReferenceDatasetsSummaryResponse {
  return {
    summary_generated_at: generatedAt,
    soc_analyst: {
      total_rows: 100,
      distinct_techniques: 40,
      distinct_detection_strategies: 12,
      distinct_analytics: 18,
      distinct_data_components: 9,
      distinct_log_sources: 5,
      top_5_techniques_by_tactic: [],
      top_5_analytics_by_log_source: [],
      top_5_techniques_by_platform: [],
      top_5_detection_strategies_by_techniques: [],
    },
    security_engineer: {
      total_rows: 200,
      distinct_techniques: 100,
      distinct_mitigations: 30,
      distinct_tactics: 10,
      distinct_platforms: 6,
      mitigated_techniques_count: 75,
      unmitigated_techniques_count: 25,
      mitigation_coverage_pct: 75,
      mitigation_mapping_buckets: {
        zero_mitigations: 25,
        one_mitigation: 30,
        two_mitigations: 25,
        three_plus_mitigations: 20,
      },
      top_5_mitigations_by_techniques: [],
      top_5_techniques_by_tactic: [],
      top_5_techniques_by_platform: [],
    },
    it_operations: {
      total_rows: 150,
      distinct_techniques: 80,
      distinct_tactics: 8,
      distinct_mitigations: 20,
      distinct_platforms: 5,
      mitigation_mapping_buckets: {
        zero_mitigations: 20,
        one_mitigation: 25,
        two_mitigations: 20,
        three_plus_mitigations: 15,
      },
      top_5_platforms_by_techniques: [],
      top_5_tactics_by_techniques: [],
      top_5_mitigations_by_techniques: [],
    },
  };
}

async function main() {
  console.log('=== RUNNING PLATFORM INTELLIGENCE UNIT & AUTHORIZATION TESTS ===');

  await runTest('1. AuthorizationService authorizes platform_intelligence exclusively for super_admin', () => {
    assert.equal(AuthorizationService.isViewAuthorized('super_admin', 'platform_intelligence'), true);
    assert.equal(AuthorizationService.ROLE_DEFAULT_VIEW.super_admin, 'admin');

    const nonAdminRoles: UserRole[] = ['soc_analyst', 'security_engineer', 'it_operations'];
    for (const role of nonAdminRoles) {
      assert.equal(
        AuthorizationService.isViewAuthorized(role, 'platform_intelligence'),
        false,
        `${role} must NOT be authorized for platform_intelligence`
      );
    }
  });

  await runTest('2. Null detection_strategy_name falls back to detection_strategy_attack_id and enforces max 5 items', () => {
    const items = buildTopDetectionStrategyItems([
      { detection_strategy_attack_id: 'DET001', detection_strategy_name: null, techniques: 14 },
      { detection_strategy_attack_id: 'DET002', detection_strategy_name: '  ', techniques: 10 },
      { detection_strategy_attack_id: 'DET003', detection_strategy_name: 'Process Creation Audit', techniques: 9 },
      { detection_strategy_attack_id: 'DET004', detection_strategy_name: 'DET004', techniques: 8 },
      { detection_strategy_attack_id: 'DET005', detection_strategy_name: 'Registry Persistence', techniques: 7 },
      { detection_strategy_attack_id: 'DET006', detection_strategy_name: 'Overflow Item', techniques: 6 },
    ]);

    assert.equal(items.length, 5);
    assert.equal(items[0].primaryLabel, 'DET001');
    assert.equal(items[0].secondaryId, undefined);
    assert.equal(items[1].primaryLabel, 'DET002');
    assert.equal(items[1].secondaryId, undefined);
    assert.equal(items[2].primaryLabel, 'Process Creation Audit');
    assert.equal(items[2].secondaryId, 'DET003');
    assert.equal(items[3].primaryLabel, 'DET004');
    assert.equal(items[3].secondaryId, undefined);
  });

  await runTest('3. Null mitigation_name falls back to mitigation_id and enforces max 5 items', () => {
    const items = buildTopMitigationItems([
      { mitigation_id: 'M1040', mitigation_name: null, techniques: 42 },
      { mitigation_id: 'M1038', mitigation_name: 'Execution Prevention', techniques: 35 },
      { mitigation_id: 'M1026', mitigation_name: 'Privileged Account Management', techniques: 28 },
      { mitigation_id: 'M1022', mitigation_name: 'Restrict File Permissions', techniques: 20 },
      { mitigation_id: 'M1018', mitigation_name: 'User Account Management', techniques: 15 },
      { mitigation_id: 'M1015', mitigation_name: 'Overflow Mitigation', techniques: 10 },
    ]);

    assert.equal(items.length, 5);
    assert.equal(items[0].primaryLabel, 'M1040');
    assert.equal(items[0].secondaryId, undefined);
    assert.equal(items[1].primaryLabel, 'Execution Prevention');
    assert.equal(items[1].secondaryId, 'M1038');
  });

  await runTest('4. Mitigation coverage and bucket donut builders compute exact values and guard NaN/Infinity', () => {
    const coverage = buildMitigationCoverageSegments(75, 25);
    assert.equal(coverage[0].count, 75);
    assert.equal(coverage[0].pct, 75);
    assert.equal(coverage[1].count, 25);
    assert.equal(coverage[1].pct, 25);

    const buckets = buildMitigationBucketSegments({
      zero_mitigations: 10,
      one_mitigation: 20,
      two_mitigations: 30,
      three_plus_mitigations: 40,
    });
    assert.deepEqual(
      buckets.map((b) => [b.id, b.count, b.pct]),
      [
        ['zero_mitigations', 10, 10],
        ['one_mitigation', 20, 20],
        ['two_mitigations', 30, 30],
        ['three_plus_mitigations', 40, 40],
      ]
    );

    const emptyCoverage = buildMitigationCoverageSegments(0, 0);
    assert.equal(emptyCoverage[0].pct, 0);
    assert.equal(emptyCoverage[1].pct, 0);

    const nonFiniteCoverage = buildMitigationCoverageSegments(Number.NaN, Number.POSITIVE_INFINITY);
    assert.equal(nonFiniteCoverage[0].count, 0);
    assert.equal(nonFiniteCoverage[0].pct, 0);
    assert.equal(nonFiniteCoverage[1].count, 0);
    assert.equal(nonFiniteCoverage[1].pct, 0);

    const nonFiniteBuckets = buildMitigationBucketSegments({
      zero_mitigations: Number.NaN,
      one_mitigation: Number.NEGATIVE_INFINITY,
      two_mitigations: -4,
      three_plus_mitigations: 10,
    });
    assert.deepEqual(
      nonFiniteBuckets.map((b) => [b.count, b.pct]),
      [
        [0, 0],
        [0, 0],
        [0, 0],
        [10, 100],
      ]
    );
  });

  await runTest('5. Empty dataset detection, timestamp formatting (including whitespace), small pct, and numeric formatting work cleanly', () => {
    const emptySummary = makeSampleSummary();
    emptySummary.soc_analyst.total_rows = 0;
    emptySummary.security_engineer.total_rows = 0;
    emptySummary.it_operations.total_rows = 0;

    assert.equal(areAllReferenceDatasetsEmpty(emptySummary), true);
    assert.equal(formatCount(12345), '12,345');
    assert.equal(formatCount(Number.NaN), '0');
    assert.equal(formatCoveragePct(0), '0%');
    assert.equal(formatCoveragePct(0.04), '<0.1%');
    assert.equal(formatCoveragePct(0.001), '<0.1%');
    assert.equal(formatCoveragePct(0.05), '0.1%');
    assert.equal(formatCoveragePct(66.6666), '66.7%');
    assert.equal(formatCoveragePct(100), '100%');
    assert.equal(formatCoveragePct(Number.NaN), '0%');

    const ts = formatSummaryTimestamp('2026-10-31T02:15:00Z');
    assert.ok(ts.display.includes('UTC'));
    assert.equal(ts.utcTitle, '2026-10-31T02:15:00.000Z');

    assert.equal(formatSummaryTimestamp('   ').display, 'Unavailable');
    assert.equal(formatSummaryTimestamp('').display, 'Unavailable');
    assert.equal(formatSummaryTimestamp('not-a-timestamp').display, 'not-a-timestamp');
  });

  await runTest('6. Safe error mapper conceals internal SQL/validation details and handles non-Error values safely', () => {
    const denied = new AccessDeniedError('Forbidden', 'platform:admin', 'soc_analyst');
    assert.ok(toSafeIntelligenceErrorMessage(denied).includes('Access denied'));

    const internal = new Error('relation "soc_analyst_knowledge" failed: column xyz does not exist');
    const safeMsg = toSafeIntelligenceErrorMessage(internal);
    assert.equal(safeMsg, SAFE_RPC_ERROR_MESSAGE);
    assert.ok(!safeMsg.includes('soc_analyst_knowledge'));
    assert.ok(!safeMsg.includes('column'));

    for (const nonError of [null, undefined, 'postgres relation leaked', { code: '42P01', message: 'internal' }, 500]) {
      assert.equal(toSafeIntelligenceErrorMessage(nonError), SAFE_RPC_ERROR_MESSAGE);
    }
  });

  await runTest('7. Concurrency controller deduplicates same-user calls, allows changed currentUser to supersede, and handles stale snapshot vs unmount', async () => {
    const admin1: UserProfile = {
      id: 'admin-1',
      name: 'Admin One',
      email: 'admin1@test.local',
      role: 'super_admin',
      callsign: 'A1',
      title: 'Super Admin',
      accountStatus: 'approved',
    };
    const admin2: UserProfile = {
      ...admin1,
      id: 'admin-2',
      email: 'admin2@test.local',
    };

    const resolvers: Array<{ resolve: (v: ReferenceDatasetsSummaryResponse) => void; reject: (e: unknown) => void }> = [];
    const fetchedUsers: string[] = [];
    const states: IntelligenceLoadState[] = [];

    const controller = createIntelligenceLoadController(
      (user) => {
        fetchedUsers.push(user.id);
        return new Promise<ReferenceDatasetsSummaryResponse>((resolve, reject) => {
          resolvers.push({ resolve, reject });
        });
      },
      (state) => states.push(state)
    );

    // A. Simultaneous load for identical caller identity is deduplicated
    const p1 = controller.load(admin1);
    const p1Dup = controller.load(admin1);
    assert.equal(fetchedUsers.length, 1);

    // B. Mid-flight caller change is NOT dropped and supersedes request #1
    const p2 = controller.load(admin2);
    assert.equal(fetchedUsers.length, 2);
    assert.deepEqual(fetchedUsers, ['admin-1', 'admin-2']);

    // Resolve stale request #1 first -> must be ignored
    const staleSummary = makeSampleSummary('2026-10-30T00:00:00Z');
    resolvers[0].resolve(staleSummary);
    await Promise.all([p1, p1Dup]);
    assert.equal(controller.getState().summary, null);
    assert.equal(controller.getState().isLoading, true);

    // Resolve active request #2 -> updates state
    const freshSummary = makeSampleSummary('2026-10-31T02:15:00Z');
    resolvers[1].resolve(freshSummary);
    await p2;
    assert.equal(controller.getState().summary?.summary_generated_at, '2026-10-31T02:15:00Z');
    assert.equal(controller.getState().isLoading, false);
    assert.equal(controller.getState().isStaleSnapshot, false);

    // C. Manual refresh failure preserves previously loaded summary with isStaleSnapshot = true
    const p3 = controller.load(admin2);
    resolvers[2].reject(new Error('network timeout'));
    await p3;
    assert.equal(controller.getState().isLoading, false);
    assert.equal(controller.getState().isStaleSnapshot, true);
    assert.equal(controller.getState().summary?.summary_generated_at, '2026-10-31T02:15:00Z');
    assert.equal(controller.getState().errorMessage, SAFE_RPC_ERROR_MESSAGE);

    // D. AccessDeniedError clears cached summary completely
    const p4 = controller.load({ ...admin2, role: 'soc_analyst' });
    resolvers[3].reject(new AccessDeniedError('Denied', 'platform:health_read', 'soc_analyst'));
    await p4;
    assert.equal(controller.getState().summary, null);
    assert.equal(controller.getState().isStaleSnapshot, false);
    assert.ok(controller.getState().errorMessage?.includes('Access denied'));

    // E. Unmount suppresses state updates after pending request settles
    const statesCountBeforeUnmount = states.length;
    const p5 = controller.load(admin2);
    const statesCountAfterStart = states.length;
    assert.ok(statesCountAfterStart > statesCountBeforeUnmount);
    controller.unmount();
    resolvers[4].resolve(freshSummary);
    await p5;
    assert.equal(states.length, statesCountAfterStart);
  });

  await runTest('8. Charts render keyboard-accessible buttons, meaningful ARIA attributes, <0.1% formatting, and padded ranks', () => {
    const donutHtml = renderToStaticMarkup(
      React.createElement(AggregateDonutChart, {
        title: 'Mitigation Coverage Ratio',
        subtitle: 'Test distribution',
        segments: [
          { id: 'tiny', label: 'Tiny Share', count: 1, pct: 0.04, color: '#10b981' },
          { id: 'rest', label: 'Remaining', count: 2499, pct: 99.96, color: '#f59e0b' },
        ],
        centerValue: '0.1%',
        centerLabel: 'Coverage',
      })
    );
    assert.ok(donutHtml.includes('<button type="button"'), 'Legend segments must render semantic buttons for keyboard focus');
    assert.ok(donutHtml.includes('aria-pressed="false"'));
    assert.ok(donutHtml.includes('role="img"'));
    assert.ok(donutHtml.includes('Breakdown: Tiny Share 1 (&lt;0.1%)') || donutHtml.includes('Tiny Share 1 (<0.1%)'));
    assert.ok(donutHtml.includes('&lt;0.1%') || donutHtml.includes('<0.1%'));
    assert.ok(donutHtml.includes('aria-hidden="true"'));

    const barHtml = renderToStaticMarkup(
      React.createElement(AggregateTopBarChart, {
        title: 'Top 5 Mitigations',
        subtitle: 'Ranked',
        items: [
          { id: 'M1', primaryLabel: 'Mitigation 1', count: 10 },
          { id: 'M2', primaryLabel: 'Mitigation 2', count: 8 },
          { id: 'M3', primaryLabel: 'Mitigation 3', count: 6 },
          { id: 'M4', primaryLabel: 'Mitigation 4', count: 4 },
          { id: 'M5', primaryLabel: 'Mitigation 5', count: 2 },
          { id: 'M6', primaryLabel: 'Overflow', count: 1 },
        ],
        metricLabel: 'techniques',
      })
    );
    assert.ok(barHtml.includes('01'));
    assert.ok(barHtml.includes('05'));
    assert.ok(!barHtml.includes('Overflow'));
    assert.ok(barHtml.includes('aria-hidden="true"'));
  });

  await runTest('9. Static audit: PlatformIntelligenceDashboard uses fetchReferenceDatasetsSummary with zero direct table queries or service-role usage', () => {
    const dashboardSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'src/components/admin/PlatformIntelligenceDashboard.tsx'),
      'utf8'
    );
    assert.ok(dashboardSrc.includes('fetchReferenceDatasetsSummary'));
    assert.ok(!dashboardSrc.includes('.from('));
    assert.ok(!dashboardSrc.includes('.rpc('));
    assert.ok(!dashboardSrc.includes('SUPABASE_SERVICE_ROLE_KEY'));
  });

  console.log(`\n=== ALL ${passed} PLATFORM INTELLIGENCE TESTS PASSED ===`);
}

main().catch((err) => {
  console.error('Platform Intelligence test run failed:', err);
  process.exit(1);
});
