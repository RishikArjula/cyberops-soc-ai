/**
 * KRYPTRION — Dedicated Account Activity History Test Suite (Phase 5)
 *
 * Verifies:
 * 1. Dedicated SQL migration & schema invariants (public.account_activity separate from audit_logs,
 *    strict own-user SELECT RLS with zero super_admin cross-user bypass, zero client writes,
 *    WORM immutability triggers, server timestamp enforcement, safe metadata CHECK, deduplication index,
 *    and user_profiles lifecycle/profile/avatar triggers).
 * 2. Repository own-account read scoping, Super Admin own-account isolation, cross-user read denial,
 *    metadata sanitization, pagination & ordering, offline demo truthfulness, and honest error propagation.
 * 3. Server-side /api/account-activity Express endpoints: unauthenticated rejection (401), unapproved
 *    account rejection (403), forged userId/actorId/actorRole/role rejection (403), ignored spoof headers,
 *    missing service_role honest 503 failure, login deduplication by session_id, verified password change
 *    success & failure recording (never storing passwords/tokens), recovery provenance verification, and
 *    remote session revocation verification.
 * 4. AuthContext and UserProfilePage UI integration invariants.
 */

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createServer } from '../../server.ts';
import {
  AccountActivityInsertRow,
  AccountActivityService,
  AccountActivityServiceDeps,
  VerifiedTokenIdentity,
  createDefaultAccountActivityDeps,
  extractVerifiedJwtClaims,
  resolveServerSupabaseEnv,
  resolveServerSupabaseUrl,
} from '../server/activity/accountActivityService';
import {
  ACCOUNT_ACTIVITY_REQUEST_TIMEOUT_MS,
  bindSupabaseAuthLifecycle,
  callAccountActivityEndpoint,
  executeGlobalSignOut,
  finalizeLoginWithActivity,
  recordLoginActivity,
} from '../context/AuthContext';
import {
  DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE,
  fetchAccountActivityPage,
  mapAccountActivityRow,
} from '../repositories/AccountActivityRepository';
import {
  AccountActivityPaginationState,
  reduceAccountActivityPagination,
} from '../components/common/UserProfilePage';
import { sanitizeActivityMetadata } from '../types/accountActivity';
import { UserProfile } from '../types/auth';

const TEST_PORT = 3199;
let passed = 0;
let failed = 0;

function check(condition: boolean, label: string, detail?: string) {
  if (condition) {
    passed++;
    console.log(`  [PASS] ${label}`);
  } else {
    failed++;
    console.error(`  [FAIL] ${label}${detail ? ` -> ${detail}` : ''}`);
  }
}

function buildTestJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.mock-signature`;
}

async function postJson(
  baseUrl: string,
  endpoint: string,
  token?: string,
  body?: Record<string, unknown>,
  extraHeaders?: Record<string, string>
): Promise<{ status: number; data: any }> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(extraHeaders || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`${baseUrl}${endpoint}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body ?? {}),
  });

  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

async function runAccountActivityTests() {
  console.log('=== KRYPTRION PHASE 5: ACCOUNT ACTIVITY SECURITY & FUNCTIONAL TESTS ===\n');

  // ---------------------------------------------------------------------------
  // Group 1: Dedicated SQL Migration & RLS / WORM Security Invariants
  // ---------------------------------------------------------------------------
  console.log('-- Group 1: Dedicated SQL Migration & Database Security Invariants --');

  const migrationPath = path.resolve(
    process.cwd(),
    'supabase/migrations/20261113000000_account_activity_history.sql'
  );
  check(
    fs.existsSync(migrationPath),
    'Dedicated migration 20261113000000_account_activity_history.sql exists'
  );

  const migrationSql = fs.readFileSync(migrationPath, 'utf8');
  const stripComments = (sql: string) => sql.replace(/--.*$/gm, '');
  const codeOnlySql = stripComments(migrationSql);

  check(
    codeOnlySql.includes('CREATE TABLE IF NOT EXISTS public.account_activity') &&
      !codeOnlySql.includes('ALTER TABLE public.audit_logs') &&
      !codeOnlySql.includes('INSERT INTO public.audit_logs'),
    'Dedicated public.account_activity table created without mixing personal activity into public.audit_logs'
  );

  check(
    codeOnlySql.includes('ALTER TABLE public.account_activity ENABLE ROW LEVEL SECURITY;'),
    'Row-Level Security (RLS) is enabled on public.account_activity'
  );

  check(
    codeOnlySql.includes('REVOKE ALL ON public.account_activity FROM anon, public;') &&
      codeOnlySql.includes('REVOKE ALL ON public.account_activity FROM authenticated;') &&
      codeOnlySql.includes('GRANT SELECT ON public.account_activity TO authenticated;') &&
      codeOnlySql.includes('GRANT ALL ON public.account_activity TO service_role;'),
    'Least-privilege table grants give authenticated SELECT only and service_role server insert privilege'
  );

  const selectPolicyBlock =
    codeOnlySql
      .split('CREATE POLICY "account_activity_select_own_policy"')[1]
      ?.split(';')[0] || '';
  check(
    selectPolicyBlock.includes('FOR SELECT TO authenticated') &&
      selectPolicyBlock.includes('user_id = auth.uid()') &&
      selectPolicyBlock.includes("public.get_user_status() = 'approved'") &&
      !selectPolicyBlock.includes('super_admin'),
    'RLS SELECT policy restricts reads strictly to own approved account (zero Super Admin cross-user access)'
  );

  check(
    !codeOnlySql.includes('FOR INSERT TO authenticated') &&
      !codeOnlySql.includes('FOR UPDATE TO authenticated') &&
      !codeOnlySql.includes('FOR DELETE TO authenticated') &&
      !codeOnlySql.includes('TO anon'),
    'Zero direct client INSERT, UPDATE, DELETE, or anon policies exist on public.account_activity'
  );

  check(
    codeOnlySql.includes('trg_account_activity_enforce_defaults') &&
      codeOnlySql.includes('NEW.created_at := now();') &&
      codeOnlySql.includes('trg_account_activity_immutable_upd') &&
      codeOnlySql.includes('trg_account_activity_immutable_del') &&
      codeOnlySql.includes('BEFORE UPDATE ON public.account_activity') &&
      codeOnlySql.includes('BEFORE DELETE ON public.account_activity'),
    'Server timestamp enforcement and WORM append-only immutability triggers are active'
  );

  check(
    codeOnlySql.includes('chk_account_activity_safe_metadata') &&
      codeOnlySql.includes("'password'") &&
      codeOnlySql.includes("'access_token'") &&
      codeOnlySql.includes("'recoveryUrl'") &&
      codeOnlySql.includes("'signedUrl'") &&
      codeOnlySql.includes("'serviceRoleKey'"),
    'Database CHECK constraint blocks passwords, tokens, recovery URLs, signed URLs, and secrets in metadata'
  );

  check(
    codeOnlySql.includes('idx_account_activity_user_event_key') &&
      codeOnlySql.includes("metadata->>'eventKey'"),
    'Partial unique deduplication index prevents duplicate session/lifecycle event writes'
  );

  const requiredTriggerEvents = [
    'account_registered',
    'profile_updated',
    'avatar_uploaded',
    'avatar_replaced',
    'avatar_removed',
    'account_approved',
    'account_reactivated',
    'account_suspended',
    'account_rejected',
    'role_changed',
  ];
  check(
    requiredTriggerEvents.every((evt) => codeOnlySql.includes(`'${evt}'`)),
    'PostgreSQL triggers on user_profiles cover registration, profile edits, avatar actions, and governance transitions'
  );

  const securityDefinerBlocks = codeOnlySql.match(/SECURITY DEFINER[\s\S]*?;/g) || [];
  check(
    securityDefinerBlocks.length >= 4 &&
      securityDefinerBlocks.every((block) => block.includes('SET search_path = public, pg_temp')),
    'All SECURITY DEFINER trigger functions harden search_path = public, pg_temp'
  );

  // ---------------------------------------------------------------------------
  // Group 1B: 180-Day Retention & Auth Deletion FK Compatibility Invariants
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 1B: 180-Day Retention & Auth Deletion Compatibility Invariants --');

  const retentionMigrationPath = path.resolve(
    process.cwd(),
    'supabase/migrations/20261114000000_account_activity_retention_180d.sql'
  );
  const fkCompatMigrationPath = path.resolve(
    process.cwd(),
    'supabase/migrations/20261114000100_auth_deletion_fk_compatibility.sql'
  );

  check(
    fs.existsSync(retentionMigrationPath) && fs.existsSync(fkCompatMigrationPath),
    'Follow-up migrations 20261114000000_account_activity_retention_180d.sql and 20261114000100_auth_deletion_fk_compatibility.sql exist without rewriting 20261113000000'
  );

  const retentionSql = stripComments(fs.readFileSync(retentionMigrationPath, 'utf8'));
  const fkCompatSql = stripComments(fs.readFileSync(fkCompatMigrationPath, 'utf8'));
  const initialSchemaSql = stripComments(
    fs.readFileSync(
      path.resolve(process.cwd(), 'supabase/migrations/20261015000000_initial_cyberops_soc_schema.sql'),
      'utf8'
    )
  );
  const accountActivityTypesCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/types/accountActivity.ts'),
    'utf8'
  );

  // 1. 180-day expiry calculation & state constraint
  check(
    retentionSql.includes('ALTER COLUMN user_id DROP NOT NULL') &&
      retentionSql.includes('DROP CONSTRAINT IF EXISTS account_activity_user_id_fkey') &&
      !retentionSql.includes('ON DELETE CASCADE') &&
      retentionSql.includes("interval '180 days'") &&
      retentionSql.includes('chk_account_activity_retention_state') &&
      retentionSql.includes('idx_account_activity_retention_expires_at') &&
      retentionSql.includes("'account_deleted'") &&
      accountActivityTypesCode.includes("'account_deleted'"),
    'Retention migration removes ON DELETE CASCADE, makes user_id nullable, enforces 180-day expiry state, and supports account_deleted'
  );

  // 2. Anonymization & explicit metadata allowlist (no denylist subtraction)
  const deletionHandlerBlock =
    retentionSql.split('CREATE OR REPLACE FUNCTION public.handle_auth_user_deleted_activity()')[1]
      ?.split('$$ LANGUAGE plpgsql')[0] || '';
  check(
    retentionSql.includes('AFTER DELETE ON auth.users') &&
      deletionHandlerBlock.includes('gen_random_uuid()') &&
      deletionHandlerBlock.includes('user_id = NULL') &&
      deletionHandlerBlock.includes('is_anonymized = true') &&
      deletionHandlerBlock.includes('jsonb_strip_nulls(') &&
      deletionHandlerBlock.includes('jsonb_build_object(') &&
      !deletionHandlerBlock.includes("metadata - '") &&
      !deletionHandlerBlock.includes("'eventKey'") &&
      !deletionHandlerBlock.includes("'sessionId'"),
    'Auth deletion anonymizes user_id with random retention_subject_id and scrubs metadata via explicit non-PII allowlist'
  );

  // 3. Timestamp backdating prevention
  const insertDefaultsBlock =
    retentionSql.split('CREATE OR REPLACE FUNCTION public.trg_account_activity_enforce_defaults()')[1]
      ?.split('$$ LANGUAGE plpgsql')[0] || '';
  const wormTriggerBlock =
    retentionSql.split('CREATE OR REPLACE FUNCTION public.trg_enforce_immutable_account_activity()')[1]
      ?.split('$$ LANGUAGE plpgsql')[0] || '';
  check(
    insertDefaultsBlock.includes('NEW.created_at := v_now;') &&
      insertDefaultsBlock.includes('NEW.account_deleted_at := v_now;') &&
      insertDefaultsBlock.includes("NEW.retention_expires_at := v_now + interval '180 days';") &&
      !insertDefaultsBlock.includes('COALESCE(NEW.account_deleted_at') &&
      wormTriggerBlock.includes('NEW.account_deleted_at = v_now') &&
      wormTriggerBlock.includes("NEW.retention_expires_at = (v_now + interval '180 days')"),
    'Triggers force authoritative server timestamps and block backdating account_deleted_at or retention_expires_at'
  );

  // 4. Concurrent insert/deletion protection via FOR KEY SHARE + FOR UPDATE SKIP LOCKED
  check(
    insertDefaultsBlock.includes('FROM auth.users u WHERE u.id = NEW.user_id FOR KEY SHARE') &&
      retentionSql.includes('FOR UPDATE SKIP LOCKED'),
    'Active inserts serialize against auth.users deletion via FOR KEY SHARE and batch purges use FOR UPDATE SKIP LOCKED'
  );

  // 5. Strict RLS isolation excluding anonymized/retained rows
  const retentionSelectPolicy =
    retentionSql.split('CREATE POLICY "account_activity_select_own_policy"')[1]?.split(';')[0] || '';
  check(
    retentionSelectPolicy.includes('user_id IS NOT NULL') &&
      retentionSelectPolicy.includes('is_anonymized = false') &&
      retentionSelectPolicy.includes('user_id = auth.uid()') &&
      retentionSelectPolicy.includes("public.get_user_status() = 'approved'") &&
      !retentionSelectPolicy.includes('super_admin'),
    'RLS SELECT policy excludes all anonymized/retained rows from ordinary users and Super Admins'
  );

  // 6. Purge authorization (SECURITY DEFINER session_user/auth.role) and expiry enforcement
  const purgeFnBlock =
    retentionSql.split('CREATE OR REPLACE FUNCTION public.purge_expired_account_activity')[1]
      ?.split('$$ LANGUAGE plpgsql')[0] || '';
  check(
    purgeFnBlock.includes('SECURITY DEFINER') || retentionSql.includes('purge_expired_account_activity'),
    'purge_expired_account_activity function is defined'
  );
  check(
    retentionSql.includes('REVOKE ALL ON FUNCTION public.purge_expired_account_activity(INTEGER) FROM PUBLIC, anon, authenticated;') &&
      retentionSql.includes('GRANT EXECUTE ON FUNCTION public.purge_expired_account_activity(INTEGER) TO service_role;') &&
      purgeFnBlock.includes("COALESCE(auth.role(), '') <> 'service_role'") &&
      purgeFnBlock.includes('session_user NOT IN') &&
      !purgeFnBlock.includes('current_user') &&
      !wormTriggerBlock.includes('current_user') &&
      purgeFnBlock.includes('retention_expires_at <= v_now') &&
      wormTriggerBlock.includes("v_op = 'purge_expired_retention'") &&
      wormTriggerBlock.includes('OLD.is_anonymized = true') &&
      wormTriggerBlock.includes('OLD.user_id IS NULL') &&
      wormTriggerBlock.includes('OLD.retention_expires_at <= v_now') &&
      retentionSql.includes("extname = 'pg_cron'"),
    'Purge RPC verifies session_user/auth.role() (never current_user), enforces >180-day expiry in trigger, and guards pg_cron scheduling'
  );

  // 7 & 8. Auth deletion FK compatibility & bootstrap record preservation without mutating historical records
  check(
    fkCompatSql.includes('audit_logs_actor_id_fkey') &&
      fkCompatSql.includes('trg_audit_logs_validate_actor') &&
      fkCompatSql.includes('alert_notes_author_id_fkey') &&
      fkCompatSql.includes('trg_alert_notes_validate_author') &&
      fkCompatSql.includes('detection_improvement_recommendations_created_by_fkey') &&
      fkCompatSql.includes('detection_improvement_recommendations_reviewed_by_fkey') &&
      fkCompatSql.includes('trg_recommendations_validate_auth_refs') &&
      fkCompatSql.includes('platform_bootstrap_state_super_admin_id_fkey') &&
      fkCompatSql.includes('ON DELETE SET NULL') &&
      !fkCompatSql.includes('UPDATE public.audit_logs') &&
      !fkCompatSql.includes('DELETE FROM public.audit_logs') &&
      !fkCompatSql.includes('UPDATE public.alert_notes') &&
      !fkCompatSql.includes('DELETE FROM public.alert_notes') &&
      !fkCompatSql.includes('UPDATE public.detection_improvement_recommendations') &&
      !fkCompatSql.includes('DELETE FROM public.detection_improvement_recommendations') &&
      !fkCompatSql.includes('DELETE FROM public.platform_bootstrap_state'),
    'Auth FK compatibility removes blocking FKs, retains insert validation, preserves bootstrap row via ON DELETE SET NULL, and never mutates/deletes historical evidence'
  );

  // 9. Last-Super-Admin deletion protection remains completely intact
  check(
    initialSchemaSql.includes('trg_protect_admin_deletion') &&
      initialSchemaSql.includes('Cannot delete the last active Super Admin') &&
      !retentionSql.includes('trg_protect_admin_deletion') &&
      !fkCompatSql.includes('trg_protect_admin_deletion') &&
      !retentionSql.includes('DISABLE TRIGGER') &&
      !fkCompatSql.includes('DISABLE TRIGGER'),
    'Last-Super-Admin deletion protection trigger remains strictly enforced and untouched'
  );

  const retentionDefinerBlocks = retentionSql.match(/SECURITY DEFINER[\s\S]*?;/g) || [];
  const fkCompatDefinerBlocks = fkCompatSql.match(/SECURITY DEFINER[\s\S]*?;/g) || [];
  check(
    retentionDefinerBlocks.length >= 4 &&
      retentionDefinerBlocks.every((b) => b.includes('SET search_path = public, pg_temp')) &&
      fkCompatDefinerBlocks.length >= 3 &&
      fkCompatDefinerBlocks.every((b) => b.includes('SET search_path = public, pg_temp')),
    'All new SECURITY DEFINER functions enforce SET search_path = public, pg_temp'
  );

  // ---------------------------------------------------------------------------
  // Group 2: Repository Isolation, Pagination, Sanitization & Error Handling
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 2: Repository Isolation, Pagination & Sanitization --');

  const analystUser: UserProfile = {
    id: 'user-analyst-111',
    name: 'Alex Mercer',
    email: 'alex@soc.internal',
    role: 'soc_analyst',
    callsign: 'SPECTER-1',
    title: 'SOC Analyst',
    accountStatus: 'approved',
  };

  const superAdminUser: UserProfile = {
    id: 'user-admin-999',
    name: 'Sarah Lin',
    email: 'sarah@platform.internal',
    role: 'super_admin',
    callsign: 'SYSADMIN-0',
    title: 'Platform Administrator',
    accountStatus: 'approved',
  };

  let capturedFilters: Array<{ col: string; val: unknown }> = [];
  let capturedOrders: Array<{ col: string; ascending: boolean }> = [];
  let capturedRange: [number, number] | null = null;

  function createMockSupabaseClient(response: {
    data: any;
    error: any;
    count: number | null;
  }) {
    capturedFilters = [];
    capturedOrders = [];
    capturedRange = null;

    const builder: any = {
      select: () => builder,
      eq: (col: string, val: unknown) => {
        capturedFilters.push({ col, val });
        return builder;
      },
      order: (col: string, opts: { ascending: boolean }) => {
        capturedOrders.push({ col, ascending: opts.ascending });
        return builder;
      },
      range: async (from: number, to: number) => {
        capturedRange = [from, to];
        return response;
      },
    };

    return {
      from: (table: string) => {
        check(
          table === 'account_activity',
          `Repository queries dedicated table (${table})`,
          table
        );
        return builder;
      },
    } as any;
  }

  const page1Result = await fetchAccountActivityPage({
    user: analystUser,
    page: 2,
    pageSize: 5,
    category: 'security',
    isConfigured: true,
    isProd: false,
    client: createMockSupabaseClient({
      data: [
        {
          id: 'evt-1',
          user_id: analystUser.id,
          event_type: 'password_changed',
          event_category: 'security',
          event_description: 'Account password updated.',
          event_status: 'success',
          metadata: {
            sessionPreserved: true,
            password: 'LEAKED_PASSWORD',
            accessToken: 'eyJ.leaked.jwt',
            signedUrl: 'https://example.supabase.co/storage/v1/object/sign/avatars/a.jpg',
          },
          created_at: '2026-11-13T10:00:00.000Z',
        },
      ],
      error: null,
      count: 11,
    }),
  });

  check(
    capturedFilters.some((f) => f.col === 'user_id' && f.val === analystUser.id) &&
      capturedFilters.some((f) => f.col === 'event_category' && f.val === 'security') &&
      capturedOrders[0]?.col === 'created_at' &&
      capturedOrders[0]?.ascending === false &&
      capturedRange?.[0] === 5 &&
      capturedRange?.[1] === 9 &&
      page1Result.hasMore === true &&
      page1Result.totalCount === 11,
    'Repository applies user_id filter, category filter, DESC timestamp ordering, and pagination range'
  );

  check(
    page1Result.items.length === 1 &&
      page1Result.items[0].metadata.sessionPreserved === true &&
      !('password' in page1Result.items[0].metadata) &&
      !('accessToken' in page1Result.items[0].metadata) &&
      !('signedUrl' in page1Result.items[0].metadata),
    'Repository metadata sanitization strips passwords, JWT tokens, and signed URLs'
  );

  // Super Admin still strictly queries own user_id only
  await fetchAccountActivityPage({
    user: superAdminUser,
    page: 1,
    pageSize: 10,
    isConfigured: true,
    isProd: false,
    client: createMockSupabaseClient({ data: [], error: null, count: 0 }),
  });
  check(
    capturedFilters.some((f) => f.col === 'user_id' && f.val === superAdminUser.id),
    'Super Admin activity queries remain strictly scoped to superAdminUser.id'
  );

  // ---------------------------------------------------------------------------
  // Group 2B: Default 5-Per-Page Pagination, Refresh, Category, Retry & Mutation Visibility
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 2B: Pagination Behavior (5/page, Reset & Retry Semantics) --');

  check(
    DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE === 5,
    'DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE is set to 5 events per page'
  );

  const mockDbRows = Array.from({ length: 12 }, (_, idx) => {
    const seq = 12 - idx;
    return {
      id: `evt-${String(seq).padStart(2, '0')}`,
      user_id: analystUser.id,
      event_type: (seq % 2 === 0 ? 'profile_updated' : 'password_changed') as any,
      event_category: (seq % 2 === 0 ? 'profile' : 'security') as any,
      event_description: `Verified event #${seq}`,
      event_status: 'success' as const,
      metadata: {},
      created_at: new Date(Date.UTC(2026, 10, 13, 10, seq, 0)).toISOString(),
    };
  });

  const observedRanges: Array<[number, number]> = [];
  const createDynamicPaginationClient = () => {
    let activeCategoryFilter: string | null = null;
    let orderAscList: boolean[] = [];

    const builder: any = {
      select: () => builder,
      eq: (col: string, val: unknown) => {
        if (col === 'event_category' && typeof val === 'string') {
          activeCategoryFilter = val;
        }
        return builder;
      },
      order: (_col: string, opts: { ascending: boolean }) => {
        orderAscList.push(opts.ascending);
        return builder;
      },
      range: async (from: number, to: number) => {
        observedRanges.push([from, to]);
        const filtered = activeCategoryFilter
          ? mockDbRows.filter((r) => r.event_category === activeCategoryFilter)
          : mockDbRows;
        return {
          data: filtered.slice(from, to + 1),
          error: null,
          count: filtered.length,
        };
      },
    };

    return {
      from: () => {
        activeCategoryFilter = null;
        orderAscList = [];
        return builder;
      },
    } as any;
  };

  const dynamicClient = createDynamicPaginationClient();

  // Default omitted pageSize -> Page 1 fetches 0-4, Page 2 fetches 5-9
  const defaultPage1 = await fetchAccountActivityPage({
    user: analystUser,
    page: 1,
    isConfigured: true,
    isProd: false,
    client: dynamicClient,
  });
  const defaultPage2 = await fetchAccountActivityPage({
    user: analystUser,
    page: 2,
    isConfigured: true,
    isProd: false,
    client: dynamicClient,
  });

  check(
    observedRanges[0]?.[0] === 0 &&
      observedRanges[0]?.[1] === 4 &&
      defaultPage1.pageSize === 5 &&
      defaultPage1.items.length === 5 &&
      defaultPage1.items[0].id === 'evt-12' &&
      defaultPage1.items[4].id === 'evt-08' &&
      defaultPage1.hasMore === true &&
      observedRanges[1]?.[0] === 5 &&
      observedRanges[1]?.[1] === 9 &&
      defaultPage2.pageSize === 5 &&
      defaultPage2.items.length === 5 &&
      defaultPage2.items[0].id === 'evt-07' &&
      defaultPage2.items[4].id === 'evt-03' &&
      defaultPage2.hasMore === true,
    'Default pagination fetches records 0-4 on page 1 and records 5-9 on page 2 newest-first'
  );

  // Reducer state transitions: Next -> Refresh resets to 1 -> Category resets to 1 -> Retry keeps page
  let pagState: AccountActivityPaginationState = {
    page: 1,
    category: 'all',
    refreshNonce: 0,
  };
  pagState = reduceAccountActivityPagination(pagState, { type: 'next', hasMore: true });
  check(
    pagState.page === 2,
    'Clicking Next advances activity page from 1 to 2 when hasMore is true'
  );

  const afterRefreshState = reduceAccountActivityPagination(pagState, { type: 'refresh' });
  check(
    afterRefreshState.page === 1 && afterRefreshState.refreshNonce === pagState.refreshNonce + 1,
    'Manual Refresh from page 2 returns to page 1 and increments refresh nonce'
  );

  const afterCategoryState = reduceAccountActivityPagination(
    { page: 2, category: 'all', refreshNonce: 3 },
    { type: 'category', category: 'security' }
  );
  check(
    afterCategoryState.page === 1 && afterCategoryState.category === 'security',
    'Changing category filter from page 2 resets pagination to page 1'
  );

  const afterRetryState = reduceAccountActivityPagination(
    { page: 2, category: 'security', refreshNonce: 4 },
    { type: 'retry' }
  );
  check(
    afterRetryState.page === 2 &&
      afterRetryState.category === 'security' &&
      afterRetryState.refreshNonce === 5,
    'Retry preserves current page and category while incrementing refresh nonce'
  );

  // Simulate being on Page 2 when a profile/security mutation records a new newest event
  pagState = { page: 2, category: 'all', refreshNonce: 1 };
  mockDbRows.unshift({
    id: 'evt-13-new-mutation',
    user_id: analystUser.id,
    event_type: 'profile_updated' as any,
    event_category: 'profile' as any,
    event_description: 'Operator profile details updated.',
    event_status: 'success' as const,
    metadata: {},
    created_at: new Date(Date.UTC(2026, 10, 13, 11, 0, 0)).toISOString(),
  });
  const afterMutationState = reduceAccountActivityPagination(pagState, {
    type: 'mutation_refresh',
  });
  const postMutationFetch = await fetchAccountActivityPage({
    user: analystUser,
    page: afterMutationState.page,
    category: afterMutationState.category,
    isConfigured: true,
    isProd: false,
    client: dynamicClient,
  });
  check(
    afterMutationState.page === 1 &&
      afterMutationState.refreshNonce === pagState.refreshNonce + 1 &&
      postMutationFetch.items.length === 5 &&
      postMutationFetch.items[0].id === 'evt-13-new-mutation' &&
      postMutationFetch.totalCount === 13,
    'Post-mutation refresh resets to page 1 and makes newest profile/security event immediately visible'
  );

  // Defense-in-depth cross-user record rejection
  let crossUserRejected = false;
  try {
    mapAccountActivityRow(
      {
        id: 'evt-other',
        user_id: 'other-victim-id',
        event_type: 'login_succeeded',
        event_category: 'session',
        event_description: 'Other user login',
        event_status: 'success',
        created_at: '2026-11-13T10:00:00.000Z',
      },
      analystUser.id
    );
  } catch (err) {
    crossUserRejected = err instanceof Error && err.message.includes('cross-user record rejected');
  }
  check(crossUserRejected, 'Defense-in-depth row mapper rejects cross-user records');

  // Defense-in-depth runtime mapper also rejects null/anonymized user_id on client reads
  let nullUserRowRejected = false;
  try {
    mapAccountActivityRow(
      {
        id: 'evt-anon',
        user_id: null as unknown as string,
        event_type: 'account_deleted',
        event_category: 'account_lifecycle',
        event_description: 'Account deleted',
        event_status: 'success',
        created_at: '2026-11-13T10:00:00.000Z',
      },
      analystUser.id
    );
  } catch (err) {
    nullUserRowRejected =
      err instanceof Error && err.message.includes('cross-user record rejected');
  }
  check(nullUserRowRejected, 'Repository row mapper rejects null/anonymized user_id rows');

  // Error propagation (never silently swallows database errors)
  let queryErrorPropagated = false;
  try {
    await fetchAccountActivityPage({
      user: analystUser,
      isConfigured: true,
      isProd: false,
      client: createMockSupabaseClient({
        data: null,
        error: { message: 'permission denied for relation account_activity' },
        count: null,
      }),
    });
  } catch (err) {
    queryErrorPropagated = err instanceof Error && err.message.length > 0;
  }
  check(
    queryErrorPropagated,
    'Database query failure throws explicit sanitized error instead of returning fake empty list'
  );

  // Offline demo truthfulness
  const demoResult = await fetchAccountActivityPage({
    user: analystUser,
    isConfigured: false,
    isProd: false,
    client: null,
  });
  check(
    demoResult.items.length === 0 &&
      demoResult.totalCount === 0 &&
      demoResult.sourceMode === 'offline_demo',
    'Offline demo mode returns honest empty activity result without fabricating records'
  );

  // Direct sanitizer test
  const sanitizedMeta = sanitizeActivityMetadata({
    changedFields: ['name', 'callsign'],
    token: 'abc',
    recovery_url: 'https://evil.test/recover?token=123',
    randomJwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig',
    nestedLink: 'https://signed.url/file.jpg',
  });
  check(
    Array.isArray(sanitizedMeta.changedFields) &&
      !('token' in sanitizedMeta) &&
      !('recovery_url' in sanitizedMeta) &&
      !('randomJwt' in sanitizedMeta) &&
      !('nestedLink' in sanitizedMeta),
    'sanitizeActivityMetadata removes JWT-shaped values, URLs, and sensitive keys'
  );

  // ---------------------------------------------------------------------------
  // Group 3: Express Backend /api/account-activity Endpoints & Security Tests
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3: Express /api/account-activity Server Verification Tests --');

  const recordedRows: AccountActivityInsertRow[] = [];
  const seenEventKeys = new Set<string>();
  let serviceRoleConfiguredFlag = true;
  let forceSignOutFailure = false;
  let forceRecoveryUpdateFailure = false;
  let signOutCalls: Array<{ token: string; scope: string }> = [];
  let passwordUpdateCalls: Array<{ userId: string; newPassword: string }> = [];
  let recoveryJwtUpdateCalls: Array<{
    token: string;
    expectedUserId: string;
    newPassword: string;
  }> = [];

  const analystJwt = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-analyst-001',
    iat: 1794500000,
    amr: [{ method: 'password' }],
  });
  const pendingJwt = buildTestJwt({
    sub: 'user-pending-001',
    session_id: 'sess-pending-001',
    amr: [{ method: 'password' }],
  });
  const recoveryJwt = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-recovery-001',
    amr: [{ method: 'recovery' }],
  });
  const otpLoginJwt = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-otp-001',
    amr: [{ method: 'otp' }],
  });
  const magicLinkJwt = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-magic-001',
    amr: [{ method: 'magiclink' }],
  });
  const emptyAmrJwt = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-empty-amr-001',
    amr: [],
  });
  const mismatchSubRecoveryJwt = buildTestJwt({
    sub: superAdminUser.id,
    session_id: 'sess-recovery-mismatch',
    amr: [{ method: 'recovery' }],
  });
  const superAdminJwt = buildTestJwt({
    sub: superAdminUser.id,
    session_id: 'sess-admin-001',
    amr: [{ method: 'password' }],
  });

  const tokenDirectory: Record<string, VerifiedTokenIdentity> = {
    [analystJwt]: {
      userId: analystUser.id,
      email: analystUser.email,
      accountStatus: 'approved',
      role: 'soc_analyst',
      claims: extractVerifiedJwtClaims(analystJwt),
    },
    [pendingJwt]: {
      userId: 'user-pending-001',
      email: 'pending@soc.internal',
      accountStatus: 'pending',
      role: null,
      claims: extractVerifiedJwtClaims(pendingJwt),
    },
    [recoveryJwt]: {
      userId: analystUser.id,
      email: analystUser.email,
      accountStatus: 'approved',
      role: 'soc_analyst',
      claims: extractVerifiedJwtClaims(recoveryJwt),
    },
    [otpLoginJwt]: {
      userId: analystUser.id,
      email: analystUser.email,
      accountStatus: 'approved',
      role: 'soc_analyst',
      claims: extractVerifiedJwtClaims(otpLoginJwt),
    },
    [magicLinkJwt]: {
      userId: analystUser.id,
      email: analystUser.email,
      accountStatus: 'approved',
      role: 'soc_analyst',
      claims: extractVerifiedJwtClaims(magicLinkJwt),
    },
    [emptyAmrJwt]: {
      userId: analystUser.id,
      email: analystUser.email,
      accountStatus: 'approved',
      role: 'soc_analyst',
      claims: extractVerifiedJwtClaims(emptyAmrJwt),
    },
    [mismatchSubRecoveryJwt]: {
      userId: analystUser.id,
      email: analystUser.email,
      accountStatus: 'approved',
      role: 'soc_analyst',
      claims: extractVerifiedJwtClaims(mismatchSubRecoveryJwt),
    },
    [superAdminJwt]: {
      userId: superAdminUser.id,
      email: superAdminUser.email,
      accountStatus: 'approved',
      role: 'super_admin',
      claims: extractVerifiedJwtClaims(superAdminJwt),
    },
  };

  const CURRENT_SECRET = 'CurrentPass!2026#Strong';
  const NEXT_SECRET = 'RotatedPass!2026#Stronger';
  const WRONG_SECRET = 'WrongCurrentPass!999';

  const mockDeps: AccountActivityServiceDeps = {
    isServiceRoleConfigured: () => serviceRoleConfiguredFlag,
    verifyToken: async (token) => tokenDirectory[token] || null,
    reauthWithPassword: async (email, password) => {
      if (email === analystUser.email && password === CURRENT_SECRET) {
        return { userId: analystUser.id };
      }
      return { error: 'Invalid login credentials', status: 400 };
    },
    updatePasswordById: async (userId, newPassword) => {
      passwordUpdateCalls.push({ userId, newPassword });
      return { success: true };
    },
    updatePasswordWithRecoveryJwt: async (token, expectedUserId, newPassword) => {
      recoveryJwtUpdateCalls.push({ token, expectedUserId, newPassword });
      if (forceRecoveryUpdateFailure) {
        return { success: false, error: 'New password should be different from the old password.', status: 422 };
      }
      return { success: true };
    },
    signOutJwt: async (token, scope) => {
      signOutCalls.push({ token, scope });
      if (forceSignOutFailure) {
        return { success: false, error: 'Upstream auth failure', status: 502 };
      }
      return { success: true };
    },
    insertActivityRow: async (row) => {
      const eventKey =
        typeof row.metadata?.eventKey === 'string' ? row.metadata.eventKey : undefined;
      if (eventKey) {
        const composite = `${row.userId}:${row.eventType}:${eventKey}`;
        if (seenEventKeys.has(composite)) {
          return { inserted: false, duplicate: true };
        }
        seenEventKeys.add(composite);
      }
      recordedRows.push(row);
      return { inserted: true };
    },
  };

  const serverInstance = await createServer({
    accountActivityOptions: { deps: mockDeps },
  });

  await new Promise<void>((resolve) => {
    serverInstance.httpServer.listen(TEST_PORT, '127.0.0.1', () => resolve());
  });

  const baseUrl = `http://127.0.0.1:${TEST_PORT}/api/account-activity`;

  try {
    // 1. Unauthenticated rejection
    const noAuthRes = await postJson(baseUrl, '/sessions/login');
    check(noAuthRes.status === 401, 'Missing Authorization header rejected with HTTP 401');

    // 2. Invalid token rejection
    const badTokenRes = await postJson(baseUrl, '/sessions/login', 'forged.invalid.jwt');
    check(badTokenRes.status === 401, 'Invalid/unverified JWT token rejected with HTTP 401');

    // 3. Unapproved account rejection
    const pendingRes = await postJson(baseUrl, '/sessions/login', pendingJwt);
    check(pendingRes.status === 403, 'Pending/unapproved account rejected with HTTP 403');

    // 4. Identity & role spoofing rejection
    const spoofBodyRes = await postJson(baseUrl, '/sessions/login', analystJwt, {
      userId: superAdminUser.id,
    });
    check(
      spoofBodyRes.status === 403 &&
        spoofBodyRes.data?.code === 'IDENTITY_SPOOFING_REJECTED' &&
        recordedRows.length === 0,
      'Forged body userId rejected with HTTP 403 IDENTITY_SPOOFING_REJECTED'
    );

    const spoofRoleRes = await postJson(baseUrl, '/sessions/login', analystJwt, {
      actorRole: 'super_admin',
    });
    check(
      spoofRoleRes.status === 403 && recordedRows.length === 0,
      'Forged body actorRole rejected with HTTP 403'
    );

    // 5. Missing SUPABASE_SERVICE_ROLE_KEY returns honest 503
    serviceRoleConfiguredFlag = false;
    const unconfiguredRes = await postJson(baseUrl, '/sessions/login', analystJwt);
    check(
      unconfiguredRes.status === 503 &&
        unconfiguredRes.data?.code === 'ACTIVITY_SERVICE_UNCONFIGURED' &&
        unconfiguredRes.data?.activityRecorded === false,
      'Missing SUPABASE_SERVICE_ROLE_KEY returns honest 503 ACTIVITY_SERVICE_UNCONFIGURED'
    );
    serviceRoleConfiguredFlag = true;

    // 6. Verified login recording + duplicate session deduplication + ignored spoof headers
    const loginRes1 = await postJson(
      baseUrl,
      '/sessions/login',
      analystJwt,
      {},
      { 'x-user-role': 'super_admin', 'x-user-id': superAdminUser.id }
    );
    const loginRes2 = await postJson(baseUrl, '/sessions/login', analystJwt);
    check(
      loginRes1.status === 200 &&
        loginRes1.data?.activityRecorded === true &&
        loginRes2.status === 200 &&
        loginRes2.data?.duplicate === true &&
        recordedRows.filter((r) => r.eventType === 'login_succeeded').length === 1 &&
        recordedRows[0].userId === analystUser.id,
      'Verified login records once per session_id, deduplicates repeats, and ignores spoof headers'
    );

    // 7. Password change failure (wrong current password) records failure without leaking passwords
    const badPwdRes = await postJson(baseUrl, '/security/change-password', analystJwt, {
      currentPassword: WRONG_SECRET,
      newPassword: NEXT_SECRET,
    });
    const failedPwdRow = recordedRows.find(
      (r) => r.eventType === 'password_changed' && r.eventStatus === 'failure'
    );
    check(
      badPwdRes.status === 400 &&
        badPwdRes.data?.code === 'REAUTH_FAILED' &&
        Boolean(failedPwdRow) &&
        passwordUpdateCalls.length === 0,
      'Wrong current password fails reauthentication, skips password update, and logs failure event'
    );

    // 8. Verified password change success updates password WITHOUT revoking active session
    const prevSignOutCount = signOutCalls.length;
    const goodPwdRes = await postJson(baseUrl, '/security/change-password', analystJwt, {
      currentPassword: CURRENT_SECRET,
      newPassword: NEXT_SECRET,
    });
    const successPwdRow = recordedRows.find(
      (r) => r.eventType === 'password_changed' && r.eventStatus === 'success'
    );
    check(
      goodPwdRes.status === 200 &&
        goodPwdRes.data?.activityRecorded === true &&
        passwordUpdateCalls.length === 1 &&
        passwordUpdateCalls[0].userId === analystUser.id &&
        signOutCalls.length === prevSignOutCount &&
        Boolean(successPwdRow),
      'Verified password change rotates password, preserves active browser session, and logs success'
    );

    // 9. Recovery endpoint rejects normal password JWT (even if recovery_sent_at/reset email was recently triggered),
    //    rejects OTP/magiclink/empty AMR tokens, and rejects cross-user token subject mismatch
    const adminPwdCallsBeforeRecovery = passwordUpdateCalls.length;
    const recoveryRowsBeforeRejected = recordedRows.filter(
      (r) => r.eventType === 'password_recovery_completed'
    ).length;

    const analystWithSimulatedDispatch = {
      ...tokenDirectory[analystJwt],
      recoverySentAt: new Date().toISOString(),
    };
    tokenDirectory[analystJwt] = analystWithSimulatedDispatch as VerifiedTokenIdentity;

    const nonRecoveryRes = await postJson(baseUrl, '/security/complete-recovery', analystJwt, {
      newPassword: NEXT_SECRET,
    });
    const otpRecoveryRes = await postJson(baseUrl, '/security/complete-recovery', otpLoginJwt, {
      newPassword: NEXT_SECRET,
    });
    const magicRecoveryRes = await postJson(baseUrl, '/security/complete-recovery', magicLinkJwt, {
      newPassword: NEXT_SECRET,
    });
    const emptyAmrRecoveryRes = await postJson(baseUrl, '/security/complete-recovery', emptyAmrJwt, {
      newPassword: NEXT_SECRET,
    });
    const mismatchUserRecoveryRes = await postJson(
      baseUrl,
      '/security/complete-recovery',
      mismatchSubRecoveryJwt,
      { newPassword: NEXT_SECRET }
    );

    check(
      nonRecoveryRes.status === 403 &&
        nonRecoveryRes.data?.code === 'RECOVERY_CLAIM_REQUIRED' &&
        otpRecoveryRes.status === 403 &&
        otpRecoveryRes.data?.code === 'RECOVERY_CLAIM_REQUIRED' &&
        magicRecoveryRes.status === 403 &&
        magicRecoveryRes.data?.code === 'RECOVERY_CLAIM_REQUIRED' &&
        emptyAmrRecoveryRes.status === 403 &&
        emptyAmrRecoveryRes.data?.code === 'RECOVERY_CLAIM_REQUIRED' &&
        mismatchUserRecoveryRes.status === 403 &&
        mismatchUserRecoveryRes.data?.code === 'RECOVERY_USER_MISMATCH' &&
        passwordUpdateCalls.length === adminPwdCallsBeforeRecovery &&
        recoveryJwtUpdateCalls.length === 0 &&
        recordedRows.filter((r) => r.eventType === 'password_recovery_completed').length ===
          recoveryRowsBeforeRejected,
      'Recovery rejects normal password JWT (+ recent reset email), OTP/magiclink/empty AMR, and cross-user subject mismatch without calling admin update or logging success'
    );

    // 10. Failed user-scoped recovery update records failure ONLY and NEVER records success
    forceRecoveryUpdateFailure = true;
    const failedRecoveryRes = await postJson(baseUrl, '/security/complete-recovery', recoveryJwt, {
      newPassword: NEXT_SECRET,
    });
    forceRecoveryUpdateFailure = false;
    check(
      failedRecoveryRes.status === 422 &&
        failedRecoveryRes.data?.code === 'RECOVERY_UPDATE_FAILED' &&
        recordedRows.some(
          (r) => r.eventType === 'password_recovery_completed' && r.eventStatus === 'failure'
        ) &&
        !recordedRows.some(
          (r) => r.eventType === 'password_recovery_completed' && r.eventStatus === 'success'
        ) &&
        !signOutCalls.some((c) => c.token === recoveryJwt),
      'Failed recovery update records failure only (no success event, no premature sign-out)'
    );

    // 11. Recovery endpoint succeeds with genuine recovery AMR claim via user-scoped path (NEVER admin.updateUserById)
    const adminCallsBeforeOkRecovery = passwordUpdateCalls.length;
    const recoveryRes = await postJson(baseUrl, '/security/complete-recovery', recoveryJwt, {
      newPassword: NEXT_SECRET,
    });
    const recoveryRow = recordedRows.find(
      (r) => r.eventType === 'password_recovery_completed' && r.eventStatus === 'success'
    );
    check(
      recoveryRes.status === 200 &&
        recoveryRes.data?.accountStatus === 'approved' &&
        passwordUpdateCalls.length === adminCallsBeforeOkRecovery &&
        recoveryJwtUpdateCalls.some(
          (c) =>
            c.token === recoveryJwt &&
            c.expectedUserId === analystUser.id &&
            c.newPassword === NEXT_SECRET
        ) &&
        signOutCalls.some((c) => c.token === recoveryJwt && c.scope === 'global') &&
        Boolean(recoveryRow),
      'Verified recovery updates password via user-scoped JWT path (never admin.updateUserById), revokes recovery session, and logs success'
    );

    // 11. Remote session revocation only logs success when Supabase confirms revocation
    forceSignOutFailure = true;
    const failOthersRes = await postJson(baseUrl, '/sessions/revoke-others', analystJwt);
    forceSignOutFailure = false;
    const okOthersRes = await postJson(baseUrl, '/sessions/revoke-others', analystJwt);
    const okLogoutRes = await postJson(baseUrl, '/sessions/logout', analystJwt);
    const okGlobalRes = await postJson(baseUrl, '/sessions/revoke-all', superAdminJwt);

    check(
      failOthersRes.status === 502 &&
        recordedRows.some(
          (r) => r.eventType === 'other_sessions_revoked' && r.eventStatus === 'failure'
        ) &&
        okOthersRes.status === 200 &&
        recordedRows.some(
          (r) => r.eventType === 'other_sessions_revoked' && r.eventStatus === 'success'
        ) &&
        okLogoutRes.status === 200 &&
        recordedRows.some(
          (r) => r.eventType === 'logout_succeeded' && r.eventStatus === 'success'
        ) &&
        okGlobalRes.status === 200 &&
        recordedRows.some(
          (r) =>
            r.eventType === 'all_sessions_signed_out' &&
            r.eventStatus === 'success' &&
            r.userId === superAdminUser.id
        ),
      'Session revocation endpoints record success/failure only based on real server auth outcomes'
    );

    // 12. Verify ZERO secrets/passwords/tokens leaked into any recorded row
    const serializedRows = JSON.stringify(recordedRows);
    check(
      !serializedRows.includes(CURRENT_SECRET) &&
        !serializedRows.includes(NEXT_SECRET) &&
        !serializedRows.includes(WRONG_SECRET) &&
        !serializedRows.includes(analystJwt) &&
        !serializedRows.includes(recoveryJwt),
      'Zero passwords or JWT tokens ever appear in persisted account activity rows'
    );
  } finally {
    await serverInstance.close();
  }

  // ---------------------------------------------------------------------------
  // Group 3B: Default Auth Key Isolation, User-Scoped Recovery Client & Express Async Errors
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3B: Default Deps Key Isolation & Express 4 Async Error Forwarding --');

  const savedEnv = {
    VITE_SUPABASE_URL: process.env.VITE_SUPABASE_URL,
    SUPABASE_URL: process.env.SUPABASE_URL,
    VITE_SUPABASE_ANON_KEY: process.env.VITE_SUPABASE_ANON_KEY,
    SUPABASE_ANON_KEY: process.env.SUPABASE_ANON_KEY,
    VITE_SUPABASE_PUBLISHABLE_KEY: process.env.VITE_SUPABASE_PUBLISHABLE_KEY,
    SUPABASE_PUBLISHABLE_KEY: process.env.SUPABASE_PUBLISHABLE_KEY,
    SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
  };

  try {
    // 1. Prove reauthWithPassword and updatePasswordWithRecoveryJwt NEVER fall back to SUPABASE_SERVICE_ROLE_KEY
    process.env.VITE_SUPABASE_URL = 'https://example.supabase.co';
    process.env.SUPABASE_URL = 'https://example.supabase.co';
    process.env.SUPABASE_SERVICE_ROLE_KEY = 'fake-service-role-key-must-never-be-used';
    delete process.env.VITE_SUPABASE_ANON_KEY;
    delete process.env.SUPABASE_ANON_KEY;
    delete process.env.VITE_SUPABASE_PUBLISHABLE_KEY;
    delete process.env.SUPABASE_PUBLISHABLE_KEY;

    const noClientKeyDeps = createDefaultAccountActivityDeps();
    const reauthNoClientKey = await noClientKeyDeps.reauthWithPassword(
      analystUser.email,
      CURRENT_SECRET
    );
    const recoveryNoClientKey = await noClientKeyDeps.updatePasswordWithRecoveryJwt(
      recoveryJwt,
      analystUser.id,
      NEXT_SECRET
    );
    check(
      reauthNoClientKey.status === 503 &&
        !reauthNoClientKey.userId &&
        recoveryNoClientKey.status === 503 &&
        recoveryNoClientKey.success === false,
      'Default reauthWithPassword and updatePasswordWithRecoveryJwt fail closed (503) without public client key and never fall back to SUPABASE_SERVICE_ROLE_KEY'
    );

    // 2. Prove real default updatePasswordWithRecoveryJwt calls user-scoped GoTrue endpoints
    //    with the public client key (NOT service_role) and rejects cross-user mismatch
    const capturedRequests: Array<{
      method: string;
      url: string;
      apikey?: string;
      authorization?: string;
    }> = [];
    let mockGoTrueReturnedUserId = analystUser.id;

    const mockGoTrueServer = http.createServer((req, res) => {
      capturedRequests.push({
        method: req.method || '',
        url: req.url || '',
        apikey: typeof req.headers.apikey === 'string' ? req.headers.apikey : undefined,
        authorization:
          typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
      });

      let rawBody = '';
      req.on('data', (chunk) => {
        rawBody += chunk;
      });
      req.on('end', () => {
        res.setHeader('Content-Type', 'application/json');
        res.statusCode = 200;
        res.end(
          JSON.stringify({
            id: mockGoTrueReturnedUserId,
            email: analystUser.email,
            user: { id: mockGoTrueReturnedUserId, email: analystUser.email },
          })
        );
      });
    });

    await new Promise<void>((resolve) => {
      mockGoTrueServer.listen(0, '127.0.0.1', () => resolve());
    });

    try {
      const addr = mockGoTrueServer.address();
      const mockPort = typeof addr === 'object' && addr ? addr.port : 0;
      const publicAnonKey = 'sb_publishable_public_client_test_key';
      process.env.SUPABASE_URL = `http://127.0.0.1:${mockPort}`;
      process.env.VITE_SUPABASE_URL = `http://127.0.0.1:${mockPort}`;
      process.env.VITE_SUPABASE_ANON_KEY = publicAnonKey;
      process.env.SUPABASE_SERVICE_ROLE_KEY = 'secret-service-role-should-never-appear-in-user-recovery';

      const defaultDepsWithLocalGoTrue = createDefaultAccountActivityDeps();
      const okDefaultRecovery = await defaultDepsWithLocalGoTrue.updatePasswordWithRecoveryJwt(
        recoveryJwt,
        analystUser.id,
        NEXT_SECRET
      );

      mockGoTrueReturnedUserId = superAdminUser.id;
      const mismatchDefaultRecovery =
        await defaultDepsWithLocalGoTrue.updatePasswordWithRecoveryJwt(
          recoveryJwt,
          analystUser.id,
          NEXT_SECRET
        );

      const putUserReq = capturedRequests.find(
        (r) => r.method === 'PUT' && r.url.startsWith('/auth/v1/user')
      );
      const anyAdminEndpointReq = capturedRequests.some((r) => r.url.includes('/admin/'));
      const anyServiceKeyHeader = capturedRequests.some(
        (r) =>
          r.apikey === process.env.SUPABASE_SERVICE_ROLE_KEY ||
          r.authorization?.includes(process.env.SUPABASE_SERVICE_ROLE_KEY || '')
      );

      check(
        okDefaultRecovery.success === true &&
          mismatchDefaultRecovery.success === false &&
          mismatchDefaultRecovery.status === 403 &&
          Boolean(putUserReq) &&
          putUserReq?.apikey === publicAnonKey &&
          putUserReq?.authorization === `Bearer ${recoveryJwt}` &&
          !anyAdminEndpointReq &&
          !anyServiceKeyHeader,
        'Default updatePasswordWithRecoveryJwt invokes user-scoped /auth/v1/user with public client key + recovery JWT (never /admin/ or service_role) and rejects user mismatch'
      );
    } finally {
      await new Promise<void>((resolve) => mockGoTrueServer.close(() => resolve()));
    }
  } finally {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = v;
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Group 3C: Stage 1I-A Backend Supabase URL Precedence, Conflict Guard & Secret Safety
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3C: Backend Supabase URL Precedence, Conflict Guard & Secret Safety --');
  const savedUrlTestEnv = {
    SUPABASE_URL: process.env.SUPABASE_URL,
    VITE_SUPABASE_URL: process.env.VITE_SUPABASE_URL,
    SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
    VITE_SUPABASE_ANON_KEY: process.env.VITE_SUPABASE_ANON_KEY,
    SUPABASE_ANON_KEY: process.env.SUPABASE_ANON_KEY,
    VITE_SUPABASE_PUBLISHABLE_KEY: process.env.VITE_SUPABASE_PUBLISHABLE_KEY,
    SUPABASE_PUBLISHABLE_KEY: process.env.SUPABASE_PUBLISHABLE_KEY,
  };

  try {
    const testServiceSecret = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.activity_secret_key_never_expose';
    const testClientKey = 'sb_publishable_activity_client_key_12345';
    process.env.SUPABASE_SERVICE_ROLE_KEY = testServiceSecret;
    process.env.VITE_SUPABASE_PUBLISHABLE_KEY = testClientKey;
    delete process.env.VITE_SUPABASE_ANON_KEY;
    delete process.env.SUPABASE_ANON_KEY;
    delete process.env.SUPABASE_PUBLISHABLE_KEY;

    // 1. Only SUPABASE_URL configured
    process.env.SUPABASE_URL = '  https://Activity-Primary.supabase.co/ ';
    delete process.env.VITE_SUPABASE_URL;
    const onlyPrimaryEnv = resolveServerSupabaseEnv();
    check(
      onlyPrimaryEnv.supabaseUrl === 'https://activity-primary.supabase.co' &&
        onlyPrimaryEnv.urlSource === 'SUPABASE_URL' &&
        createDefaultAccountActivityDeps().isServiceRoleConfigured() === true,
      'AccountActivity resolves normalized SUPABASE_URL when only SUPABASE_URL is configured'
    );

    // 2. Only VITE_SUPABASE_URL configured (fallback)
    delete process.env.SUPABASE_URL;
    process.env.VITE_SUPABASE_URL = 'https://Activity-Fallback.supabase.co:443/';
    const onlyFallbackEnv = resolveServerSupabaseEnv();
    check(
      onlyFallbackEnv.supabaseUrl === 'https://activity-fallback.supabase.co' &&
        onlyFallbackEnv.urlSource === 'VITE_SUPABASE_URL' &&
        createDefaultAccountActivityDeps().isServiceRoleConfigured() === true,
      'AccountActivity falls back to normalized VITE_SUPABASE_URL when SUPABASE_URL is unset'
    );

    // 3. Both configured with identical normalized project hosts
    process.env.SUPABASE_URL = 'https://activity-shared.supabase.co';
    process.env.VITE_SUPABASE_URL = 'https://ACTIVITY-SHARED.supabase.co:443///';
    const matchingBothEnv = resolveServerSupabaseEnv();
    check(
      matchingBothEnv.supabaseUrl === 'https://activity-shared.supabase.co' &&
        matchingBothEnv.urlSource === 'SUPABASE_URL' &&
        createDefaultAccountActivityDeps().isServiceRoleConfigured() === true,
      'AccountActivity accepts matching SUPABASE_URL and VITE_SUPABASE_URL hosts with SUPABASE_URL precedence'
    );

    // 4. Both configured with different project hosts -> fail closed everywhere
    process.env.SUPABASE_URL = 'https://activity-prod.supabase.co';
    process.env.VITE_SUPABASE_URL = 'https://activity-staging.supabase.co';
    const conflictingEnv = resolveServerSupabaseEnv();
    const conflictDeps = createDefaultAccountActivityDeps();
    const conflictService = new AccountActivityService();
    const conflictVerify = await conflictDeps.verifyToken(analystJwt);
    const conflictReauth = await conflictDeps.reauthWithPassword(analystUser.email, CURRENT_SECRET);
    const conflictRecovery = await conflictDeps.updatePasswordWithRecoveryJwt(
      recoveryJwt,
      analystUser.id,
      NEXT_SECRET
    );
    const conflictLoginResult = await conflictService.recordVerifiedLogin(analystJwt);
    check(
      conflictingEnv.supabaseUrl === undefined &&
        conflictingEnv.urlReason === 'conflict' &&
        conflictDeps.isServiceRoleConfigured() === false &&
        conflictVerify === null &&
        conflictReauth.status === 503 &&
        conflictRecovery.status === 503 &&
        conflictLoginResult.status === 503 &&
        conflictLoginResult.code === 'ACTIVITY_SERVICE_UNCONFIGURED',
      'AccountActivity fails closed across env, deps, and service endpoints when SUPABASE_URL and VITE_SUPABASE_URL conflict'
    );

    // 5. Missing URL -> fail closed
    delete process.env.SUPABASE_URL;
    delete process.env.VITE_SUPABASE_URL;
    const missingEnv = resolveServerSupabaseEnv();
    check(
      missingEnv.supabaseUrl === undefined &&
        missingEnv.urlReason === 'missing' &&
        createDefaultAccountActivityDeps().isServiceRoleConfigured() === false,
      'AccountActivity fails closed when both SUPABASE_URL and VITE_SUPABASE_URL are missing'
    );

    // 6. Invalid URL cases
    const invalidMalformed = resolveServerSupabaseUrl({ SUPABASE_URL: ':::not-valid:::' });
    const invalidPlaceholder = resolveServerSupabaseUrl({
      VITE_SUPABASE_URL: 'https://your-project-id.supabase.co',
    });
    const invalidProtocol = resolveServerSupabaseUrl({
      SUPABASE_URL: 'ftp://activity.supabase.co',
    });
    const invalidCredentials = resolveServerSupabaseUrl({
      SUPABASE_URL: 'https://svc:leak-password-999@activity-a.supabase.co',
      VITE_SUPABASE_URL: 'https://activity-b.supabase.co',
    });
    check(
      !invalidMalformed.ok &&
        invalidMalformed.reason === 'invalid' &&
        !invalidPlaceholder.ok &&
        invalidPlaceholder.reason === 'invalid' &&
        !invalidProtocol.ok &&
        invalidProtocol.reason === 'invalid' &&
        !invalidCredentials.ok &&
        invalidCredentials.reason === 'invalid',
      'AccountActivity rejects malformed, placeholder, non-HTTP(S), and credential-embedded URLs'
    );

    // 7. No secret values exposed in any returned error message
    const allErrorStrings = [
      conflictingEnv.urlError || '',
      conflictReauth.error || '',
      conflictRecovery.error || '',
      conflictLoginResult.error || '',
      missingEnv.urlError || '',
      invalidMalformed.error || '',
      invalidCredentials.error || '',
    ].join(' | ');
    check(
      !allErrorStrings.includes(testServiceSecret) &&
        !allErrorStrings.includes(testClientKey) &&
        !allErrorStrings.includes('leak-password-999') &&
        !allErrorStrings.includes('activity-prod') &&
        !allErrorStrings.includes('activity-staging'),
      'AccountActivity URL validation and failure responses never leak secret keys, embedded passwords, or raw URLs'
    );
  } finally {
    for (const [k, v] of Object.entries(savedUrlTestEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }

  // 3. Prove all 6 Express route handlers catch unexpected async rejections & forward to next(err)
  const throwingAsyncRows: AccountActivityInsertRow[] = [];
  const throwingDeps: AccountActivityServiceDeps = {
    isServiceRoleConfigured: () => true,
    verifyToken: async () => {
      throw new Error('Unexpected async database outage');
    },
    reauthWithPassword: async () => {
      throw new Error('Unexpected async reauth crash');
    },
    updatePasswordById: async () => {
      throw new Error('Unexpected async admin update crash');
    },
    updatePasswordWithRecoveryJwt: async () => {
      throw new Error('Unexpected async recovery update crash');
    },
    signOutJwt: async () => {
      throw new Error('Unexpected async signout crash');
    },
    insertActivityRow: async (row) => {
      throwingAsyncRows.push(row);
      return { inserted: true };
    },
  };

  const errorServer = await createServer({
    accountActivityOptions: { deps: throwingDeps },
  });
  await new Promise<void>((resolve) => {
    errorServer.httpServer.listen(TEST_PORT + 1, '127.0.0.1', () => resolve());
  });
  try {
    const errBaseUrl = `http://127.0.0.1:${TEST_PORT + 1}/api/account-activity`;
    const routeChecks = await Promise.all([
      postJson(errBaseUrl, '/sessions/login', analystJwt),
      postJson(errBaseUrl, '/sessions/logout', analystJwt),
      postJson(errBaseUrl, '/sessions/revoke-others', analystJwt),
      postJson(errBaseUrl, '/sessions/revoke-all', analystJwt),
      postJson(errBaseUrl, '/security/change-password', analystJwt, {
        currentPassword: CURRENT_SECRET,
        newPassword: NEXT_SECRET,
      }),
      postJson(errBaseUrl, '/security/complete-recovery', recoveryJwt, {
        newPassword: NEXT_SECRET,
      }),
    ]);

    check(
      routeChecks.length === 6 &&
        routeChecks.every(
          (r) => r.status === 500 && r.data?.error === 'Internal server error'
        ) &&
        throwingAsyncRows.length === 0,
      'All 6 Express route handlers forward unexpected async errors cleanly via next(err) with HTTP 500 and zero false activity writes'
    );
  } finally {
    await errorServer.close();
  }

  // ---------------------------------------------------------------------------
  // Group 3C: Login Activity Diagnostics, Error Visibility & Non-Blocking Auth
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3C: Login Activity Diagnostics, Error Visibility & Non-Blocking Auth --');

  const capturedLogs: Array<{ level: 'info' | 'warn' | 'error'; args: unknown[] }> = [];
  const origConsoleInfo = console.info;
  const origConsoleWarn = console.warn;
  const origConsoleError = console.error;

  const startLogCapture = () => {
    capturedLogs.length = 0;
    console.info = (...args: unknown[]) => capturedLogs.push({ level: 'info', args });
    console.warn = (...args: unknown[]) => capturedLogs.push({ level: 'warn', args });
    console.error = (...args: unknown[]) => capturedLogs.push({ level: 'error', args });
  };
  const stopLogCapture = () => {
    console.info = origConsoleInfo;
    console.warn = origConsoleWarn;
    console.error = origConsoleError;
  };
  const serializeLogs = () =>
    capturedLogs
      .map((entry) =>
        entry.args
          .map((arg) => (typeof arg === 'string' ? arg : JSON.stringify(arg)))
          .join(' ')
      )
      .join('\n');

  let diagServiceRoleConfigured = true;
  let diagForceInsertFail = false;
  const diagSeenKeys = new Set<string>();
  const diagInsertedRows: AccountActivityInsertRow[] = [];
  const leakedSecretMarker = 'sb_secret_MUST_NEVER_BE_LOGGED_12345';

  const diagLoginJwt = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-diag-login-001',
    iat: 1794501111,
    amr: [{ method: 'password' }],
  });

  const diagDeps: AccountActivityServiceDeps = {
    isServiceRoleConfigured: () => diagServiceRoleConfigured,
    verifyToken: async (token) =>
      token === diagLoginJwt
        ? {
            userId: analystUser.id,
            email: analystUser.email,
            accountStatus: 'approved',
            role: 'soc_analyst',
            claims: extractVerifiedJwtClaims(diagLoginJwt),
          }
        : null,
    reauthWithPassword: async () => ({ userId: analystUser.id }),
    updatePasswordById: async () => ({ success: true }),
    updatePasswordWithRecoveryJwt: async () => ({ success: true }),
    signOutJwt: async () => ({ success: true }),
    insertActivityRow: async (row) => {
      if (diagForceInsertFail) {
        return {
          inserted: false,
          code: '42501',
          error: `permission denied for table account_activity with ${leakedSecretMarker} and Bearer ${diagLoginJwt}`,
        };
      }
      const eventKey =
        typeof row.metadata?.eventKey === 'string' ? row.metadata.eventKey : undefined;
      if (eventKey) {
        const key = `${row.userId}:${row.eventType}:${eventKey}`;
        if (diagSeenKeys.has(key)) {
          return { inserted: false, duplicate: true, code: '23505' };
        }
        diagSeenKeys.add(key);
      }
      diagInsertedRows.push(row);
      return { inserted: true };
    },
  };

  let stallLoginResponse = false;
  const diagServer = await createServer({
    accountActivityOptions: { deps: diagDeps },
  });
  await new Promise<void>((resolve) => {
    diagServer.httpServer.listen(TEST_PORT + 2, '127.0.0.1', () => resolve());
  });

  // Create a slow server specifically to test AbortController timeout cleanly
  const slowServer = http.createServer((_req, res) => {
    if (stallLoginResponse) {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ ok: true, activityRecorded: true }));
        }
      }, 250);
      return;
    }
    res.statusCode = 404;
    res.end();
  });
  await new Promise<void>((resolve) => {
    slowServer.listen(TEST_PORT + 3, '127.0.0.1', () => resolve());
  });

  try {
    const diagBaseUrl = `http://127.0.0.1:${TEST_PORT + 2}/api/account-activity`;
    const slowBaseUrl = `http://127.0.0.1:${TEST_PORT + 3}/api/account-activity`;

    check(
      ACCOUNT_ACTIVITY_REQUEST_TIMEOUT_MS === 5000,
      'Frontend account-activity request timeout preserves exact 5000ms default'
    );

    // 1. Successful login and successful activity recording
    startLogCapture();
    let authStateAppliedOk = false;
    const okLoginResult = await finalizeLoginWithActivity({
      accessToken: diagLoginJwt,
      baseUrl: diagBaseUrl,
      onAuthenticated: () => {
        authStateAppliedOk = true;
      },
    });
    const okLogOutput = serializeLogs();
    stopLogCapture();

    check(
      okLoginResult.success === true &&
        authStateAppliedOk &&
        diagInsertedRows.length === 1 &&
        diagInsertedRows[0].eventType === 'login_succeeded' &&
        capturedLogs.filter((l) => l.level === 'warn' || l.level === 'error').length === 0 &&
        !okLogOutput.includes(diagLoginJwt),
      'Successful login records login_succeeded once with zero warning/error logs'
    );

    // 2. Duplicate login event detection preserves single record & logs duplicate info
    startLogCapture();
    const dupRes = await recordLoginActivity(diagLoginJwt, { baseUrl: diagBaseUrl });
    const dupLogOutput = serializeLogs();
    stopLogCapture();

    check(
      dupRes.ok === true &&
        dupRes.status === 200 &&
        dupRes.activityRecorded === true &&
        dupRes.duplicate === true &&
        diagInsertedRows.length === 1 &&
        dupLogOutput.includes('Duplicate activity event detected') &&
        !dupLogOutput.includes(diagLoginJwt),
      'Duplicate login event logs duplicate diagnostic, preserves single DB record, and succeeds'
    );

    // 3. Missing SUPABASE_SERVICE_ROLE_KEY logs server & frontend diagnostics and keeps login successful
    diagServiceRoleConfigured = false;
    startLogCapture();
    let authStateAppliedMissingKey = false;
    const missingKeyLoginResult = await finalizeLoginWithActivity({
      accessToken: diagLoginJwt,
      baseUrl: diagBaseUrl,
      onAuthenticated: () => {
        authStateAppliedMissingKey = true;
      },
    });
    const missingKeyLogs = serializeLogs();
    stopLogCapture();
    diagServiceRoleConfigured = true;

    check(
      missingKeyLoginResult.success === true &&
        authStateAppliedMissingKey &&
        missingKeyLogs.includes('SUPABASE_SERVICE_ROLE_KEY is missing or invalid') &&
        missingKeyLogs.includes('ACTIVITY_SERVICE_UNCONFIGURED') &&
        missingKeyLogs.includes('non-OK response') &&
        !missingKeyLogs.includes(diagLoginJwt),
      'Missing service-role key logs concise server/frontend diagnostics while login succeeds'
    );

    // 4. Invalid JWT logs concise server & frontend diagnostics without leaking token
    startLogCapture();
    let authStateAppliedBadJwt = false;
    const invalidJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.bad-signature-token';
    const invalidJwtLoginResult = await finalizeLoginWithActivity({
      accessToken: invalidJwt,
      baseUrl: diagBaseUrl,
      onAuthenticated: () => {
        authStateAppliedBadJwt = true;
      },
    });
    const invalidJwtLogs = serializeLogs();
    stopLogCapture();

    check(
      invalidJwtLoginResult.success === true &&
        authStateAppliedBadJwt &&
        invalidJwtLogs.includes('INVALID_TOKEN') &&
        invalidJwtLogs.includes('non-OK response') &&
        !invalidJwtLogs.includes(invalidJwt),
      'Invalid JWT logs server and frontend diagnostics without leaking token and keeps login successful'
    );

    // 4B. Default verifyToken missing/invalid config & invalid JWT diagnostics never leak secrets
    const defaultService = new AccountActivityService();
    const savedKeyForDiag = process.env.SUPABASE_SERVICE_ROLE_KEY;
    const savedUrlForDiag = process.env.VITE_SUPABASE_URL;
    const savedServerUrlForDiag = process.env.SUPABASE_URL;
    try {
      process.env.VITE_SUPABASE_URL = 'https://example.supabase.co';
      process.env.SUPABASE_URL = 'https://example.supabase.co';
      delete process.env.SUPABASE_SERVICE_ROLE_KEY;
      startLogCapture();
      const unconfDefault = await defaultService.recordVerifiedLogin(diagLoginJwt);
      const unconfDefaultLogs = serializeLogs();
      stopLogCapture();
      check(
        unconfDefault.status === 503 &&
          unconfDefaultLogs.includes('SUPABASE_SERVICE_ROLE_KEY is missing or invalid') &&
          !unconfDefaultLogs.includes(diagLoginJwt),
        'Default AccountActivityService logs non-sensitive diagnostic when SUPABASE_SERVICE_ROLE_KEY is missing'
      );
    } finally {
      if (savedKeyForDiag === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
      else process.env.SUPABASE_SERVICE_ROLE_KEY = savedKeyForDiag;
      if (savedUrlForDiag === undefined) delete process.env.VITE_SUPABASE_URL;
      else process.env.VITE_SUPABASE_URL = savedUrlForDiag;
      if (savedServerUrlForDiag === undefined) delete process.env.SUPABASE_URL;
      else process.env.SUPABASE_URL = savedServerUrlForDiag;
    }

    // 5. Database INSERT failure logs redacted server error + frontend activityRecorded=false warning, login succeeds
    diagForceInsertFail = true;
    diagSeenKeys.clear();
    startLogCapture();
    let authStateAppliedDbFail = false;
    const dbFailLoginResult = await finalizeLoginWithActivity({
      accessToken: diagLoginJwt,
      baseUrl: diagBaseUrl,
      onAuthenticated: () => {
        authStateAppliedDbFail = true;
      },
    });
    const dbFailLogs = serializeLogs();
    stopLogCapture();
    diagForceInsertFail = false;

    check(
      dbFailLoginResult.success === true &&
        authStateAppliedDbFail &&
        dbFailLogs.includes('Failed to insert account_activity record') &&
        dbFailLogs.includes('42501') &&
        dbFailLogs.includes('without recording event') &&
        dbFailLogs.includes('"activityRecorded":false') &&
        !dbFailLogs.includes(leakedSecretMarker) &&
        !dbFailLogs.includes(diagLoginJwt),
      'DB insert failure logs redacted server diagnostic & frontend activityRecorded=false warning without blocking login'
    );

    // 6. Endpoint unavailable (404 + unreachable port) & timeout diagnostics, login remains successful
    stallLoginResponse = false;
    startLogCapture();
    let authStateApplied404 = false;
    const notFoundLoginResult = await finalizeLoginWithActivity({
      accessToken: diagLoginJwt,
      baseUrl: slowBaseUrl,
      onAuthenticated: () => {
        authStateApplied404 = true;
      },
    });
    const notFoundLogs = serializeLogs();
    stopLogCapture();

    startLogCapture();
    let authStateAppliedNetworkErr = false;
    const networkErrLoginResult = await finalizeLoginWithActivity({
      accessToken: diagLoginJwt,
      baseUrl: `http://127.0.0.1:${TEST_PORT + 4}/api/account-activity`,
      onAuthenticated: () => {
        authStateAppliedNetworkErr = true;
      },
    });
    const networkErrLogs = serializeLogs();
    stopLogCapture();

    stallLoginResponse = true;
    startLogCapture();
    let authStateAppliedTimeout = false;
    const timeoutRes = await recordLoginActivity(diagLoginJwt, {
      baseUrl: slowBaseUrl,
      timeoutMs: 40,
    });
    const timeoutLoginResult = await finalizeLoginWithActivity({
      accessToken: diagLoginJwt,
      baseUrl: slowBaseUrl,
      timeoutMs: 40,
      onAuthenticated: () => {
        authStateAppliedTimeout = true;
      },
    });
    const timeoutLogs = serializeLogs();
    stopLogCapture();
    stallLoginResponse = false;

    check(
      notFoundLoginResult.success === true &&
        authStateApplied404 &&
        notFoundLogs.includes('404') &&
        notFoundLogs.includes('ENDPOINT_UNREACHABLE') &&
        !notFoundLogs.includes(diagLoginJwt) &&
        networkErrLoginResult.success === true &&
        authStateAppliedNetworkErr &&
        networkErrLogs.includes('ENDPOINT_UNREACHABLE') &&
        !networkErrLogs.includes(diagLoginJwt) &&
        timeoutRes.ok === false &&
        timeoutRes.timedOut === true &&
        timeoutRes.code === 'ENDPOINT_UNREACHABLE' &&
        timeoutLoginResult.success === true &&
        authStateAppliedTimeout &&
        timeoutLogs.includes('timed out') &&
        !timeoutLogs.includes(diagLoginJwt),
      'Endpoint unavailable (404/network error) and timeout log safe frontend warnings and keep login successful'
    );
  } finally {
    stopLogCapture();
    await diagServer.close();
    await new Promise<void>((resolve) => slowServer.close(() => resolve()));
  }

  // ---------------------------------------------------------------------------
  // Group 3D: Startup Session Restoration, Auth Events & Race Condition Safety
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3D: Startup Session Restoration, Auth Events & Race Condition Safety --');

  const lifecycleInsertedRows: AccountActivityInsertRow[] = [];
  const lifecycleSeenKeys = new Set<string>();
  const lifecycleJwtA = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-lifecycle-a-100',
    iat: 1794501100,
    amr: [{ method: 'password' }],
  });
  const lifecycleJwtB = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-lifecycle-b-200',
    iat: 1794501200,
    amr: [{ method: 'password' }],
  });

  const lifecycleDeps: AccountActivityServiceDeps = {
    isServiceRoleConfigured: () => true,
    verifyToken: async (token) => {
      if (token === lifecycleJwtA || token === lifecycleJwtB) {
        return {
          userId: analystUser.id,
          email: analystUser.email,
          accountStatus: 'approved',
          role: 'soc_analyst',
          claims: extractVerifiedJwtClaims(token),
        };
      }
      return null;
    },
    reauthWithPassword: async () => ({ userId: analystUser.id }),
    updatePasswordById: async () => ({ success: true }),
    updatePasswordWithRecoveryJwt: async () => ({ success: true }),
    signOutJwt: async () => ({ success: true }),
    insertActivityRow: async (row) => {
      const eventKey =
        typeof row.metadata?.eventKey === 'string' ? row.metadata.eventKey : undefined;
      if (eventKey) {
        const key = `${row.userId}:${row.eventType}:${eventKey}`;
        if (lifecycleSeenKeys.has(key)) {
          return { inserted: false, duplicate: true, code: '23505' };
        }
        lifecycleSeenKeys.add(key);
      }
      lifecycleInsertedRows.push(row);
      return { inserted: true };
    },
  };

  const lifecycleServer = await createServer({
    accountActivityOptions: { deps: lifecycleDeps },
  });
  await new Promise<void>((resolve) => {
    lifecycleServer.httpServer.listen(TEST_PORT + 5, '127.0.0.1', () => resolve());
  });

  const originalFetch = globalThis.fetch;
  let loginEndpointCalls = 0;

  try {
    const lifecycleBaseUrl = `http://127.0.0.1:${TEST_PORT + 5}/api/account-activity`;

    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/sessions/login')) {
        loginEndpointCalls += 1;
        if (url.startsWith('/api/account-activity')) {
          return originalFetch(`http://127.0.0.1:${TEST_PORT + 5}${url}`, init);
        }
      }
      return originalFetch(input, init);
    }) as typeof fetch;

    const createMockSupabaseClient = (options?: {
      initialSession?: any;
      profilesById?: Record<string, any>;
    }) => {
      let currentSession = options?.initialSession ?? null;
      let authListener: ((event: string, session: any) => void) | null = null;
      const profilesById = options?.profilesById ?? {};

      return {
        setSession(nextSession: any) {
          currentSession = nextSession;
        },
        emitAuthEvent(event: string, session: any) {
          currentSession = session;
          authListener?.(event, session);
        },
        auth: {
          async getSession() {
            return { data: { session: currentSession }, error: null };
          },
          onAuthStateChange(cb: (event: string, session: any) => void) {
            authListener = cb;
            return {
              data: {
                subscription: {
                  unsubscribe: () => {
                    authListener = null;
                  },
                },
              },
            };
          },
          async signOut() {
            currentSession = null;
            return { error: null };
          },
        },
        from(_table: string) {
          return {
            select() {
              return {
                eq(_col: string, id: string) {
                  return {
                    async single() {
                      const row = profilesById[id] ?? null;
                      return row ? { data: row, error: null } : { data: null, error: { message: 'Not found' } };
                    },
                  };
                },
              };
            },
          };
        },
      };
    };

    const approvedProfileRowA = {
      id: analystUser.id,
      email: analystUser.email,
      name: 'Analyst User A',
      role: 'soc_analyst',
      callsign: 'SPECTER',
      title: 'SOC Analyst',
      avatar_url: 'avatars/user-a.png',
      account_status: 'approved',
      created_at: '2026-10-01T00:00:00Z',
    };

    const userBId = '550e8400-e29b-41d4-a716-446655440099';
    const approvedProfileRowB = {
      id: userBId,
      email: 'engineer.b@kryptrion.soc',
      name: 'Engineer User B',
      role: 'security_engineer',
      callsign: 'AEGIS',
      title: 'Security Engineer',
      avatar_url: 'avatars/user-b.png',
      account_status: 'approved',
      created_at: '2026-10-02T00:00:00Z',
    };

    const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 15));

    // 1. Initial getSession() restoration does not call login activity endpoint
    loginEndpointCalls = 0;
    const genRef1 = { current: 0 };
    const state1: { user: UserProfile | null; exp?: string; ready: boolean } = {
      user: null,
      exp: undefined,
      ready: false,
    };
    const restoredSession = {
      access_token: lifecycleJwtA,
      expires_at: 1794505000,
      user: { id: analystUser.id },
    };
    const mockClient1 = createMockSupabaseClient({
      initialSession: restoredSession,
      profilesById: { [analystUser.id]: approvedProfileRowA },
    });

    const cleanup1 = bindSupabaseAuthLifecycle({
      client: mockClient1,
      sessionGenerationRef: genRef1,
      setCurrentUser: (u: UserProfile | null) => {
        state1.user = u;
      },
      setSessionExpiresAt: (iso: string | undefined) => {
        state1.exp = iso;
      },
      setIsAuthReady: (r: boolean) => {
        state1.ready = r;
      },
      setIsPasswordRecovery: () => {},
      clearStoredDemo: () => {},
      resolveAvatarSignedUrl: async () => ({
        success: true,
        signedUrl: 'https://signed.example/avatar-a.png',
      }),
    });
    await tick();

    check(
      state1.user?.id === analystUser.id &&
        state1.ready === true &&
        typeof state1.exp === 'string' &&
        loginEndpointCalls === 0 &&
        lifecycleInsertedRows.length === 0,
      'Initial getSession() restoration restores approved user without calling /sessions/login'
    );

    // 2. INITIAL_SESSION event does not record a login event
    mockClient1.emitAuthEvent('INITIAL_SESSION', restoredSession);
    await tick();
    check(
      state1.user?.id === analystUser.id &&
        loginEndpointCalls === 0 &&
        lifecycleInsertedRows.length === 0,
      'INITIAL_SESSION auth event restores profile without recording login activity'
    );

    // 3. TOKEN_REFRESHED event does not record a login event
    const refreshedSession = {
      access_token: lifecycleJwtB,
      expires_at: 1794509000,
      user: { id: analystUser.id },
    };
    mockClient1.emitAuthEvent('TOKEN_REFRESHED', refreshedSession);
    await tick();
    check(
      state1.exp === new Date(1794509000 * 1000).toISOString() &&
        loginEndpointCalls === 0 &&
        lifecycleInsertedRows.length === 0,
      'TOKEN_REFRESHED auth event updates session expiry without recording login activity'
    );

    // 4. USER_UPDATED event does not record a login event
    mockClient1.emitAuthEvent('USER_UPDATED', refreshedSession);
    await tick();
    check(
      loginEndpointCalls === 0 && lifecycleInsertedRows.length === 0,
      'USER_UPDATED auth event syncs profile without recording login activity'
    );

    // 5. One genuine interactive login (SIGNED_IN listener + finalizeLoginWithActivity) records exactly one login_succeeded event
    loginEndpointCalls = 0;
    const interactiveSession = {
      access_token: lifecycleJwtA,
      expires_at: 1794512000,
      user: { id: analystUser.id },
    };
    mockClient1.emitAuthEvent('SIGNED_IN', interactiveSession);
    await tick();
    const interactiveLoginRes = await finalizeLoginWithActivity({
      accessToken: interactiveSession.access_token,
      baseUrl: lifecycleBaseUrl,
      onAuthenticated: () => {
        state1.user = { ...analystUser };
      },
    });
    check(
      interactiveLoginRes.success === true &&
        loginEndpointCalls === 1 &&
        lifecycleInsertedRows.length === 1 &&
        lifecycleInsertedRows[0].eventType === 'login_succeeded',
      'One genuine interactive login dispatches once and records exactly one login_succeeded event'
    );
    cleanup1();

    // 6. Failed interactive login records zero successful login events
    const rowsBeforeFailedLogin = lifecycleInsertedRows.length;
    loginEndpointCalls = 0;
    const skippedMissingToken = await recordLoginActivity(undefined, {
      baseUrl: lifecycleBaseUrl,
    });
    const callsAfterMissingToken = loginEndpointCalls;
    // Also verify invalid/rejected credential token does not create any login_succeeded row
    const rejectedTokenRes = await recordLoginActivity('forged.invalid.jwt', {
      baseUrl: lifecycleBaseUrl,
    });
    check(
      skippedMissingToken.activityRecorded === false &&
        callsAfterMissingToken === 0 &&
        rejectedTokenRes.ok === false &&
        rejectedTokenRes.status === 401 &&
        rejectedTokenRes.activityRecorded === false &&
        lifecycleInsertedRows.length === rowsBeforeFailedLogin,
      'Failed login path (missing token or rejected credentials) records zero login_succeeded events'
    );

    // 7. Logout during avatar URL generation prevents stale currentUser / expiry restoration
    let resolvePendingAvatarLogout!: (v: { success: boolean; signedUrl?: string }) => void;
    const pendingAvatarLogoutPromise = new Promise<{ success: boolean; signedUrl?: string }>(
      (resolve) => {
        resolvePendingAvatarLogout = resolve;
      }
    );
    const genRefLogoutRace = { current: 0 };
    const logoutRaceState: { user: UserProfile | null; exp?: string } = {
      user: null,
      exp: undefined,
    };
    const mockClientLogoutRace = createMockSupabaseClient({
      initialSession: {
        access_token: lifecycleJwtA,
        expires_at: 1794520000,
        user: { id: analystUser.id },
      },
      profilesById: { [analystUser.id]: approvedProfileRowA },
    });

    const cleanupLogoutRace = bindSupabaseAuthLifecycle({
      client: mockClientLogoutRace,
      sessionGenerationRef: genRefLogoutRace,
      setCurrentUser: (u: UserProfile | null) => {
        logoutRaceState.user = u;
      },
      setSessionExpiresAt: (iso: string | undefined) => {
        logoutRaceState.exp = iso;
      },
      setIsAuthReady: () => {},
      setIsPasswordRecovery: () => {},
      clearStoredDemo: () => {},
      resolveAvatarSignedUrl: () => pendingAvatarLogoutPromise,
    });
    await tick();

    // Simulate logout while createAvatarSignedUrl is still awaiting resolution
    genRefLogoutRace.current += 1;
    mockClientLogoutRace.emitAuthEvent('SIGNED_OUT', null);
    logoutRaceState.user = null;
    logoutRaceState.exp = undefined;

    resolvePendingAvatarLogout({
      success: true,
      signedUrl: 'https://signed.example/stale-after-logout.png',
    });
    await tick();

    check(
      logoutRaceState.user === null && logoutRaceState.exp === undefined,
      'Logout during pending avatar URL generation prevents stale currentUser and expiry restoration'
    );
    cleanupLogoutRace();

    // 8. Newer login during an older sync prevents older sync from overwriting the newer user
    let resolveOlderSyncAvatar!: (v: { success: boolean; signedUrl?: string }) => void;
    const olderSyncAvatarPromise = new Promise<{ success: boolean; signedUrl?: string }>(
      (resolve) => {
        resolveOlderSyncAvatar = resolve;
      }
    );
    const genRefLoginRace = { current: 0 };
    const loginRaceState: { user: UserProfile | null; exp?: string } = {
      user: null,
      exp: undefined,
    };
    const sessionUserA = {
      access_token: lifecycleJwtA,
      expires_at: 1794530000,
      user: { id: analystUser.id },
    };
    const sessionUserB = {
      access_token: lifecycleJwtB,
      expires_at: 1794599999,
      user: { id: userBId },
    };
    const mockClientLoginRace = createMockSupabaseClient({
      initialSession: sessionUserA,
      profilesById: {
        [analystUser.id]: approvedProfileRowA,
        [userBId]: approvedProfileRowB,
      },
    });

    const cleanupLoginRace = bindSupabaseAuthLifecycle({
      client: mockClientLoginRace,
      sessionGenerationRef: genRefLoginRace,
      setCurrentUser: (u: UserProfile | null) => {
        loginRaceState.user = u;
      },
      setSessionExpiresAt: (iso: string | undefined) => {
        loginRaceState.exp = iso;
      },
      setIsAuthReady: () => {},
      setIsPasswordRecovery: () => {},
      clearStoredDemo: () => {},
      resolveAvatarSignedUrl: (_client: any, pathArg: string) => {
        if (pathArg === approvedProfileRowA.avatar_url) {
          return olderSyncAvatarPromise;
        }
        return Promise.resolve({
          success: true,
          signedUrl: 'https://signed.example/user-b.png',
        });
      },
    });
    await tick();

    // Newer login for User B supersedes older pending sync for User A
    mockClientLoginRace.emitAuthEvent('SIGNED_IN', sessionUserB);
    await tick();

    const userBAfterNewLogin = loginRaceState.user;
    const expiryBAfterNewLogin = loginRaceState.exp;

    // Now older User A avatar URL resolves late
    resolveOlderSyncAvatar({
      success: true,
      signedUrl: 'https://signed.example/stale-user-a.png',
    });
    await tick();

    check(
      userBAfterNewLogin?.id === userBId &&
        loginRaceState.user?.id === userBId &&
        expiryBAfterNewLogin === new Date(1794599999 * 1000).toISOString() &&
        loginRaceState.exp === expiryBAfterNewLogin,
      'Newer login during older sync prevents older sync from overwriting currentUser or expiry'
    );
    cleanupLoginRace();
  } finally {
    globalThis.fetch = originalFetch;
    await lifecycleServer.close();
  }

  // ---------------------------------------------------------------------------
  // Group 3E: Logout Reliability, Deduplication, Terminated Sessions & Fallback
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3E: Logout Reliability, Deduplication, Terminated Sessions & Fallback --');

  const logoutInsertedRows: AccountActivityInsertRow[] = [];
  const logoutActiveTokens = new Set<string>();
  const logoutJwtA = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-logout-a-100',
    iat: 1794601100,
    amr: [{ method: 'password' }],
  });
  const logoutJwtB = buildTestJwt({
    sub: superAdminUser.id,
    session_id: 'sess-logout-b-200',
    iat: 1794601200,
    amr: [{ method: 'password' }],
  });
  const logoutStaleJwt = buildTestJwt({
    sub: analystUser.id,
    session_id: 'sess-logout-revoked-999',
    iat: 1794600000,
    amr: [{ method: 'password' }],
  });

  const logoutDeps: AccountActivityServiceDeps = {
    isServiceRoleConfigured: () => true,
    verifyToken: async (token) => {
      if (!logoutActiveTokens.has(token)) {
        return null;
      }
      const isB = token === logoutJwtB;
      const targetUser = isB ? superAdminUser : analystUser;
      return {
        userId: targetUser.id,
        email: targetUser.email,
        accountStatus: 'approved',
        role: targetUser.role,
        claims: extractVerifiedJwtClaims(token),
      };
    },
    reauthWithPassword: async () => ({ userId: analystUser.id }),
    updatePasswordById: async () => ({ success: true }),
    updatePasswordWithRecoveryJwt: async () => ({ success: true }),
    signOutJwt: async (token) => {
      logoutActiveTokens.delete(token);
      return { success: true };
    },
    insertActivityRow: async (row) => {
      logoutInsertedRows.push(row);
      return { inserted: true };
    },
  };

  const logoutServer = await createServer({
    accountActivityOptions: { deps: logoutDeps },
  });
  await new Promise<void>((resolve) => {
    logoutServer.httpServer.listen(TEST_PORT + 6, '127.0.0.1', () => resolve());
  });

  try {
    const logoutBaseUrl = `http://127.0.0.1:${TEST_PORT + 6}/api/account-activity`;

    // 1. Active-session logout records exactly one logout_succeeded event
    logoutInsertedRows.length = 0;
    logoutActiveTokens.add(logoutJwtA);
    const inFlightRef1 = { current: null as Promise<void> | null };
    const genRefLogout1 = { current: 1 };
    const authStorage1 = new Map<string, string>([['sb-test-auth-token', 'token-a']]);
    let uiUser1: UserProfile | null = { ...analystUser };
    let uiExp1: string | undefined = '2026-12-01T00:00:00.000Z';
    let demoCleared1 = false;
    let workspaceCleared1 = false;
    let signOutCalls1 = 0;
    let endpointCalls1 = 0;
    let capturedAuthToken1: string | undefined;

    await executeGlobalSignOut({
      trigger: 'logout',
      isConfigured: true,
      client: {
        auth: {
          async getSession() {
            return { data: { session: { access_token: logoutJwtA } }, error: null };
          },
          async getUser(jwt) {
            if (jwt && logoutActiveTokens.has(jwt)) {
              return { data: { user: { id: analystUser.id } }, error: null };
            }
            return {
              data: { user: null },
              error: { name: 'AuthSessionMissingError', status: 400, message: 'Auth session missing!' },
            };
          },
          async signOut() {
            signOutCalls1 += 1;
            return { error: null };
          },
        },
      },
      sessionGenerationRef: genRefLogout1,
      inFlightRef: inFlightRef1,
      setCurrentUser: (u) => {
        uiUser1 = u;
      },
      setSessionExpiresAt: (iso) => {
        uiExp1 = iso;
      },
      setIsAuthReady: () => {},
      clearStoredDemo: () => {
        demoCleared1 = true;
      },
      clearAuthStorage: () => {
        authStorage1.clear();
      },
      clearWorkspaceStorage: () => {
        workspaceCleared1 = true;
      },
      dispatchActivityEndpoint: async (endpointPath, token) => {
        endpointCalls1 += 1;
        capturedAuthToken1 = token;
        return callAccountActivityEndpoint(endpointPath, token, undefined, { baseUrl: logoutBaseUrl });
      },
    });

    check(
      endpointCalls1 === 1 &&
        capturedAuthToken1 === logoutJwtA &&
        signOutCalls1 === 1 &&
        logoutInsertedRows.length === 1 &&
        logoutInsertedRows[0].eventType === 'logout_succeeded' &&
        logoutInsertedRows[0].eventStatus === 'success' &&
        logoutInsertedRows[0].userId === analystUser.id &&
        uiUser1 === null &&
        uiExp1 === undefined &&
        demoCleared1 &&
        workspaceCleared1 &&
        authStorage1.size === 0 &&
        inFlightRef1.current === null,
      'Active-session logout captures Bearer token, calls /sessions/logout once, records 1 event, and clears all state'
    );

    // 2. Already-terminated session completes local logout without a false success event
    logoutInsertedRows.length = 0;
    const inFlightRef2 = { current: null as Promise<void> | null };
    const genRefLogout2 = { current: 1 };
    const authStorage2 = new Map<string, string>([['sb-test-auth-token', 'stale-revoked-token']]);
    let uiUser2: UserProfile | null = { ...analystUser };
    let signOutCalls2 = 0;
    let endpointCalls2 = 0;

    await executeGlobalSignOut({
      trigger: 'logout',
      isConfigured: true,
      client: {
        auth: {
          async getSession() {
            return { data: { session: { access_token: logoutStaleJwt } }, error: null };
          },
          async getUser() {
            return {
              data: { user: null },
              error: {
                name: 'AuthSessionMissingError',
                status: 400,
                code: 'session_not_found',
                message: 'Auth session missing!',
              },
            };
          },
          async signOut() {
            signOutCalls2 += 1;
            return { error: null };
          },
        },
      },
      sessionGenerationRef: genRefLogout2,
      inFlightRef: inFlightRef2,
      setCurrentUser: (u) => {
        uiUser2 = u;
      },
      setSessionExpiresAt: () => {},
      setIsAuthReady: () => {},
      clearStoredDemo: () => {},
      clearAuthStorage: () => {
        authStorage2.clear();
      },
      dispatchActivityEndpoint: async (endpointPath, token) => {
        endpointCalls2 += 1;
        return callAccountActivityEndpoint(endpointPath, token, undefined, { baseUrl: logoutBaseUrl });
      },
    });

    // Also verify server-side enforcement if a race causes a revoked token to reach /sessions/logout directly
    const directRevokedLogoutRes = await callAccountActivityEndpoint('/sessions/logout', logoutStaleJwt, undefined, {
      baseUrl: logoutBaseUrl,
    });

    check(
      endpointCalls2 === 0 &&
        signOutCalls2 === 1 &&
        uiUser2 === null &&
        authStorage2.size === 0 &&
        inFlightRef2.current === null &&
        directRevokedLogoutRes.ok === false &&
        directRevokedLogoutRes.status === 401 &&
        directRevokedLogoutRes.code === 'INVALID_TOKEN' &&
        directRevokedLogoutRes.activityRecorded === false &&
        logoutInsertedRows.length === 0,
      'Already-terminated session completes local logout cleanly without false success events or weakened server JWT checks'
    );

    // 3. Rapid repeated logout triggers at most one activity request (promise deduplication)
    logoutInsertedRows.length = 0;
    logoutActiveTokens.add(logoutJwtA);
    const inFlightRef3 = { current: null as Promise<void> | null };
    const genRefLogout3 = { current: 1 };
    let endpointCalls3 = 0;
    let signOutCalls3 = 0;
    let releaseSlowEndpoint!: () => void;
    const slowGate = new Promise<void>((resolve) => {
      releaseSlowEndpoint = resolve;
    });

    const invokeRapidLogout = () =>
      executeGlobalSignOut({
        trigger: 'logout',
        isConfigured: true,
        client: {
          auth: {
            async getSession() {
              return { data: { session: { access_token: logoutJwtA } }, error: null };
            },
            async getUser() {
              return { data: { user: { id: analystUser.id } }, error: null };
            },
            async signOut() {
              signOutCalls3 += 1;
              return { error: null };
            },
          },
        },
        sessionGenerationRef: genRefLogout3,
        inFlightRef: inFlightRef3,
        setCurrentUser: () => {},
        setSessionExpiresAt: () => {},
        setIsAuthReady: () => {},
        clearStoredDemo: () => {},
        clearAuthStorage: () => {},
        dispatchActivityEndpoint: async (endpointPath, token) => {
          endpointCalls3 += 1;
          await slowGate;
          return callAccountActivityEndpoint(endpointPath, token, undefined, { baseUrl: logoutBaseUrl });
        },
      });

    const p1 = invokeRapidLogout();
    const p2 = invokeRapidLogout();
    const p3 = invokeRapidLogout();
    const sameInFlightPromise = p1 === p2 && p2 === p3 && inFlightRef3.current === p1;
    releaseSlowEndpoint();
    await Promise.all([p1, p2, p3]);

    check(
      sameInFlightPromise &&
        endpointCalls3 === 1 &&
        signOutCalls3 === 1 &&
        logoutInsertedRows.length === 1 &&
        inFlightRef3.current === null,
      'Rapid repeated logout shares in-flight promise, triggers at most one activity request, and releases guard'
    );

    // 4. Backend failure & Supabase signOut failure still result in safe local cleanup and guard release
    logoutInsertedRows.length = 0;
    const inFlightRef4 = { current: null as Promise<void> | null };
    const genRefLogout4 = { current: 1 };
    const authStorage4 = new Map<string, string>([['sb-test-auth-token', 'token-fail-case']]);
    let uiUser4: UserProfile | null = { ...analystUser };
    let demoCleared4 = false;

    await executeGlobalSignOut({
      trigger: 'logout',
      isConfigured: true,
      client: {
        auth: {
          async getSession() {
            return { data: { session: { access_token: logoutJwtA } }, error: null };
          },
          async getUser() {
            return { data: { user: { id: analystUser.id } }, error: null };
          },
          async signOut() {
            throw new Error('Supabase signOut network failure');
          },
        },
      },
      sessionGenerationRef: genRefLogout4,
      inFlightRef: inFlightRef4,
      setCurrentUser: (u) => {
        uiUser4 = u;
      },
      setSessionExpiresAt: () => {},
      setIsAuthReady: () => {},
      clearStoredDemo: () => {
        demoCleared4 = true;
      },
      clearAuthStorage: () => {
        authStorage4.clear();
      },
      dispatchActivityEndpoint: async () => {
        throw new Error('Backend 503 failure');
      },
    });

    check(
      uiUser4 === null &&
        demoCleared4 &&
        authStorage4.size === 0 &&
        inFlightRef4.current === null &&
        logoutInsertedRows.length === 0,
      'Backend and Supabase signOut failures still run finally cleanup and release in-flight guard safely'
    );

    // 5. Supabase signOut fallback has access to session storage before final cleanup
    const inFlightRef5 = { current: null as Promise<void> | null };
    const genRefLogout5 = { current: 1 };
    const authStorage5 = new Map<string, string>([['sb-test-auth-token', 'fallback-readable-session']]);
    let tokenVisibleDuringSignOut: string | undefined;

    await executeGlobalSignOut({
      trigger: 'logout',
      isConfigured: true,
      client: {
        auth: {
          async getSession() {
            return { data: { session: { access_token: logoutJwtA } }, error: null };
          },
          async signOut() {
            tokenVisibleDuringSignOut = authStorage5.get('sb-test-auth-token');
            return { error: null };
          },
        },
      },
      sessionGenerationRef: genRefLogout5,
      inFlightRef: inFlightRef5,
      setCurrentUser: () => {},
      setSessionExpiresAt: () => {},
      setIsAuthReady: () => {},
      clearStoredDemo: () => {},
      clearAuthStorage: () => {
        authStorage5.clear();
      },
      dispatchActivityEndpoint: async () => ({
        ok: false,
        status: 503,
        code: 'ACTIVITY_SERVICE_UNCONFIGURED',
        activityRecorded: false,
      }),
    });

    check(
      tokenVisibleDuringSignOut === 'fallback-readable-session' && authStorage5.size === 0,
      'Supabase signOut({ scope: global }) sees intact auth storage before finally runs clearAllAuthStorage()'
    );

    // 6. A subsequent new login works normally and can log out cleanly afterward
    logoutInsertedRows.length = 0;
    logoutActiveTokens.add(logoutJwtB);
    const inFlightRef6 = { current: null as Promise<void> | null };
    const genRefLogout6 = { current: 1 };
    let currentUser6: UserProfile | null = { ...analystUser };

    // First user logs out
    logoutActiveTokens.add(logoutJwtA);
    await executeGlobalSignOut({
      trigger: 'logout',
      isConfigured: true,
      client: {
        auth: {
          async getSession() {
            return { data: { session: { access_token: logoutJwtA } }, error: null };
          },
          async getUser() {
            return { data: { user: { id: analystUser.id } }, error: null };
          },
          async signOut() {
            return { error: null };
          },
        },
      },
      sessionGenerationRef: genRefLogout6,
      inFlightRef: inFlightRef6,
      setCurrentUser: (u) => {
        currentUser6 = u;
      },
      setSessionExpiresAt: () => {},
      setIsAuthReady: () => {},
      clearStoredDemo: () => {},
      clearAuthStorage: () => {},
      dispatchActivityEndpoint: (endpointPath, token) =>
        callAccountActivityEndpoint(endpointPath, token, undefined, { baseUrl: logoutBaseUrl }),
    });

    // Subsequent new user signs in (User B)
    genRefLogout6.current += 1;
    inFlightRef6.current = null;
    const nextLoginRes = await finalizeLoginWithActivity({
      accessToken: logoutJwtB,
      baseUrl: logoutBaseUrl,
      onAuthenticated: () => {
        currentUser6 = { ...superAdminUser };
      },
    });
    const signedInAsB = currentUser6?.id === superAdminUser.id;

    // Subsequent user can later log out cleanly
    await executeGlobalSignOut({
      trigger: 'logout',
      isConfigured: true,
      client: {
        auth: {
          async getSession() {
            return { data: { session: { access_token: logoutJwtB } }, error: null };
          },
          async getUser() {
            return { data: { user: { id: superAdminUser.id } }, error: null };
          },
          async signOut() {
            return { error: null };
          },
        },
      },
      sessionGenerationRef: genRefLogout6,
      inFlightRef: inFlightRef6,
      setCurrentUser: (u) => {
        currentUser6 = u;
      },
      setSessionExpiresAt: () => {},
      setIsAuthReady: () => {},
      clearStoredDemo: () => {},
      clearAuthStorage: () => {},
      dispatchActivityEndpoint: (endpointPath, token) =>
        callAccountActivityEndpoint(endpointPath, token, undefined, { baseUrl: logoutBaseUrl }),
    });

    check(
      nextLoginRes.success === true &&
        signedInAsB &&
        currentUser6 === null &&
        inFlightRef6.current === null &&
        logoutInsertedRows.some(
          (r) => r.userId === analystUser.id && r.eventType === 'logout_succeeded' && r.eventStatus === 'success'
        ) &&
        logoutInsertedRows.some(
          (r) => r.userId === superAdminUser.id && r.eventType === 'login_succeeded' && r.eventStatus === 'success'
        ) &&
        logoutInsertedRows.some(
          (r) => r.userId === superAdminUser.id && r.eventType === 'logout_succeeded' && r.eventStatus === 'success'
        ),
      'Subsequent new login after logout authenticates normally, records login_succeeded, and logs out cleanly'
    );
  } finally {
    await logoutServer.close();
  }

  // ---------------------------------------------------------------------------
  // Group 4: UI, Service Source & AuthContext Integration Invariants
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 4: Service Source, AuthContext & UserProfilePage UI Invariants --');

  const activityServiceCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/server/activity/accountActivityService.ts'),
    'utf8'
  );
  const recoveryFnBody =
    activityServiceCode.split('public async executeVerifiedPasswordRecovery')[1] || '';

  check(
    activityServiceCode.includes('hasVerifiedRecoveryProvenance') &&
      activityServiceCode.includes('NON_RECOVERY_AMR_METHODS') &&
      !activityServiceCode.includes('hasRecentRecoveryDispatch') &&
      !recoveryFnBody.includes('updatePasswordById') &&
      recoveryFnBody.includes('updatePasswordWithRecoveryJwt'),
    'accountActivityService enforces verified recovery provenance (rejecting password/magiclink/oauth/unrelated OTP) and never invokes updatePasswordById for recovery'
  );

  const authContextCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/context/AuthContext.tsx'),
    'utf8'
  );
  const userProfileCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/common/UserProfilePage.tsx'),
    'utf8'
  );

  const syncSessionUserBody =
    authContextCode.split('const syncSessionUser = async')[1]?.split('const initialGen =')[0] || '';
  const finalizeLoginBody =
    authContextCode.split('export async function finalizeLoginWithActivity')[1]?.split('function safeStoreDemo')[0] || '';
  const recordLoginCallSites =
    authContextCode
      .replace(/export async function recordLoginActivity\s*\(/g, '')
      .match(/\brecordLoginActivity\(/g) || [];
  const loginWithCredentialsBody =
    authContextCode.split('const loginWithCredentials = async')[1]?.split('const register = async')[0] || '';

  const executeGlobalSignOutCodeOnly = (
    authContextCode.split('export function executeGlobalSignOut')[1] || ''
  ).replace(/\/\/.*$/gm, '');
  const signOutCallIndex = executeGlobalSignOutCodeOnly.indexOf("client.auth.signOut({ scope: 'global' })");
  const clearStorageCallIndex = executeGlobalSignOutCodeOnly.indexOf('clearAuthStorage()');

  check(
    authContextCode.includes('/api/account-activity') &&
      authContextCode.includes('/sessions/login') &&
      authContextCode.includes('/sessions/logout') &&
      authContextCode.includes('/sessions/revoke-others') &&
      authContextCode.includes('/sessions/revoke-all') &&
      authContextCode.includes('/security/change-password') &&
      authContextCode.includes('/security/complete-recovery') &&
      !syncSessionUserBody.includes('recordLoginActivity') &&
      syncSessionUserBody.includes('resolveAvatarSignedUrl') &&
      syncSessionUserBody.split('resolveAvatarSignedUrl')[1]?.includes('sessionGenerationRef.current !== generation') === true &&
      finalizeLoginBody.includes('recordLoginActivity(') &&
      recordLoginCallSites.length === 1 &&
      loginWithCredentialsBody.includes('signInWithPassword') &&
      loginWithCredentialsBody.includes("profile.account_status !== 'approved'") &&
      loginWithCredentialsBody.includes('finalizeLoginWithActivity(') &&
      executeGlobalSignOutCodeOnly.includes('inFlightRef.current') &&
      signOutCallIndex !== -1 &&
      clearStorageCallIndex > signOutCallIndex &&
      executeGlobalSignOutCodeOnly.slice(signOutCallIndex).includes('finally'),
    'AuthContext restricts recordLoginActivity to finalizeLoginWithActivity, guards syncSessionUser, deduplicates logout, and clears storage in finally after signOut'
  );

  const activityCardSection =
    userProfileCode.split('aria-labelledby="account-activity-heading"')[1]?.split('</section>')[0] ||
    '';

  check(
    userProfileCode.includes('Account Activity History') &&
      userProfileCode.includes('fetchAccountActivityPage') &&
      userProfileCode.includes('DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE') &&
      userProfileCode.includes('account-activity-category') &&
      userProfileCode.includes('formatDateTimeIST') &&
      userProfileCode.includes('Retry') &&
      userProfileCode.includes('Previous') &&
      userProfileCode.includes('Next') &&
      userProfileCode.includes('Refresh') &&
      userProfileCode.includes("type: 'refresh'") &&
      userProfileCode.includes("type: 'mutation_refresh'") &&
      userProfileCode.includes("type: 'retry'") &&
      !activityCardSection.includes('overflow-y-auto') &&
      !activityCardSection.includes('overflow-y-scroll') &&
      !activityCardSection.includes('max-h-'),
    'UserProfilePage includes Account Activity card with shared page-size constant, reset-on-refresh/mutation, preserve-on-retry, and no nested scrollbar'
  );

  console.log('\n======================================================');
  console.log(`ACCOUNT ACTIVITY: ${passed} passed, ${failed} failed`);
  console.log('======================================================');

  if (failed > 0) {
    process.exit(1);
  }
}

runAccountActivityTests().catch((err) => {
  console.error('Account activity test execution failed:', err);
  process.exit(1);
});
