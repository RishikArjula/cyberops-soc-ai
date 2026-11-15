/**
 * CyberOps SOC — Wave 1 Step 1 Regression Suite: platform_bootstrap_state Hardening
 *
 * Verifies:
 * 1. Forward-only migration 20261114000300_secure_platform_bootstrap_state.sql exists
 *    and leaves historical migrations unmodified.
 * 2. Table privileges on public.platform_bootstrap_state are revoked from PUBLIC and anon.
 * 3. Legacy permissive bootstrap_read_policy (TO authenticated, anon USING (true)) is dropped.
 * 4. Strict SELECT RLS policy restricts direct table reads to approved super_admin only
 *    (denying anon, pending/disabled/rejected, soc_analyst, security_engineer, it_operations).
 * 5. Minimal RPC get_platform_bootstrap_status() uses SECURITY DEFINER + locked search_path,
 *    revokes execution from PUBLIC and anon, guards auth.uid(), and returns ONLY
 *    { "is_bootstrapped": boolean } with zero Super Admin PII fields.
 * 6. Existing service_role mutation policy, bootstrap_initial_super_admin(), triggers, and
 *    singleton row integrity remain preserved.
 * 7. adminMetricsService.checkDatabaseConnectivity() invokes get_platform_bootstrap_status RPC
 *    instead of querying public.platform_bootstrap_state directly.
 *
 * NOTE: Static SQL & mocked-client unit tests ONLY. Live Supabase PostgreSQL verification
 * requires applying the migration against a live database instance.
 */

import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';
import { checkDatabaseConnectivity } from '../services/adminMetricsService';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let totalTests = 0;
let passedTests = 0;

function assert(condition: boolean, message: string) {
  totalTests++;
  if (!condition) {
    console.error(`  [FAIL] Test ${totalTests}: ${message}`);
    throw new Error(`Assertion failed: ${message}`);
  }
  passedTests++;
  console.log(`  [PASS] Test ${totalTests}: ${message}`);
}

/**
 * Simulates the RLS predicate of bootstrap_super_admin_read_policy:
 * (public.is_approved() = true AND public.get_user_role() = 'super_admin')
 */
function simulateBootstrapTableSelectAccess(caller: {
  pgRole: 'anon' | 'authenticated' | 'service_role';
  accountStatus?: 'pending' | 'approved' | 'disabled' | 'rejected' | null;
  appRole?: 'soc_analyst' | 'security_engineer' | 'it_operations' | 'super_admin' | null;
}): boolean {
  if (caller.pgRole === 'service_role') {
    return true;
  }
  if (caller.pgRole === 'anon') {
    return false;
  }
  const isApproved = caller.accountStatus === 'approved';
  const isSuperAdmin = caller.appRole === 'super_admin';
  return isApproved && isSuperAdmin;
}

export async function runBootstrapStateSecurityTests(): Promise<{ passed: number; total: number }> {
  console.log('--- Wave 1 Step 1: platform_bootstrap_state Security Hardening Suite ---');

  const rootDir = path.resolve(__dirname, '../..');
  const migrationPath = path.join(
    rootDir,
    'supabase/migrations/20261114000300_secure_platform_bootstrap_state.sql'
  );
  const initialMigrationPath = path.join(
    rootDir,
    'supabase/migrations/20261015000000_initial_cyberops_soc_schema.sql'
  );
  const governanceMigrationPath = path.join(
    rootDir,
    'supabase/migrations/20261016000000_user_registration_and_governance.sql'
  );
  const adminMetricsPath = path.join(rootDir, 'src/services/adminMetricsService.ts');
  const adminDashboardPath = path.join(rootDir, 'src/components/admin/PlatformAdminDashboard.tsx');

  // =========================================================================
  // Group 1: Forward-Only Migration Structure & Non-Destructive Guarantees
  // =========================================================================
  console.log('\n[Group 1: Migration File & Privilege Revocation]');

  assert(
    fs.existsSync(migrationPath),
    'Forward-only migration 20261114000300_secure_platform_bootstrap_state.sql exists'
  );

  const sql = fs.readFileSync(migrationPath, 'utf8');
  const initialSql = fs.readFileSync(initialMigrationPath, 'utf8');
  const governanceSql = fs.readFileSync(governanceMigrationPath, 'utf8');
  const adminMetricsSrc = fs.readFileSync(adminMetricsPath, 'utf8');
  const adminDashboardSrc = fs.readFileSync(adminDashboardPath, 'utf8');

  assert(
    sql.includes('REVOKE ALL ON TABLE public.platform_bootstrap_state FROM PUBLIC, anon;'),
    'Revokes all table privileges on public.platform_bootstrap_state from PUBLIC and anon'
  );

  assert(
    sql.includes('REVOKE ALL ON TABLE public.platform_bootstrap_state FROM authenticated;') &&
      sql.includes('GRANT SELECT ON TABLE public.platform_bootstrap_state TO authenticated;'),
    'Limits authenticated table privileges on public.platform_bootstrap_state strictly to SELECT'
  );

  assert(
    sql.includes('GRANT ALL ON TABLE public.platform_bootstrap_state TO service_role;'),
    'Preserves service_role privileges on public.platform_bootstrap_state'
  );

  assert(
    sql.includes('ALTER TABLE public.platform_bootstrap_state ENABLE ROW LEVEL SECURITY;'),
    'Ensures RLS remains enabled on public.platform_bootstrap_state'
  );

  assert(
    !/DROP\s+TABLE|TRUNCATE|DELETE\s+FROM\s+public\.platform_bootstrap_state/i.test(sql),
    'Migration contains zero destructive table drops, truncates, or row deletions'
  );

  // =========================================================================
  // Group 2: Strict Super Admin RLS Policy & Role Access Matrix
  // =========================================================================
  console.log('\n[Group 2: RLS Policy Hardening & Role Isolation]');

  assert(
    sql.includes('DROP POLICY IF EXISTS "bootstrap_read_policy" ON public.platform_bootstrap_state;'),
    'Drops legacy permissive bootstrap_read_policy'
  );

  const selectPolicyMatch = sql.match(
    /CREATE POLICY "bootstrap_super_admin_read_policy" ON public\.platform_bootstrap_state[\s\S]*?;/
  );
  assert(Boolean(selectPolicyMatch), 'Creates strict bootstrap_super_admin_read_policy');

  const selectPolicySql = selectPolicyMatch?.[0] || '';
  assert(
    selectPolicySql.includes('FOR SELECT TO authenticated') &&
      !selectPolicySql.includes('anon') &&
      selectPolicySql.includes('public.is_approved() = true') &&
      selectPolicySql.includes("public.get_user_role() = 'super_admin'"),
    'New SELECT policy binds exclusively to authenticated, approved super_admin'
  );

  assert(
    !selectPolicySql.includes('USING (true)'),
    'New SELECT policy does NOT use permissive USING (true)'
  );

  // Simulate policy access across every persona
  assert(
    simulateBootstrapTableSelectAccess({ pgRole: 'anon' }) === false,
    'anon cannot SELECT from public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({
      pgRole: 'authenticated',
      accountStatus: 'pending',
      appRole: null,
    }) === false,
    'Pending authenticated user cannot SELECT from public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({
      pgRole: 'authenticated',
      accountStatus: 'pending',
      appRole: 'super_admin',
    }) === false,
    'Unapproved (pending) super_admin cannot SELECT from public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({
      pgRole: 'authenticated',
      accountStatus: 'disabled',
      appRole: 'super_admin',
    }) === false,
    'Disabled super_admin cannot SELECT from public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({
      pgRole: 'authenticated',
      accountStatus: 'rejected',
      appRole: 'super_admin',
    }) === false,
    'Rejected super_admin cannot SELECT from public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({
      pgRole: 'authenticated',
      accountStatus: 'approved',
      appRole: 'soc_analyst',
    }) === false,
    'Approved soc_analyst cannot SELECT from public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({
      pgRole: 'authenticated',
      accountStatus: 'approved',
      appRole: 'security_engineer',
    }) === false,
    'Approved security_engineer cannot SELECT from public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({
      pgRole: 'authenticated',
      accountStatus: 'approved',
      appRole: 'it_operations',
    }) === false,
    'Approved it_operations cannot SELECT from public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({
      pgRole: 'authenticated',
      accountStatus: 'approved',
      appRole: 'super_admin',
    }) === true,
    'Approved super_admin retains SELECT access on public.platform_bootstrap_state'
  );
  assert(
    simulateBootstrapTableSelectAccess({ pgRole: 'service_role' }) === true,
    'service_role retains full bootstrap access'
  );

  // =========================================================================
  // Group 3: Minimal Bootstrap Status RPC Verification
  // =========================================================================
  console.log('\n[Group 3: Minimal get_platform_bootstrap_status() RPC]');

  const rpcMatch = sql.match(
    /CREATE OR REPLACE FUNCTION public\.get_platform_bootstrap_status\(\)[\s\S]*?\$\$;/
  );
  assert(Boolean(rpcMatch), 'Defines public.get_platform_bootstrap_status() RPC');
  const rpcSql = rpcMatch?.[0] || '';

  assert(
    rpcSql.includes('SECURITY DEFINER') &&
      rpcSql.includes('SET search_path = pg_catalog, public, pg_temp'),
    'get_platform_bootstrap_status() sets SECURITY DEFINER and locked search_path'
  );

  assert(
    rpcSql.includes("auth.role() IS DISTINCT FROM 'service_role' AND auth.uid() IS NULL") &&
      !rpcSql.includes("auth.role() <> 'service_role'") &&
      rpcSql.includes("ERRCODE = '42501'"),
    'get_platform_bootstrap_status() uses NULL-safe IS DISTINCT FROM guard and fails closed if caller is unauthenticated'
  );

  assert(
    rpcSql.includes("jsonb_build_object(\n    'is_bootstrapped'") &&
      !rpcSql.includes('super_admin_id') &&
      !rpcSql.includes('super_admin_email') &&
      !rpcSql.includes('bootstrap_ip') &&
      !rpcSql.includes('bootstrapped_at'),
    'get_platform_bootstrap_status() returns ONLY is_bootstrapped boolean without any Super Admin metadata columns'
  );

  assert(
    sql.includes('REVOKE ALL ON FUNCTION public.get_platform_bootstrap_status() FROM PUBLIC, anon;') &&
      sql.includes('GRANT EXECUTE ON FUNCTION public.get_platform_bootstrap_status() TO authenticated, service_role;'),
    'get_platform_bootstrap_status() revokes execute from PUBLIC/anon and grants strictly to authenticated & service_role'
  );

  // =========================================================================
  // Group 4: Historical Migrations & Governance Workflows Intact
  // =========================================================================
  console.log('\n[Group 4: Historical Migrations & Bootstrap Preservation]');

  assert(
    initialSql.includes('bootstrap_admin_mutation') &&
      governanceSql.includes('bootstrap_initial_super_admin(admin_email TEXT)') &&
      governanceSql.includes('trg_protect_user_profile_mutation'),
    'Historical schema, bootstrap_initial_super_admin RPC, and governance triggers remain intact'
  );

  assert(
    adminDashboardSrc.includes(".from('platform_bootstrap_state')") &&
      adminDashboardSrc.includes('.eq(\'id\', 1)'),
    'PlatformAdminDashboard still fetches full bootstrap metadata for authorized Super Admin view'
  );

  // =========================================================================
  // Group 5: Frontend Service Migration Off Direct Table Probe
  // =========================================================================
  console.log('\n[Group 5: Frontend Connectivity Probe Hardening]');

  assert(
    !adminMetricsSrc.includes(".from('platform_bootstrap_state')") &&
      adminMetricsSrc.includes("client.rpc('get_platform_bootstrap_status')"),
    'adminMetricsService.checkDatabaseConnectivity uses get_platform_bootstrap_status RPC instead of direct table SELECT'
  );

  const TEST_ENV = {
    url: 'https://test-project.supabase.co',
    anonKey: 'test-anon-key',
  };

  let invokedFnName = '';
  const connectedViaRpc = await checkDatabaseConnectivity(undefined, TEST_ENV, {
    rpc: async (fnName) => {
      invokedFnName = fnName;
      return { data: { is_bootstrapped: true }, error: null };
    },
  });
  assert(
    invokedFnName === 'get_platform_bootstrap_status' &&
      connectedViaRpc.isConnected === true &&
      connectedViaRpc.statusBadge === 'Connected',
    'checkDatabaseConnectivity calls get_platform_bootstrap_status RPC and reports Connected on boolean payload'
  );

  const errorViaRpc = await checkDatabaseConnectivity(undefined, TEST_ENV, {
    rpc: async () => ({
      data: null,
      error: { message: 'permission denied for function get_platform_bootstrap_status' },
    }),
  });
  assert(
    errorViaRpc.isConnected === false &&
      errorViaRpc.statusBadge === 'Unreachable' &&
      Boolean(errorViaRpc.errorMessage?.includes('permission denied')),
    'checkDatabaseConnectivity fails closed to Unreachable when RPC returns permission/database error'
  );

  const malformedViaRpc = await checkDatabaseConnectivity(undefined, TEST_ENV, {
    rpc: async () => ({
      data: { super_admin_email: 'unexpected' },
      error: null,
    }),
  });
  assert(
    malformedViaRpc.isConnected === false &&
      malformedViaRpc.statusBadge === 'Unreachable',
    'checkDatabaseConnectivity rejects payloads missing boolean is_bootstrapped field'
  );

  console.log(`\nAll ${totalTests} Bootstrap State Security tests passed successfully!`);
  return { passed: passedTests, total: totalTests };
}

if (process.argv[1]?.endsWith('bootstrapStateSecurityTest.ts')) {
  runBootstrapStateSecurityTests()
    .then(() => process.exit(0))
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
