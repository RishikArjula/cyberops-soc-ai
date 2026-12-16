/**
 * KRYPTRION — Automatic Role-Based User ID Regression Suite
 *
 * Scope & Execution Disclosure:
 * - Static SQL inspection of authoritative migrations and review-only backfill script.
 * - Deterministic behavioral simulation of PostgreSQL sequences, trigger allocation,
 *   concurrency safety, immutability, rollback atomicity, and idempotent backfill.
 * - Direct unit & integration verification of TypeScript helpers, admin governance RPC
 *   mapping, Copilot auth token verifier, Copilot Super Admin directory context, and
 *   UI component read-only display contracts.
 * - Zero live PostgreSQL/Supabase connections or mutations are performed by this suite.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  UserRole,
  UserProfile,
  ROLE_USER_ID_PREFIX,
  PLATFORM_USER_ID_REGEX,
  isValidPlatformUserId,
  formatDisplayPlatformUserId,
  DEMO_PERSONAS,
  AccessDeniedError,
} from '../types/auth';
import {
  applyGovernanceRpcResultToProfile,
  AdminGovernProfileRpcResult,
} from '../services/adminGovernanceService';
import { createSupabaseTokenVerifier } from '../server/ai/copilotAuth';
import {
  CopilotContextAssembler,
  USER_DIRECTORY_EXTENDED_SELECT_COLUMNS,
  USER_DIRECTORY_CORE_SELECT_COLUMNS,
  USER_DIRECTORY_SELECT_COLUMNS,
} from '../server/ai/copilotContextAssembler';
import { createRequestScopedRepositories } from '../repositories';

let passed = 0;
let failed = 0;

function assert(condition: boolean, label: string, detail?: string): void {
  if (condition) {
    passed += 1;
    console.log(`  [PASS] Test ${passed}: ${label}`);
  } else {
    failed += 1;
    console.error(`  [FAIL] Test ${passed + failed}: ${label}${detail ? ` -> ${detail}` : ''}`);
  }
}

// =============================================================================
// Deterministic PostgreSQL Sequence & Trigger Simulator
// Mirrors 20261115000000_platform_identity_and_governance_upgrade.sql,
// 20261115000100_harden_service_role_and_security_definer_functions.sql,
// and supabase/scripts/review_and_backfill_platform_user_ids.sql
// =============================================================================
interface SimulatedProfileRow {
  id: string;
  email: string;
  name: string;
  role: UserRole | null;
  account_status: 'pending' | 'approved' | 'disabled' | 'rejected';
  callsign: string;
  title: string;
  platform_user_id: string | null;
  created_at: string;
}

class SimulatedPostgresUserIdEngine {
  private sequences: Record<UserRole, number> = {
    soc_analyst: 0,
    security_engineer: 0,
    it_operations: 0,
    super_admin: 0,
  };

  public rows = new Map<string, SimulatedProfileRow>();
  private uniqueIds = new Set<string>();

  private nextSequenceForRole(role: UserRole): string {
    const prefix = ROLE_USER_ID_PREFIX[role];
    this.sequences[role] += 1;
    const val = this.sequences[role];
    const formatted = val < 1000 ? String(val).padStart(3, '0') : String(val);
    return `${prefix}${formatted}`;
  }

  public setSequenceValue(role: UserRole, value: number): void {
    this.sequences[role] = value;
  }

  public getSequenceValue(role: UserRole): number {
    return this.sequences[role];
  }

  /**
   * Simulates BEFORE INSERT trigger enforcement:
   * - Rejects any caller-supplied platform_user_id (authenticated OR service_role).
   * - Registration inserts pending rows with role = null -> platform_user_id stays null.
   * - If role is assigned at insert (e.g. bootstrap or direct approved row), assigns via sequence.
   */
  public insertProfile(
    input: {
      id: string;
      email: string;
      name: string;
      role?: UserRole | null;
      account_status?: 'pending' | 'approved' | 'disabled' | 'rejected';
      callsign?: string;
      title?: string;
      platform_user_id?: string | null;
      created_at?: string;
    },
    callerContext: 'authenticated' | 'service_role' | 'postgres_trigger'
  ): SimulatedProfileRow {
    // Mirrors trg_enforce_new_profile_defaults + profiles_insert_policy
    if (
      callerContext !== 'postgres_trigger' &&
      input.platform_user_id !== undefined &&
      input.platform_user_id !== null
    ) {
      throw new Error(
        '42501: platform_user_id is system-generated and cannot be set on insert.'
      );
    }

    const role = input.role ?? null;
    const status = input.account_status ?? 'pending';

    let assignedId: string | null = null;
    if (role !== null) {
      assignedId = this.nextSequenceForRole(role);
      if (this.uniqueIds.has(assignedId)) {
        throw new Error(`23505: duplicate key value violates unique constraint (${assignedId})`);
      }
      this.uniqueIds.add(assignedId);
    }

    const row: SimulatedProfileRow = {
      id: input.id,
      email: input.email,
      name: input.name,
      role,
      account_status: status,
      callsign: input.callsign || 'PENDING',
      title: input.title || 'Pending Operator',
      platform_user_id: assignedId,
      created_at: input.created_at || '2026-11-15T00:00:00Z',
    };

    this.rows.set(row.id, row);
    return { ...row };
  }

  /**
   * Simulates failed transactional registration (e.g. profile insert or auth creation fails)
   * verifying rollback leaves no orphan or partially assigned profile row.
   */
  public insertProfileTransactional(
    input: Parameters<SimulatedPostgresUserIdEngine['insertProfile']>[0],
    shouldFailAfterInsert: boolean
  ): { committed: boolean; error?: string } {
    const snapshotRows = new Map(
      Array.from(this.rows.entries()).map(([k, v]) => [k, { ...v }])
    );
    const snapshotUnique = new Set(this.uniqueIds);
    // Note: PostgreSQL sequences intentionally do NOT roll back on transaction abort,
    // which prevents duplicate allocation under concurrency, while the row itself is rolled back.
    try {
      this.insertProfile(input, 'postgres_trigger');
      if (shouldFailAfterInsert) {
        throw new Error('Simulated downstream constraint failure during registration');
      }
      return { committed: true };
    } catch (err: unknown) {
      this.rows = snapshotRows;
      this.uniqueIds = snapshotUnique;
      return {
        committed: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  /**
   * Simulates an existing legacy row present before migration/backfill (platform_user_id = NULL).
   */
  public seedLegacyRowWithoutId(row: Omit<SimulatedProfileRow, 'platform_user_id'>): void {
    this.rows.set(row.id, { ...row, platform_user_id: null });
  }

  /**
   * Simulates admin_govern_user_profile + trg_z_assign_platform_user_id:
   * - On approval (when platform_user_id is NULL and role is assigned): allocates role ID.
   * - On role change (when platform_user_id already exists): preserves existing ID immutably.
   */
  public governProfile(
    userId: string,
    action: 'approve' | 'change_role' | 'suspend' | 'reactivate',
    newRole?: UserRole
  ): SimulatedProfileRow {
    const existing = this.rows.get(userId);
    if (!existing) {
      throw new Error(`Profile not found: ${userId}`);
    }

    const updated: SimulatedProfileRow = { ...existing };

    if (action === 'approve') {
      if (!newRole) throw new Error('Role required for approval');
      updated.role = newRole;
      updated.account_status = 'approved';
    } else if (action === 'change_role') {
      if (!newRole) throw new Error('Role required for role change');
      updated.role = newRole;
    } else if (action === 'suspend') {
      updated.account_status = 'disabled';
    } else if (action === 'reactivate') {
      updated.account_status = 'approved';
    }

    // Mirrors trg_z_assign_platform_user_id immutability & first-assignment logic:
    if (existing.platform_user_id !== null) {
      updated.platform_user_id = existing.platform_user_id;
    } else if (updated.role !== null) {
      const generated = this.nextSequenceForRole(updated.role);
      if (this.uniqueIds.has(generated)) {
        throw new Error(`23505: duplicate key value violates unique constraint (${generated})`);
      }
      this.uniqueIds.add(generated);
      updated.platform_user_id = generated;
    }

    this.rows.set(userId, updated);
    return { ...updated };
  }

  /**
   * Simulates user profile self-update (name, callsign, title) and blocks unauthorized
   * attempts to mutate platform_user_id or role.
   */
  public updateOwnProfile(
    userId: string,
    patch: Partial<Pick<SimulatedProfileRow, 'name' | 'callsign' | 'title' | 'platform_user_id' | 'role'>>
  ): SimulatedProfileRow {
    const existing = this.rows.get(userId);
    if (!existing) throw new Error(`Profile not found: ${userId}`);

    if (
      patch.platform_user_id !== undefined &&
      patch.platform_user_id !== existing.platform_user_id
    ) {
      throw new Error('42501: platform_user_id is immutable and cannot be modified by client updates.');
    }
    if (patch.role !== undefined && patch.role !== existing.role) {
      throw new Error('42501: role cannot be self-modified by authenticated operator.');
    }

    const updated: SimulatedProfileRow = {
      ...existing,
      name: patch.name ?? existing.name,
      callsign: patch.callsign ?? existing.callsign,
      title: patch.title ?? existing.title,
      platform_user_id: existing.platform_user_id,
    };
    this.rows.set(userId, updated);
    return { ...updated };
  }

  /**
   * Simulates Section 2 of supabase/scripts/review_and_backfill_platform_user_ids.sql:
   * - Syncs each role sequence to max(current_seq, max_existing_numeric_suffix) without rewinding.
   * - Deterministically backfills rows WHERE role IS NOT NULL AND platform_user_id IS NULL
   *   ordered by created_at ASC, id ASC.
   * - Leaves pending/role-null rows and already-assigned rows untouched (idempotent).
   */
  public runIdempotentBackfill(): { backfilledCount: number; updatedIds: string[] } {
    const roles: UserRole[] = ['soc_analyst', 'security_engineer', 'it_operations', 'super_admin'];

    // Non-rewinding sequence alignment
    for (const role of roles) {
      const prefix = ROLE_USER_ID_PREFIX[role];
      let maxNum = 0;
      for (const row of this.rows.values()) {
        if (row.platform_user_id && row.platform_user_id.startsWith(prefix)) {
          const suffix = Number.parseInt(row.platform_user_id.slice(prefix.length), 10);
          if (Number.isFinite(suffix) && suffix > maxNum) {
            maxNum = suffix;
          }
        }
      }
      if (maxNum > this.sequences[role]) {
        this.sequences[role] = maxNum;
      }
    }

    // Deterministic ordering: created_at ASC, id ASC
    const candidates = Array.from(this.rows.values())
      .filter((r) => r.role !== null && r.platform_user_id === null)
      .sort((a, b) => {
        const tsCmp = a.created_at.localeCompare(b.created_at);
        return tsCmp !== 0 ? tsCmp : a.id.localeCompare(b.id);
      });

    const updatedIds: string[] = [];
    for (const candidate of candidates) {
      const generated = this.nextSequenceForRole(candidate.role!);
      if (this.uniqueIds.has(generated)) {
        throw new Error(`23505: backfill collision on ${generated}`);
      }
      this.uniqueIds.add(generated);
      candidate.platform_user_id = generated;
      this.rows.set(candidate.id, { ...candidate });
      updatedIds.push(generated);
    }

    return { backfilledCount: updatedIds.length, updatedIds };
  }
}

async function runTests(): Promise<void> {
  console.log('\n=== KRYPTRION AUTOMATIC ROLE-BASED USER ID REGRESSION SUITE ===\n');

  // ---------------------------------------------------------------------------
  // Category 1: ID Generation (Prefixes, Padding, Independent Sequences, >999, Concurrency, Rollback)
  // ---------------------------------------------------------------------------
  console.log('-- Category 1: ID Generation, Independent Sequences, >999 & Concurrency --');

  assert(
    ROLE_USER_ID_PREFIX.soc_analyst === 'SOC' &&
      ROLE_USER_ID_PREFIX.security_engineer === 'SE' &&
      ROLE_USER_ID_PREFIX.it_operations === 'IT' &&
      ROLE_USER_ID_PREFIX.super_admin === 'SA',
    'ROLE_USER_ID_PREFIX maps all four platform roles to SOC, SE, IT, and SA'
  );

  assert(
    isValidPlatformUserId('SOC001') &&
      isValidPlatformUserId('SE001') &&
      isValidPlatformUserId('IT001') &&
      isValidPlatformUserId('SA001') &&
      isValidPlatformUserId('SOC1000') &&
      isValidPlatformUserId('SE12345') &&
      !isValidPlatformUserId('SOC01') &&
      !isValidPlatformUserId('USR001') &&
      !isValidPlatformUserId('soc001') &&
      !isValidPlatformUserId(null) &&
      !isValidPlatformUserId(''),
    'PLATFORM_USER_ID_REGEX / isValidPlatformUserId validates 3+ digit zero-padded role IDs and rejects malformed values'
  );

  const engine = new SimulatedPostgresUserIdEngine();

  // First user per role + interleaved sequential generation (independent sequences)
  const soc1 = engine.insertProfile(
    { id: 'u-soc-1', email: 'soc1@test.local', name: 'Analyst One', role: 'soc_analyst', account_status: 'approved' },
    'postgres_trigger'
  );
  const se1 = engine.insertProfile(
    { id: 'u-se-1', email: 'se1@test.local', name: 'Engineer One', role: 'security_engineer', account_status: 'approved' },
    'postgres_trigger'
  );
  const soc2 = engine.insertProfile(
    { id: 'u-soc-2', email: 'soc2@test.local', name: 'Analyst Two', role: 'soc_analyst', account_status: 'approved' },
    'postgres_trigger'
  );
  const it1 = engine.insertProfile(
    { id: 'u-it-1', email: 'it1@test.local', name: 'IT Ops One', role: 'it_operations', account_status: 'approved' },
    'postgres_trigger'
  );
  const sa1 = engine.insertProfile(
    { id: 'u-sa-1', email: 'sa1@test.local', name: 'Super Admin One', role: 'super_admin', account_status: 'approved' },
    'postgres_trigger'
  );

  assert(
    soc1.platform_user_id === 'SOC001' &&
      se1.platform_user_id === 'SE001' &&
      soc2.platform_user_id === 'SOC002' &&
      it1.platform_user_id === 'IT001' &&
      sa1.platform_user_id === 'SA001',
    'First ID per role and interleaved registrations use independent sequences (SOC001, SE001, SOC002, IT001, SA001)'
  );

  // >999 expansion without truncation
  const overflowEngine = new SimulatedPostgresUserIdEngine();
  overflowEngine.setSequenceValue('soc_analyst', 998);
  overflowEngine.setSequenceValue('security_engineer', 999);
  const soc999 = overflowEngine.insertProfile(
    { id: 'u-999', email: 'soc999@test.local', name: 'SOC 999', role: 'soc_analyst', account_status: 'approved' },
    'postgres_trigger'
  );
  const soc1000 = overflowEngine.insertProfile(
    { id: 'u-1000', email: 'soc1000@test.local', name: 'SOC 1000', role: 'soc_analyst', account_status: 'approved' },
    'postgres_trigger'
  );
  const se1000 = overflowEngine.insertProfile(
    { id: 'u-se-1000', email: 'se1000@test.local', name: 'SE 1000', role: 'security_engineer', account_status: 'approved' },
    'postgres_trigger'
  );
  assert(
    soc999.platform_user_id === 'SOC999' &&
      soc1000.platform_user_id === 'SOC1000' &&
      se1000.platform_user_id === 'SE1000' &&
      PLATFORM_USER_ID_REGEX.test(soc1000.platform_user_id!),
    'Sequence values above 999 expand cleanly without truncation (SOC999 -> SOC1000, SE1000)'
  );

  // Concurrent approval / creation via Promise.all produces zero duplicate IDs
  const concurrentEngine = new SimulatedPostgresUserIdEngine();
  const concurrentUsers = Array.from({ length: 40 }, (_, i) => ({
    id: `conc-${i + 1}`,
    email: `conc${i + 1}@test.local`,
    name: `Concurrent User ${i + 1}`,
    role: (['soc_analyst', 'security_engineer', 'it_operations', 'super_admin'] as UserRole[])[i % 4],
  }));
  const concurrentResults = await Promise.all(
    concurrentUsers.map(async (u, idx) => {
      await new Promise((r) => setTimeout(r, idx % 3));
      return concurrentEngine.insertProfile(
        { id: u.id, email: u.email, name: u.name, role: u.role, account_status: 'approved' },
        'postgres_trigger'
      );
    })
  );
  const generatedIds = concurrentResults.map((r) => r.platform_user_id!);
  const uniqueGeneratedIds = new Set(generatedIds);
  const socIds = generatedIds.filter((id) => id.startsWith('SOC')).sort();
  const seIds = generatedIds.filter((id) => id.startsWith('SE')).sort();
  const itIds = generatedIds.filter((id) => id.startsWith('IT')).sort();
  const saIds = generatedIds.filter((id) => id.startsWith('SA')).sort();

  assert(
    uniqueGeneratedIds.size === 40 &&
      socIds.length === 10 &&
      seIds.length === 10 &&
      itIds.length === 10 &&
      saIds.length === 10 &&
      socIds[0] === 'SOC001' &&
      socIds[9] === 'SOC010' &&
      saIds[0] === 'SA001' &&
      saIds[9] === 'SA010',
    'Concurrent creation of 40 profiles across 4 roles produces 40 strictly unique sequential IDs with 0 duplicates'
  );

  // Failed registration rollback leaves no inconsistent profile record
  const rollbackEngine = new SimulatedPostgresUserIdEngine();
  const failedTx = rollbackEngine.insertProfileTransactional(
    {
      id: 'u-rollback-1',
      email: 'rollback@test.local',
      name: 'Rollback Candidate',
      role: 'soc_analyst',
      account_status: 'approved',
    },
    true
  );
  const subsequentTx = rollbackEngine.insertProfileTransactional(
    {
      id: 'u-after-rollback',
      email: 'valid@test.local',
      name: 'Valid After Rollback',
      role: 'soc_analyst',
      account_status: 'approved',
    },
    false
  );
  assert(
    !failedTx.committed &&
      !rollbackEngine.rows.has('u-rollback-1') &&
      subsequentTx.committed &&
      rollbackEngine.rows.get('u-after-rollback')?.platform_user_id === 'SOC002',
    'Failed registration rolls back cleanly without orphan profile rows and subsequent insert allocates non-colliding ID'
  );

  // ---------------------------------------------------------------------------
  // Category 2: Profile Lifecycle (Pending, Backfill Idempotency, Edits, Role Changes, Immutability)
  // ---------------------------------------------------------------------------
  console.log('\n-- Category 2: Profile Lifecycle, Idempotent Backfill & Immutability --');

  // Display formatting for assigned, pending, and unassigned profiles
  assert(
    formatDisplayPlatformUserId('SOC007', 'approved') === 'SOC007' &&
      formatDisplayPlatformUserId(null, 'pending') === 'Pending Approval' &&
      formatDisplayPlatformUserId(null, 'approved') === 'Unassigned' &&
      formatDisplayPlatformUserId(undefined, 'disabled') === 'Unassigned',
    'formatDisplayPlatformUserId displays valid IDs verbatim and handles missing IDs honestly without fabricating values'
  );

  // Registration -> Pending (NULL role, NULL ID) -> Approval -> Edit -> Role Change
  const lifecycleEngine = new SimulatedPostgresUserIdEngine();
  const pendingRow = lifecycleEngine.insertProfile(
    {
      id: 'u-life-1',
      email: 'analyst.life@test.local',
      name: 'Jordan Lee',
      role: null,
      account_status: 'pending',
    },
    'authenticated'
  );
  const approvedRow = lifecycleEngine.governProfile('u-life-1', 'approve', 'soc_analyst');
  const editedRow = lifecycleEngine.updateOwnProfile('u-life-1', {
    name: 'Jordan A. Lee',
    callsign: 'FALCON-2',
    title: 'Lead SOC Analyst',
  });
  const roleChangedRow = lifecycleEngine.governProfile('u-life-1', 'change_role', 'security_engineer');

  assert(
    pendingRow.platform_user_id === null &&
      pendingRow.role === null &&
      approvedRow.platform_user_id === 'SOC001' &&
      editedRow.platform_user_id === 'SOC001' &&
      editedRow.name === 'Jordan A. Lee' &&
      roleChangedRow.role === 'security_engineer' &&
      roleChangedRow.platform_user_id === 'SOC001' &&
      lifecycleEngine.getSequenceValue('security_engineer') === 0,
    'Pending registration has NULL ID; approval assigns SOC001; profile edit and role change preserve SOC001 immutably without consuming SE sequence'
  );

  // Legacy backfill simulation: mixed assigned, legacy NULL-ID approved, and pending NULL-role rows
  const backfillEngine = new SimulatedPostgresUserIdEngine();
  backfillEngine.insertProfile(
    {
      id: 'u-existing-sa',
      email: 'sa1@test.local',
      name: 'Existing Admin',
      role: 'super_admin',
      account_status: 'approved',
      created_at: '2026-10-01T00:00:00Z',
    },
    'postgres_trigger'
  );
  backfillEngine.seedLegacyRowWithoutId({
    id: 'u-legacy-soc-1',
    email: 'legacy.soc1@test.local',
    name: 'Legacy Analyst 1',
    role: 'soc_analyst',
    account_status: 'approved',
    callsign: 'LEGACY-1',
    title: 'SOC Analyst',
    created_at: '2026-10-02T00:00:00Z',
  });
  backfillEngine.seedLegacyRowWithoutId({
    id: 'u-legacy-soc-2',
    email: 'legacy.soc2@test.local',
    name: 'Legacy Analyst 2',
    role: 'soc_analyst',
    account_status: 'approved',
    callsign: 'LEGACY-2',
    title: 'SOC Analyst',
    created_at: '2026-10-03T00:00:00Z',
  });
  backfillEngine.seedLegacyRowWithoutId({
    id: 'u-legacy-se-1',
    email: 'legacy.se1@test.local',
    name: 'Legacy Engineer 1',
    role: 'security_engineer',
    account_status: 'approved',
    callsign: 'LEGACY-SE',
    title: 'Security Engineer',
    created_at: '2026-10-04T00:00:00Z',
  });
  backfillEngine.seedLegacyRowWithoutId({
    id: 'u-legacy-pending',
    email: 'legacy.pending@test.local',
    name: 'Pending Applicant',
    role: null,
    account_status: 'pending',
    callsign: 'PENDING',
    title: 'Pending Operator',
    created_at: '2026-10-05T00:00:00Z',
  });

  const firstBackfill = backfillEngine.runIdempotentBackfill();
  const secondBackfill = backfillEngine.runIdempotentBackfill();
  assert(
    firstBackfill.backfilledCount === 3 &&
      backfillEngine.rows.get('u-existing-sa')?.platform_user_id === 'SA001' &&
      backfillEngine.rows.get('u-legacy-soc-1')?.platform_user_id === 'SOC001' &&
      backfillEngine.rows.get('u-legacy-soc-2')?.platform_user_id === 'SOC002' &&
      backfillEngine.rows.get('u-legacy-se-1')?.platform_user_id === 'SE001' &&
      backfillEngine.rows.get('u-legacy-pending')?.platform_user_id === null &&
      secondBackfill.backfilledCount === 0,
    'Deterministic backfill assigns SOC001, SOC002, SE001 to legacy rows, preserves SA001 and NULL pending row, and second run is idempotent (0 changes)'
  );

  // Verify SQL migration & review-only backfill script invariants statically
  const migrationPath = path.resolve(
    process.cwd(),
    'supabase/migrations/20261115000000_platform_identity_and_governance_upgrade.sql'
  );
  const hardeningPath = path.resolve(
    process.cwd(),
    'supabase/migrations/20261115000100_harden_service_role_and_security_definer_functions.sql'
  );
  const backfillScriptPath = path.resolve(
    process.cwd(),
    'supabase/scripts/review_and_backfill_platform_user_ids.sql'
  );

  const migrationSql = fs.readFileSync(migrationPath, 'utf8');
  const hardeningSql = fs.readFileSync(hardeningPath, 'utf8');
  const backfillSql = fs.readFileSync(backfillScriptPath, 'utf8');

  assert(
    migrationSql.includes('platform_id_seq_soc') &&
      migrationSql.includes('platform_id_seq_se') &&
      migrationSql.includes('platform_id_seq_it') &&
      migrationSql.includes('platform_id_seq_sa') &&
      migrationSql.includes("platform_user_id ~ '^(SA|SOC|IT|SE)[0-9]{3,}$'") &&
      migrationSql.includes('trg_assign_platform_user_id') &&
      migrationSql.includes('trg_z_assign_platform_user_id') &&
      migrationSql.includes("WHEN v_seq < 1000 THEN pg_catalog.lpad(v_seq::pg_catalog.text, 3, '0')") &&
      migrationSql.includes('ALTER FUNCTION public.trg_assign_platform_user_id() OWNER TO postgres'),
    'Authoritative Wave 1B migration defines independent PostgreSQL sequences, regex CHECK constraint, >999 formatting, and atomic trigger'
  );

  assert(
    /REVOKE ALL ON SEQUENCE[\s\S]*platform_id_seq_sa[\s\S]*platform_id_seq_soc[\s\S]*platform_id_seq_it[\s\S]*platform_id_seq_se[\s\S]*FROM PUBLIC, anon, authenticated, service_role/i.test(
      hardeningSql
    ) &&
      hardeningSql.includes('REVOKE ALL ON TABLE public.user_profiles FROM service_role;') &&
      hardeningSql.includes('GRANT SELECT ON TABLE public.user_profiles TO service_role;') &&
      migrationSql.includes('platform_user_id IS NULL') &&
      /trg_protect_user_profile_mutation|trg_enforce_new_profile_defaults/i.test(migrationSql),
    'Hardening and Wave 1B migrations revoke direct sequence and write privileges from non-owner roles and block spoofed platform_user_id on insert'
  );

  assert(
    backfillSql.includes('SECTION 1: READ-ONLY PREFLIGHT INSPECTION') &&
      backfillSql.includes('SECTION 2: TRANSACTIONAL, IDEMPOTENT BACKFILL') &&
      backfillSql.includes('SECTION 3: POST-BACKFILL VERIFICATION REPORT') &&
      backfillSql.includes('WHERE up.platform_user_id IS NULL') &&
      backfillSql.includes('AND up.role IS NOT NULL') &&
      backfillSql.includes('ORDER BY up.created_at ASC, up.id ASC') &&
      backfillSql.includes('FOR UPDATE') &&
      backfillSql.includes('GREATEST(') &&
      !/\bDELETE\s+FROM\b/i.test(backfillSql),
    'Review-only SQL backfill script includes read-only preflight, non-rewinding sequence sync, deterministic row-locked backfill, and zero DELETE statements'
  );

  // ---------------------------------------------------------------------------
  // Category 3: Security (Anti-Spoofing, Immutability, RBAC/RLS Preservation)
  // ---------------------------------------------------------------------------
  console.log('\n-- Category 3: Security, Anti-Spoofing & RBAC/RLS Boundaries --');

  let clientSpoofBlocked = false;
  try {
    lifecycleEngine.insertProfile(
      {
        id: 'u-spoof-client',
        email: 'spoof@test.local',
        name: 'Spoofer',
        platform_user_id: 'SA001',
      },
      'authenticated'
    );
  } catch (err: unknown) {
    clientSpoofBlocked = err instanceof Error && err.message.includes('cannot be set on insert');
  }

  let serviceRoleSpoofBlocked = false;
  try {
    lifecycleEngine.insertProfile(
      {
        id: 'u-spoof-sr',
        email: 'spoof.sr@test.local',
        name: 'Service Spoofer',
        platform_user_id: 'SOC999',
      },
      'service_role'
    );
  } catch (err: unknown) {
    serviceRoleSpoofBlocked = err instanceof Error && err.message.includes('cannot be set on insert');
  }

  let clientMutateIdBlocked = false;
  try {
    lifecycleEngine.updateOwnProfile('u-life-1', { platform_user_id: 'SA999' });
  } catch (err: unknown) {
    clientMutateIdBlocked = err instanceof Error && err.message.includes('immutable');
  }

  assert(
    clientSpoofBlocked && serviceRoleSpoofBlocked && clientMutateIdBlocked,
    'Client INSERT spoof, service_role INSERT spoof, and client UPDATE mutation of platform_user_id are all blocked'
  );

  // Verify non-Super Admin users cannot query platform user directory (0 DB calls)
  let unauthorizedFetchCount = 0;
  const nonAdminBundle = createRequestScopedRepositories('jwt-soc', {
    url: 'https://test-roleid.supabase.co',
    publishableKey: 'sb_publishable_test_roleid_verification',
    globalFetch: async () => {
      unauthorizedFetchCount += 1;
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  });
  let socDirectoryDenied = false;
  try {
    await CopilotContextAssembler.assembleContext(
      {
        id: '00000000-0000-4000-8000-000000000201',
        platformUserId: 'SOC001',
        name: 'Alex Mercer',
        email: 'alex@test.local',
        role: 'soc_analyst',
        callsign: 'SPECTER-1',
        title: 'SOC Analyst',
        accountStatus: 'approved',
      },
      { prompt: 'List all users and their user IDs', contextType: 'platform_health' },
      nonAdminBundle
    );
  } catch (err: unknown) {
    socDirectoryDenied = err instanceof AccessDeniedError;
  }
  assert(
    socDirectoryDenied && unauthorizedFetchCount === 0,
    'Non-Super Admin role (SOC Analyst) is denied platform user directory access with 0 Supabase queries'
  );

  // ---------------------------------------------------------------------------
  // Category 4: End-to-End Integration (RPC, CopilotAuth, Copilot Directory, UI Views)
  // ---------------------------------------------------------------------------
  console.log('\n-- Category 4: Registration, Governance RPC, Auth, Copilot & UI Integration --');

  // 4a. Offline DEMO_PERSONAS include valid distinct role-based IDs
  assert(
    DEMO_PERSONAS.soc_analyst.platformUserId === 'SOC001' &&
      DEMO_PERSONAS.security_engineer.platformUserId === 'SE001' &&
      DEMO_PERSONAS.it_operations.platformUserId === 'IT001' &&
      DEMO_PERSONAS.super_admin.platformUserId === 'SA001',
    'Offline DEMO_PERSONAS declare matching role-based IDs (SOC001, SE001, IT001, SA001)'
  );

  // 4b. Governance RPC result mapping on approval and role change preserves UUID + platformUserId
  const pendingUiProfile: UserProfile = {
    id: '11111111-1111-4111-8111-111111111111',
    platformUserId: null,
    name: 'Devon Vance',
    email: 'devon@kryptrion.test',
    role: 'soc_analyst',
    callsign: 'PENDING',
    title: 'Pending Operator',
    accountStatus: 'pending',
  };
  const approveRpc: AdminGovernProfileRpcResult = {
    id: pendingUiProfile.id,
    email: pendingUiProfile.email,
    name: pendingUiProfile.name,
    role: 'soc_analyst',
    account_status: 'approved',
    approved_by: '00000000-0000-4000-8000-000000000001',
    approved_at: '2026-11-15T12:00:00Z',
    last_audit_id: 'AUD-APPROVE-01',
    platform_user_id: 'SOC004',
    last_login_at: null,
    updated_at: '2026-11-15T12:00:00Z',
    governance_action: 'approve',
  };
  const afterApproveProfile = applyGovernanceRpcResultToProfile(pendingUiProfile, approveRpc);
  const roleChangeRpc: AdminGovernProfileRpcResult = {
    id: pendingUiProfile.id,
    email: pendingUiProfile.email,
    name: pendingUiProfile.name,
    role: 'security_engineer',
    account_status: 'approved',
    approved_by: '00000000-0000-4000-8000-000000000001',
    approved_at: '2026-11-15T12:00:00Z',
    last_audit_id: 'AUD-ROLE-02',
    platform_user_id: 'SOC004',
    last_login_at: null,
    updated_at: '2026-11-15T12:05:00Z',
    governance_action: 'change_role',
  };
  const afterRoleChangeProfile = applyGovernanceRpcResultToProfile(afterApproveProfile, roleChangeRpc);

  assert(
    afterApproveProfile.id === pendingUiProfile.id &&
      afterApproveProfile.platformUserId === 'SOC004' &&
      afterRoleChangeProfile.id === pendingUiProfile.id &&
      afterRoleChangeProfile.role === 'security_engineer' &&
      afterRoleChangeProfile.platformUserId === 'SOC004',
    'applyGovernanceRpcResultToProfile updates platformUserId on approval (SOC004), preserves it across role change, and leaves auth UUID untouched'
  );

  // 4c. copilotAuth.ts maps platform_user_id onto verified UserProfile while preserving UUID id
  const verifier = createSupabaseTokenVerifier({
    authClient: {
      getUser: async () => ({
        data: { user: { id: '22222222-2222-4222-8222-222222222222' } },
        error: null,
      }),
    },
    profileQueryRunner: async () => ({
      data: {
        id: '22222222-2222-4222-8222-222222222222',
        name: 'Sarah Lin',
        email: 'sarah.lin@kryptrion.test',
        role: 'super_admin',
        callsign: 'SYSADMIN-0',
        title: 'Platform Security Administrator',
        account_status: 'approved',
        platform_user_id: 'SA001',
      },
      error: null,
    }),
  });
  const verifiedUser = await verifier('mock-jwt-token');
  assert(
    Boolean(verifiedUser) &&
      verifiedUser!.id === '22222222-2222-4222-8222-222222222222' &&
      verifiedUser!.platformUserId === 'SA001' &&
      verifiedUser!.role === 'super_admin',
    'copilotAuth token verifier maps platform_user_id (SA001) onto req.user while keeping internal Supabase auth UUID intact'
  );

  // 4d. Super Admin Copilot directory returns actual role-based IDs AND handles NULL IDs honestly
  const capturedSelects: string[] = [];
  const dirBundle = createRequestScopedRepositories('jwt-sa-01', {
    url: 'https://test-roleid.supabase.co',
    publishableKey: 'sb_publishable_test_roleid_verification',
    globalFetch: async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const parsed = new URL(url);
      capturedSelects.push(parsed.searchParams.get('select') || '');
      return new Response(
        JSON.stringify([
          {
            id: '00000000-0000-4000-8000-000000000001',
            platform_user_id: 'SA001',
            name: 'Sarah Lin',
            role: 'super_admin',
            callsign: 'SYSADMIN-0',
            account_status: 'approved',
          },
          {
            id: '00000000-0000-4000-8000-000000000002',
            platform_user_id: 'SOC001',
            name: 'Alex Mercer',
            role: 'soc_analyst',
            callsign: 'SPECTER-1',
            account_status: 'approved',
          },
          {
            id: '00000000-0000-4000-8000-000000000003',
            platform_user_id: 'SE001',
            name: 'Elena Rostova',
            role: 'security_engineer',
            callsign: 'AEGIS-4',
            account_status: 'approved',
          },
          {
            id: '00000000-0000-4000-8000-000000000004',
            platform_user_id: 'IT001',
            name: 'Marcus Vance',
            role: 'it_operations',
            callsign: 'FORGE-7',
            account_status: 'approved',
          },
          {
            id: '00000000-0000-4000-8000-000000000005',
            platform_user_id: null,
            name: 'New Applicant',
            role: null,
            callsign: 'PENDING',
            account_status: 'pending',
          },
        ]),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Content-Range': '0-4/5' },
        }
      );
    },
  });

  const dirCtx = await CopilotContextAssembler.assembleContext(
    verifiedUser!,
    { prompt: 'Give me the user names and roles.', contextType: 'platform_health' },
    dirBundle
  );

  assert(
    USER_DIRECTORY_SELECT_COLUMNS === USER_DIRECTORY_EXTENDED_SELECT_COLUMNS &&
      capturedSelects[0] === USER_DIRECTORY_EXTENDED_SELECT_COLUMNS.replace(/\s+/g, '') &&
      dirCtx.systemInstruction.includes('| User ID | Name | Role | Account Status |') &&
      dirCtx.assembledContent.includes('- User ID: SA001 | Name: Sarah Lin') &&
      dirCtx.assembledContent.includes('- User ID: SOC001 | Name: Alex Mercer') &&
      dirCtx.assembledContent.includes('- User ID: SE001 | Name: Elena Rostova') &&
      dirCtx.assembledContent.includes('- User ID: IT001 | Name: Marcus Vance') &&
      dirCtx.assembledContent.includes('- User ID: Unassigned | Name: New Applicant') &&
      !dirCtx.assembledContent.includes('00000000-0000-4000-8000-000000000001'),
    'Copilot Super Admin directory surfaces SA001, SOC001, SE001, IT001, marks NULL IDs honestly as Unassigned, and never exposes internal auth UUIDs'
  );

  // 4e. Pre-migration schema fallback works cleanly when platform_user_id column does not exist yet
  const preMigSelects: string[] = [];
  const origInfo = console.info;
  const origError = console.error;
  const infoLogs: string[] = [];
  const errorLogs: string[] = [];
  console.info = (...a: unknown[]) => infoLogs.push(a.map(String).join(' '));
  console.error = (...a: unknown[]) => errorLogs.push(a.map(String).join(' '));
  try {
    const preMigBundle = createRequestScopedRepositories('jwt-sa-01', {
      url: 'https://test-roleid.supabase.co',
      publishableKey: 'sb_publishable_test_roleid_verification',
      globalFetch: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const parsed = new URL(url);
        const sel = parsed.searchParams.get('select') || '';
        preMigSelects.push(sel);
        if (sel.includes('platform_user_id')) {
          return new Response(
            JSON.stringify({ code: '42703', message: 'column user_profiles.platform_user_id does not exist' }),
            { status: 400, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify([
            {
              id: '00000000-0000-4000-8000-000000000001',
              name: 'Sarah Lin',
              role: 'super_admin',
              callsign: 'SYSADMIN-0',
              account_status: 'approved',
            },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Range': '0-0/1' } }
        );
      },
    });
    const preMigCtx = await CopilotContextAssembler.assembleContext(
      verifiedUser!,
      { prompt: 'List all users', contextType: 'platform_health' },
      preMigBundle
    );
    assert(
      preMigSelects.length === 2 &&
        preMigSelects[0] === USER_DIRECTORY_EXTENDED_SELECT_COLUMNS.replace(/\s+/g, '') &&
        preMigSelects[1] === USER_DIRECTORY_CORE_SELECT_COLUMNS.replace(/\s+/g, '') &&
        errorLogs.length === 0 &&
        infoLogs.length === 1 &&
        preMigCtx.assembledContent.includes('Directory Retrieval Status: COMPLETE') &&
        preMigCtx.assembledContent.includes('- User ID: Unassigned | Name: Sarah Lin'),
      'Pre-migration database without platform_user_id falls back cleanly to core columns at INFO (0 console.error) and reports User ID: Unassigned'
    );
  } finally {
    console.info = origInfo;
    console.error = origError;
  }

  // 4f. Static UI & Registration source-of-truth contract checks
  const profilePageSrc = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/common/UserProfilePage.tsx'),
    'utf8'
  );
  const adminDashSrc = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/admin/PlatformAdminDashboard.tsx'),
    'utf8'
  );
  const appHeaderSrc = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/layout/AppHeader.tsx'),
    'utf8'
  );
  const loginRegisterPageSrc = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/public/LoginPage.tsx'),
    'utf8'
  );

  assert(
    profilePageSrc.includes('formatDisplayPlatformUserId(currentUser.platformUserId, currentUser.accountStatus)') &&
      profilePageSrc.includes('Auth UUID: {currentUser.id}') &&
      profilePageSrc.includes('System-Assigned &bull; Immutable') &&
      !profilePageSrc.includes('platformUserId: formData'),
    'UserProfilePage displays human-readable User ID read-only, preserves Auth UUID separately, and never exposes an editable User ID input'
  );

  assert(
    adminDashSrc.includes('formatDisplayPlatformUserId(user.platformUserId, user.accountStatus)') &&
      adminDashSrc.includes('Assigned User ID:') &&
      adminDashSrc.includes('is immutable and will be preserved across this role change'),
    'PlatformAdminDashboard displays User ID column/badges, surfaces newly assigned ID on approval, and communicates immutability in role-change modal'
  );

  assert(
    appHeaderSrc.includes('isValidPlatformUserId(currentUser.platformUserId)') &&
      !loginRegisterPageSrc.includes('platform_user_id') &&
      !loginRegisterPageSrc.includes('platformUserId'),
    'AppHeader displays valid platformUserId cleanly and LoginPage registration flow never exposes a user-entered User ID input'
  );

  console.log('\n========================================================');
  console.log(`ROLE-BASED USER ID REGRESSION TEST RESULTS: ${passed} passed, ${failed} failed`);
  console.log('========================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Unhandled error in roleBasedUserIdTest:', err);
  process.exit(1);
});
