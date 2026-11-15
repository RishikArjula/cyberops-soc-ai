/**
 * KRYPTRION — Wave 1B Stage 1 Automated Security & SQL Compatibility Verification Suite
 *
 * Strictly separates:
 *   Part A — Static SQL syntax, grammar-keyword, privilege, constraint, lock-order,
 *            and search_path verification on 20261115000000_platform_identity_and_governance_upgrade.sql.
 *   Part B — Deterministic TypeScript behavioral simulation of the 20+ security,
 *            identity, last-login, lock-ordering, and non-rewinding backfill scenarios.
 *
 * NOTE: Static SQL & TypeScript simulation ONLY. Actual PostgreSQL execution and
 * integration tests against a live/container PostgreSQL engine remain required before
 * deployment authorization.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

type AppRole = 'super_admin' | 'soc_analyst' | 'it_operations' | 'security_engineer';
type AccountStatus = 'pending' | 'approved' | 'disabled' | 'rejected';
type PgRole = 'anon' | 'authenticated' | 'service_role' | 'postgres';
type GovernanceAction =
  | 'approve'
  | 'reject'
  | 'change_role'
  | 'suspend'
  | 'deactivate'
  | 'reactivate';

interface SimProfile {
  id: string;
  email: string;
  name: string;
  role: AppRole | null;
  account_status: AccountStatus;
  callsign: string | null;
  title: string | null;
  avatar_url: string | null;
  approved_by: string | null;
  approved_at: string | null;
  last_audit_id: string | null;
  platform_user_id: string | null;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
}

interface SimAuditLog {
  id: string;
  audit_category: 'platform' | 'operational';
  actor_id: string | null;
  actor_name: string;
  actor_role: AppRole | 'system';
  action_type: string;
  target_resource: string;
  justification: string;
  status: 'SUCCESS' | 'FAILED';
  metadata: Record<string, unknown>;
}

interface SimActivityRow {
  id: string;
  user_id: string | null;
  event_type: string;
  event_category: 'account_lifecycle' | 'profile' | 'security' | 'session';
  event_status: 'success' | 'failure';
  event_description: string;
  metadata: Record<string, unknown>;
  is_anonymized: boolean;
  created_at: string;
}

interface SimAuthUser {
  id: string;
  email: string;
  last_sign_in_at: string | null;
}

interface CallContext {
  pgRole: PgRole;
  authUid: string | null;
  sessionUser?: string;
}

/**
 * Deterministic in-memory model mirroring Stage 1 SQL logic for behavioral scenarios.
 */
class SimulatedPlatformDatabase {
  profiles = new Map<string, SimProfile>();
  auditLogs: SimAuditLog[] = [];
  accountActivity: SimActivityRow[] = [];
  authUsers = new Map<string, SimAuthUser>();
  bootstrapState = { id: 1, is_bootstrapped: false };

  sequences: Record<AppRole, { val: number; isCalled: boolean }> = {
    super_admin: { val: 1, isCalled: false },
    soc_analyst: { val: 1, isCalled: false },
    it_operations: { val: 1, isCalled: false },
    security_engineer: { val: 1, isCalled: false },
  };

  private clockCounter = 1000;
  private uuidCounter = 1;

  private nextIsoTime(): string {
    this.clockCounter += 1;
    return `2026-11-15T12:00:${String(this.clockCounter % 60).padStart(2, '0')}.${String(this.clockCounter).padStart(3, '0')}Z`;
  }

  private nextUuid(prefix: string): string {
    const num = String(this.uuidCounter++).padStart(4, '0');
    return `00000000-0000-4000-8000-${prefix}${num}`;
  }

  private isTrustedDbSession(ctx: CallContext): boolean {
    return (
      (ctx.sessionUser === 'postgres' || ctx.sessionUser === 'supabase_admin') &&
      ctx.authUid === null &&
      ctx.pgRole === 'postgres'
    );
  }

  private nextSequenceId(role: AppRole): string {
    const seq = this.sequences[role];
    const num = seq.isCalled ? ++seq.val : ((seq.isCalled = true), seq.val);
    const prefixMap: Record<AppRole, string> = {
      super_admin: 'SA',
      soc_analyst: 'SOC',
      it_operations: 'IT',
      security_engineer: 'SE',
    };
    const formatted = num < 1000 ? String(num).padStart(3, '0') : String(num);
    return `${prefixMap[role]}${formatted}`;
  }

  private getCallerProfile(ctx: CallContext): SimProfile | undefined {
    return ctx.authUid ? this.profiles.get(ctx.authUid) : undefined;
  }

  /**
   * Simulates migration preflight validation before UNIQUE/CHECK constraint addition.
   */
  runPreflightValidation(): void {
    const seen = new Set<string>();
    for (const p of this.profiles.values()) {
      if (p.platform_user_id === null) continue;
      if (seen.has(p.platform_user_id)) {
        throw new Error(
          `Migration Preflight Failed: Found duplicate existing platform_user_id value ("${p.platform_user_id}").`
        );
      }
      seen.add(p.platform_user_id);
      if (!/^(SA|SOC|IT|SE)[0-9]{3,}$/.test(p.platform_user_id)) {
        throw new Error(
          `Migration Preflight Failed: Found malformed existing platform_user_id value ("${p.platform_user_id}").`
        );
      }
    }
  }

  insertProfile(ctx: CallContext, payload: Record<string, any>): SimProfile {
    if (ctx.pgRole === 'anon') {
      throw new Error('42501: permission denied for table user_profiles');
    }

    if (ctx.pgRole === 'authenticated') {
      const allowedInsertCols = new Set([
        'id',
        'email',
        'name',
        'role',
        'account_status',
        'callsign',
        'title',
      ]);
      for (const col of Object.keys(payload)) {
        if (!allowedInsertCols.has(col)) {
          throw new Error(`42501: permission denied for column "${col}" on table user_profiles`);
        }
      }

      if (
        payload.id !== ctx.authUid ||
        (payload.role !== undefined && payload.role !== null) ||
        (payload.account_status !== undefined && payload.account_status !== 'pending') ||
        payload.approved_by != null ||
        payload.approved_at != null ||
        payload.platform_user_id != null ||
        payload.last_login_at != null ||
        payload.last_audit_id != null
      ) {
        throw new Error('42501: new row violates row-level security policy "profiles_insert_policy"');
      }
    }

    if (payload.platform_user_id !== undefined && payload.platform_user_id !== null) {
      throw new Error(
        'Security Policy Violation: platform_user_id is system-generated and cannot be supplied on INSERT.'
      );
    }
    if (payload.last_login_at !== undefined && payload.last_login_at !== null) {
      throw new Error(
        'Security Policy Violation: last_login_at cannot be supplied on INSERT; it is populated solely from verified login activity.'
      );
    }

    let role: AppRole | null = payload.role ?? null;
    let accountStatus: AccountStatus = payload.account_status ?? 'pending';
    let approvedBy: string | null = payload.approved_by ?? null;
    let approvedAt: string | null = payload.approved_at ?? null;
    let lastAuditId: string | null = payload.last_audit_id ?? null;

    if (ctx.pgRole !== 'service_role') {
      if (
        ctx.authUid !== null &&
        (role !== null ||
          accountStatus !== 'pending' ||
          approvedBy !== null ||
          approvedAt !== null ||
          lastAuditId !== null)
      ) {
        throw new Error(
          'Security Policy Violation: Direct registration cannot assign roles, approval status, or system-managed identity fields.'
        );
      }
      role = null;
      accountStatus = 'pending';
      approvedBy = null;
      approvedAt = null;
      lastAuditId = null;
    }

    if (ctx.pgRole !== 'service_role' && role !== null) {
      throw new Error(
        'Security Policy Violation: Non-service inserts cannot assign a platform role or platform_user_id.'
      );
    }

    const assignedPlatformId = role ? this.nextSequenceId(role) : null;
    const now = this.nextIsoTime();
    const row: SimProfile = {
      id: payload.id,
      email: payload.email,
      name: payload.name,
      role,
      account_status: accountStatus,
      callsign: payload.callsign ?? null,
      title: payload.title ?? null,
      avatar_url: null,
      approved_by: approvedBy,
      approved_at: approvedAt,
      last_audit_id: lastAuditId,
      platform_user_id: assignedPlatformId,
      last_login_at: null,
      created_at: payload.created_at ?? now,
      updated_at: payload.updated_at ?? now,
    };
    this.profiles.set(row.id, row);

    this.accountActivity.push({
      id: this.nextUuid('act'),
      user_id: row.id,
      event_type: 'account_registered',
      event_category: 'account_lifecycle',
      event_status: 'success',
      event_description: 'Operator account registered and queued for administrator review.',
      metadata: { accountStatus: row.account_status, eventKey: `registered:${row.id}` },
      is_anonymized: false,
      created_at: now,
    });

    return { ...row };
  }

  simulateAuthSignUp(userId: string, email: string, fullName: string): SimProfile {
    this.authUsers.set(userId, { id: userId, email, last_sign_in_at: null });
    const callsign =
      fullName.replace(/[^a-zA-Z0-9]/g, '').slice(0, 8).toUpperCase() || 'OPERATOR';
    return this.insertProfile(
      { pgRole: 'postgres', authUid: null, sessionUser: 'postgres' },
      {
        id: userId,
        email,
        name: fullName,
        role: null,
        account_status: 'pending',
        callsign,
        title: 'Pending Operator',
      }
    );
  }

  updateProfileDirect(
    ctx: CallContext,
    targetId: string,
    patch: Record<string, any>,
    triggerDepth = 0
  ): SimProfile {
    if (ctx.pgRole === 'anon') {
      throw new Error('42501: permission denied for table user_profiles');
    }

    const oldRow = this.profiles.get(targetId);
    if (!oldRow) {
      throw new Error('Row not found');
    }

    if (ctx.pgRole === 'authenticated') {
      const allowedUpdateCols = new Set(['name', 'callsign', 'title', 'avatar_url', 'updated_at']);
      for (const col of Object.keys(patch)) {
        if (!allowedUpdateCols.has(col)) {
          throw new Error(`42501: permission denied for column "${col}" on table user_profiles`);
        }
      }

      const caller = this.getCallerProfile(ctx);
      const isApprovedAdmin =
        caller?.role === 'super_admin' && caller?.account_status === 'approved';
      if (targetId !== ctx.authUid && !isApprovedAdmin) {
        throw new Error('42501: row-level security policy violation on user_profiles');
      }
    }

    return this.executeInternalProfileUpdate(ctx, oldRow, patch, triggerDepth);
  }

  private executeInternalProfileUpdate(
    ctx: CallContext,
    oldRow: SimProfile,
    patch: Record<string, any>,
    triggerDepth: number
  ): SimProfile {
    const newRow: SimProfile = { ...oldRow, ...patch };
    newRow.id = oldRow.id;
    newRow.created_at = oldRow.created_at;

    if (oldRow.platform_user_id !== null) {
      newRow.platform_user_id = oldRow.platform_user_id;
    }

    const caller = this.getCallerProfile(ctx);
    const trustedDb = this.isTrustedDbSession(ctx);
    const isServiceOrTrusted = ctx.pgRole === 'service_role' || trustedDb;

    if (
      !isServiceOrTrusted &&
      (caller?.role !== 'super_admin' || caller?.account_status !== 'approved')
    ) {
      if (
        oldRow.email !== newRow.email ||
        oldRow.role !== newRow.role ||
        oldRow.account_status !== newRow.account_status ||
        oldRow.approved_by !== newRow.approved_by ||
        oldRow.approved_at !== newRow.approved_at ||
        oldRow.last_audit_id !== newRow.last_audit_id ||
        oldRow.platform_user_id !== newRow.platform_user_id ||
        oldRow.last_login_at !== newRow.last_login_at
      ) {
        throw new Error(
          'Access Denied: Operators may only update cosmetic profile details (name, callsign, title, avatar_url).'
        );
      }
    }

    if (oldRow.last_login_at !== newRow.last_login_at) {
      if (
        oldRow.email !== newRow.email ||
        oldRow.name !== newRow.name ||
        oldRow.role !== newRow.role ||
        oldRow.account_status !== newRow.account_status ||
        oldRow.callsign !== newRow.callsign ||
        oldRow.title !== newRow.title ||
        oldRow.avatar_url !== newRow.avatar_url ||
        oldRow.approved_by !== newRow.approved_by ||
        oldRow.approved_at !== newRow.approved_at ||
        oldRow.last_audit_id !== newRow.last_audit_id ||
        oldRow.platform_user_id !== newRow.platform_user_id ||
        newRow.last_login_at === null
      ) {
        throw new Error('Security Policy Violation: last_login_at updates must be isolated and non-null.');
      }

      const hasMatchingActivity = this.accountActivity.some(
        (aa) =>
          aa.user_id === oldRow.id &&
          aa.event_type === 'login_succeeded' &&
          aa.event_status === 'success' &&
          !aa.is_anonymized &&
          aa.created_at === newRow.last_login_at
      );
      const pathA =
        triggerDepth >= 2 &&
        (!oldRow.last_login_at || newRow.last_login_at >= oldRow.last_login_at) &&
        hasMatchingActivity;

      const maxActivityTs = this.accountActivity
        .filter(
          (aa) =>
            aa.user_id === oldRow.id &&
            aa.event_type === 'login_succeeded' &&
            aa.event_status === 'success' &&
            !aa.is_anonymized
        )
        .map((aa) => aa.created_at)
        .sort()
        .at(-1);
      const authLastSignIn = this.authUsers.get(oldRow.id)?.last_sign_in_at ?? null;
      const pathB =
        trustedDb &&
        (newRow.last_login_at === maxActivityTs ||
          (oldRow.last_login_at === null &&
            oldRow.account_status === 'approved' &&
            newRow.last_login_at === authLastSignIn));

      if (!pathA && !pathB) {
        throw new Error(
          'Security Policy Violation: last_login_at can only be updated from verified login activity or evidence-bound migration backfill.'
        );
      }

      newRow.updated_at = oldRow.updated_at;
      this.profiles.set(newRow.id, newRow);
      return { ...newRow };
    }

    if (
      oldRow.role === 'super_admin' &&
      oldRow.account_status === 'approved' &&
      (newRow.role !== 'super_admin' || newRow.account_status !== 'approved')
    ) {
      if (this.bootstrapState.id !== 1) {
        throw new Error('Security Policy Invariant Violation: platform_bootstrap_state lock row (id=1) is missing.');
      }
      const otherAdmins = Array.from(this.profiles.values()).filter(
        (p) => p.role === 'super_admin' && p.account_status === 'approved' && p.id !== oldRow.id
      ).length;
      if (otherAdmins < 1) {
        throw new Error('Security Policy Violation: Cannot demote or disable the last active Super Admin.');
      }
    }

    if (oldRow.role !== newRow.role || oldRow.account_status !== newRow.account_status) {
      if (!isServiceOrTrusted) {
        if (caller?.role !== 'super_admin' || caller?.account_status !== 'approved') {
          throw new Error(
            'Access Denied: Only approved Super Admins can assign roles or change account statuses.'
          );
        }
        if (oldRow.id === ctx.authUid) {
          throw new Error(
            'Security Policy Violation: Administrators cannot approve themselves or alter their own roles.'
          );
        }
        if (newRow.role === 'super_admin' && (oldRow.role !== newRow.role || oldRow.role === null)) {
          throw new Error(
            'Security Policy Violation: Super Admin role can only be provisioned through server bootstrap.'
          );
        }
      }

      if (newRow.account_status === 'approved' && oldRow.account_status !== 'approved') {
        newRow.approved_by = ctx.authUid ?? oldRow.approved_by;
        newRow.approved_at = this.nextIsoTime();
      }

      const preAuditValid =
        newRow.last_audit_id !== null &&
        newRow.last_audit_id !== oldRow.last_audit_id &&
        this.auditLogs.some(
          (al) =>
            al.id === newRow.last_audit_id &&
            al.audit_category === 'platform' &&
            al.target_resource.trim().toLowerCase() === oldRow.email.trim().toLowerCase() &&
            al.actor_id === ctx.authUid
        ) &&
        !Array.from(this.profiles.values()).some(
          (up) => up.last_audit_id === newRow.last_audit_id && up.id !== oldRow.id
        );

      if (newRow.last_audit_id !== null && newRow.last_audit_id !== oldRow.last_audit_id && !preAuditValid) {
        throw new Error('Security Policy Violation: Invalid or unauthorized last_audit_id governance correlation.');
      }

      if (!preAuditValid) {
        const auditId = this.nextUuid('aud');
        const isBootstrap =
          newRow.role === 'super_admin' && (oldRow.role !== newRow.role || oldRow.role === null);
        this.auditLogs.push({
          id: auditId,
          audit_category: 'platform',
          actor_id: ctx.authUid,
          actor_name: caller?.name ?? 'Platform Bootstrap Service',
          actor_role: isBootstrap ? 'system' : 'super_admin',
          action_type: isBootstrap
            ? 'platform_bootstrap'
            : newRow.account_status === 'approved'
              ? 'unlock_account'
              : 'lock_account',
          target_resource: newRow.email.trim().toLowerCase(),
          justification: isBootstrap
            ? 'Initial Super Admin platform bootstrap authorization.'
            : 'Automated database governance audit record.',
          status: 'SUCCESS',
          metadata: {},
        });
        newRow.last_audit_id = auditId;
      }
    }

    const isBackfillOnly =
      oldRow.email === newRow.email &&
      oldRow.name === newRow.name &&
      oldRow.role === newRow.role &&
      oldRow.account_status === newRow.account_status &&
      oldRow.callsign === newRow.callsign &&
      oldRow.title === newRow.title &&
      oldRow.avatar_url === newRow.avatar_url &&
      oldRow.approved_by === newRow.approved_by &&
      oldRow.approved_at === newRow.approved_at &&
      oldRow.last_audit_id === newRow.last_audit_id &&
      oldRow.last_login_at === newRow.last_login_at &&
      oldRow.updated_at === patch.updated_at &&
      oldRow.platform_user_id === null &&
      newRow.role !== null &&
      trustedDb;

    newRow.updated_at = isBackfillOnly ? oldRow.updated_at : this.nextIsoTime();

    if (oldRow.platform_user_id === null && newRow.role !== null) {
      newRow.platform_user_id = this.nextSequenceId(newRow.role);
    }

    this.profiles.set(newRow.id, newRow);

    if (
      oldRow.name !== newRow.name ||
      oldRow.callsign !== newRow.callsign ||
      oldRow.title !== newRow.title
    ) {
      this.accountActivity.push({
        id: this.nextUuid('act'),
        user_id: newRow.id,
        event_type: 'profile_updated',
        event_category: 'profile',
        event_status: 'success',
        event_description: 'Profile details updated.',
        metadata: {},
        is_anonymized: false,
        created_at: this.nextIsoTime(),
      });
    }

    return { ...newRow };
  }

  bootstrapInitialSuperAdmin(
    email: string,
    via: 'service_role' | 'sql_editor_postgres' = 'service_role'
  ): SimProfile {
    if (this.bootstrapState.is_bootstrapped) {
      throw new Error('Security Policy Invariant Violation: Platform has already been bootstrapped.');
    }
    const target = Array.from(this.profiles.values()).find(
      (p) => p.email.trim().toLowerCase() === email.trim().toLowerCase()
    );
    if (!target) {
      throw new Error('Bootstrap Failure: Profile not found');
    }
    const ctx: CallContext =
      via === 'sql_editor_postgres'
        ? { pgRole: 'postgres', authUid: null, sessionUser: 'postgres' }
        : { pgRole: 'service_role', authUid: null, sessionUser: 'authenticator' };
    const updated = this.executeInternalProfileUpdate(
      ctx,
      target,
      { role: 'super_admin', account_status: 'approved', approved_at: this.nextIsoTime() },
      0
    );
    this.bootstrapState.is_bootstrapped = true;
    return updated;
  }

  adminGovernUserProfile(
    ctx: CallContext,
    targetUserId: string,
    action: GovernanceAction,
    newRole: AppRole | null = null,
    justification: string | null = null,
    onBeforeCallerReadLockCallback?: () => void
  ): SimProfile {
    // 1. Validate basic session and input invariants before acquiring locks
    if (!ctx.authUid || ctx.pgRole !== 'authenticated') {
      throw new Error(
        '42501: Authentication Required: Interactive governance requires an authenticated human operator session.'
      );
    }
    if (!targetUserId) {
      throw new Error('22023: Governance Validation Error: Target user ID is required.');
    }
    if (targetUserId === ctx.authUid) {
      throw new Error(
        '42501: Security Policy Violation: Administrators cannot govern, approve, demote, suspend, or deactivate their own account.'
      );
    }

    // 2. Singleton platform_bootstrap_state (id = 1) lock acquired BEFORE caller profile read
    if (this.bootstrapState.id !== 1) {
      throw new Error('Security Policy Invariant Violation: platform_bootstrap_state lock row (id=1) is missing.');
    }
    if (onBeforeCallerReadLockCallback) {
      onBeforeCallerReadLockCallback();
    }

    // 3. Read & validate caller authorization under singleton lock
    const caller = this.getCallerProfile(ctx);
    if (!caller || caller.role !== 'super_admin' || caller.account_status !== 'approved') {
      throw new Error(
        '42501: Access Denied: Only approved Super Admins may perform user governance actions.'
      );
    }

    // 4. Lock target user profile row
    const target = this.profiles.get(targetUserId);
    if (!target) {
      throw new Error('P0002: Governance Error: Target user profile was not found.');
    }

    const trimmedJustification = (justification ?? '').trim();
    const allowedOpRoles: AppRole[] = ['soc_analyst', 'security_engineer', 'it_operations'];
    let nextRole = target.role;
    let nextStatus = target.account_status;
    let nextApprovedBy = target.approved_by;
    let nextApprovedAt = target.approved_at;
    let auditActionType = 'unlock_account';
    let auditJustification = trimmedJustification;

    if (action === 'approve') {
      if (target.account_status !== 'pending') {
        throw new Error('Governance State Error: Only pending accounts can be approved.');
      }
      if (newRole === 'super_admin') {
        throw new Error(
          'Security Policy Violation: Super Admin role cannot be assigned through user governance.'
        );
      }
      if (!newRole || !allowedOpRoles.includes(newRole)) {
        throw new Error('Governance Validation Error: Approval requires an operational role.');
      }
      nextRole = newRole;
      nextStatus = 'approved';
      nextApprovedBy = ctx.authUid;
      nextApprovedAt = this.nextIsoTime();
      auditActionType = 'unlock_account';
      auditJustification =
        trimmedJustification || `Operator access approved. Assigned role: ${nextRole}`;
    } else if (action === 'reject') {
      if (target.account_status !== 'pending') {
        throw new Error('Governance State Error: Only pending accounts can be rejected.');
      }
      nextStatus = 'rejected';
      auditActionType = 'lock_account';
      auditJustification = trimmedJustification || 'Operator registration request rejected.';
    } else if (action === 'change_role') {
      if (target.account_status === 'pending' || target.account_status === 'rejected') {
        throw new Error('Governance State Error: Role reassignment prohibited for pending/rejected account.');
      }
      if (newRole === 'super_admin') {
        throw new Error(
          'Security Policy Violation: Super Admin role cannot be assigned through user governance.'
        );
      }
      if (!newRole || !allowedOpRoles.includes(newRole)) {
        throw new Error('Governance Validation Error: Invalid operational role.');
      }
      if (target.role === newRole) {
        throw new Error('Governance Validation Error: Target user already has that role.');
      }
      if (target.role === 'super_admin' && target.account_status === 'approved') {
        const otherAdmins = Array.from(this.profiles.values()).filter(
          (p) => p.role === 'super_admin' && p.account_status === 'approved' && p.id !== target.id
        ).length;
        if (otherAdmins < 1) {
          throw new Error('Security Policy Violation: Cannot demote or disable the last active Super Admin.');
        }
      }
      nextRole = newRole;
      auditActionType = nextStatus === 'approved' ? 'unlock_account' : 'lock_account';
      auditJustification = trimmedJustification || `Role reassigned from ${target.role} to ${nextRole}.`;
    } else if (action === 'suspend' || action === 'deactivate') {
      if (trimmedJustification.length < 5) {
        throw new Error('Mandatory Justification Required: At least 5 characters required.');
      }
      if (target.account_status === 'disabled' || target.account_status === 'rejected') {
        throw new Error(`Governance State Error: Target account is already ${target.account_status}.`);
      }
      if (target.role === 'super_admin' && target.account_status === 'approved') {
        const otherAdmins = Array.from(this.profiles.values()).filter(
          (p) => p.role === 'super_admin' && p.account_status === 'approved' && p.id !== target.id
        ).length;
        if (otherAdmins < 1) {
          throw new Error('Security Policy Violation: Cannot demote or disable the last active Super Admin.');
        }
      }
      nextStatus = 'disabled';
      auditActionType = 'lock_account';
      auditJustification = trimmedJustification;
    } else if (action === 'reactivate') {
      if (target.account_status !== 'disabled' && target.account_status !== 'rejected') {
        throw new Error('Governance State Error: Only disabled or rejected accounts can be reactivated.');
      }
      if (newRole) {
        if (newRole === 'super_admin') {
          throw new Error(
            'Security Policy Violation: Super Admin role cannot be assigned through user governance.'
          );
        }
        if (!allowedOpRoles.includes(newRole)) {
          throw new Error('Governance Validation Error: Invalid operational role.');
        }
        nextRole = newRole;
      } else if (!target.role) {
        throw new Error('Governance Validation Error: Reactivating an unassigned account requires a role.');
      }
      nextStatus = 'approved';
      nextApprovedBy = ctx.authUid;
      nextApprovedAt = this.nextIsoTime();
      auditActionType = 'unlock_account';
      auditJustification =
        trimmedJustification || `Account access reactivated with role ${nextRole}.`;
    }

    const auditId = this.nextUuid('aud');
    this.auditLogs.push({
      id: auditId,
      audit_category: 'platform',
      actor_id: ctx.authUid,
      actor_name: caller.name,
      actor_role: 'super_admin',
      action_type: auditActionType,
      target_resource: target.email.trim().toLowerCase(),
      justification: auditJustification,
      status: 'SUCCESS',
      metadata: {
        governance_action: action,
        target_user_id: target.id,
        previous_role: target.role,
        new_role: nextRole,
        previous_status: target.account_status,
        new_status: nextStatus,
      },
    });

    return this.executeInternalProfileUpdate(
      { pgRole: 'authenticated', authUid: ctx.authUid },
      target,
      {
        role: nextRole,
        account_status: nextStatus,
        approved_by: nextApprovedBy,
        approved_at: nextApprovedAt,
        last_audit_id: auditId,
      },
      1
    );
  }

  recordAccountActivity(
    userId: string,
    eventType: string,
    eventCategory: SimActivityRow['event_category'],
    eventStatus: 'success' | 'failure' = 'success',
    isAnonymized = false
  ): SimActivityRow {
    const row: SimActivityRow = {
      id: this.nextUuid('act'),
      user_id: userId,
      event_type: eventType,
      event_category: eventCategory,
      event_status: eventStatus,
      event_description: `Sensitive description for ${eventType} 10.0.0.5`,
      metadata: { ip: '10.0.0.5', secretField: 'excluded' },
      is_anonymized: isAnonymized,
      created_at: this.nextIsoTime(),
    };
    this.accountActivity.push(row);

    if (eventType === 'login_succeeded' && eventStatus === 'success' && !isAnonymized && userId) {
      const target = this.profiles.get(userId);
      if (target && (target.last_login_at === null || target.last_login_at < row.created_at)) {
        this.executeInternalProfileUpdate(
          { pgRole: 'postgres', authUid: null, sessionUser: 'postgres' },
          target,
          { last_login_at: row.created_at },
          2
        );
      }
    }

    return row;
  }

  getUserGovernanceActivitySummary(ctx: CallContext, targetUserId: string) {
    if (!ctx.authUid || ctx.pgRole !== 'authenticated') {
      throw new Error('42501: Authentication Required');
    }
    const caller = this.getCallerProfile(ctx);
    if (!caller || caller.role !== 'super_admin' || caller.account_status !== 'approved') {
      throw new Error('42501: Access Denied: Only approved Super Admins may view summaries.');
    }
    return this.accountActivity
      .filter(
        (aa) =>
          aa.user_id === targetUserId &&
          !aa.is_anonymized &&
          (aa.event_category === 'account_lifecycle' ||
            aa.event_category === 'session' ||
            aa.event_category === 'security')
      )
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .slice(0, 25)
      .map((aa) => ({
        id: aa.id,
        event_type: aa.event_type,
        event_category: aa.event_category,
        event_status: aa.event_status,
        created_at: aa.created_at,
      }));
  }

  runMigrationBackfill(sessionUser = 'postgres') {
    this.runPreflightValidation();

    const extractMax = (regex: RegExp): number => {
      let max = 0;
      for (const p of this.profiles.values()) {
        if (!p.platform_user_id) continue;
        const m = p.platform_user_id.match(regex);
        if (m) {
          const val = Number(m[1]);
          if (val > max) max = val;
        }
      }
      return max;
    };

    const maxMap: Record<AppRole, number> = {
      super_admin: extractMax(/^SA([0-9]{3,})$/),
      soc_analyst: extractMax(/^SOC([0-9]{3,})$/),
      it_operations: extractMax(/^IT([0-9]{3,})$/),
      security_engineer: extractMax(/^SE([0-9]{3,})$/),
    };

    // Monotonic non-rewinding sequence sync (preserving sequence high-water marks)
    for (const r of Object.keys(maxMap) as AppRole[]) {
      const prev = this.sequences[r];
      const eff = Math.max(maxMap[r], prev.isCalled ? prev.val : 0);
      this.sequences[r] = eff > 0 ? { val: eff, isCalled: true } : { val: 1, isCalled: false };
    }

    const missingIdProfiles = Array.from(this.profiles.values())
      .filter((p) => p.platform_user_id === null && p.role !== null)
      .sort((a, b) => a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id));

    for (const rec of missingIdProfiles) {
      this.executeInternalProfileUpdate(
        { pgRole: 'postgres', authUid: null, sessionUser },
        rec,
        { updated_at: rec.updated_at },
        0
      );
    }

    for (const up of this.profiles.values()) {
      const latestLogin = this.accountActivity
        .filter(
          (aa) =>
            aa.user_id === up.id &&
            aa.event_type === 'login_succeeded' &&
            aa.event_status === 'success' &&
            !aa.is_anonymized
        )
        .map((aa) => aa.created_at)
        .sort()
        .at(-1);

      if (latestLogin && (up.last_login_at === null || up.last_login_at < latestLogin)) {
        this.executeInternalProfileUpdate(
          { pgRole: 'postgres', authUid: null, sessionUser },
          up,
          { last_login_at: latestLogin },
          0
        );
      }
    }

    for (const up of this.profiles.values()) {
      const authUser = this.authUsers.get(up.id);
      if (up.last_login_at === null && up.account_status === 'approved' && authUser?.last_sign_in_at) {
        this.executeInternalProfileUpdate(
          { pgRole: 'postgres', authUid: null, sessionUser },
          up,
          { last_login_at: authUser.last_sign_in_at },
          0
        );
      }
    }
  }
}

function expectThrows(
  fn: () => unknown,
  pattern: RegExp,
  assert: (cond: boolean, msg: string) => void,
  msg: string
) {
  let caught: Error | null = null;
  try {
    fn();
  } catch (err: any) {
    caught = err instanceof Error ? err : new Error(String(err));
  }
  assert(
    Boolean(caught && pattern.test(caught.message)),
    `${msg} (error: ${caught?.message ?? 'NONE'})`
  );
}

export async function runPlatformIdentityAndGovernanceTests(): Promise<{
  passed: number;
  total: number;
}> {
  console.log('=== KRYPTRION WAVE 1B STAGE 1: STATIC SQL & BEHAVIORAL SIMULATION TESTS ===');
  let passed = 0;
  let total = 0;

  function assert(condition: boolean, message: string) {
    total++;
    if (!condition) {
      console.error(`  [FAIL] Test ${total}: ${message}`);
      throw new Error(`Assertion failed: ${message}`);
    }
    passed++;
    console.log(`  [PASS] Test ${total}: ${message}`);
  }

  const rootDir = path.resolve(__dirname, '../..');
  const migrationPath = path.join(
    rootDir,
    'supabase/migrations/20261115000000_platform_identity_and_governance_upgrade.sql'
  );

  // =========================================================================
  // Part A: Static SQL Compatibility, Security & Grammar Checks (Non-Live)
  // =========================================================================
  console.log('\n[Part A: Static SQL Grammar, Search-Path & Lock-Order Checks]');

  assert(
    fs.existsSync(migrationPath),
    'Forward-only migration 20261115000000_platform_identity_and_governance_upgrade.sql exists'
  );

  const rawSql = fs.readFileSync(migrationPath, 'utf8');
  const cleanSql = rawSql.replace(/--.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');

  // Regression guard against invalid pg_catalog qualification of SQL grammar keywords
  assert(
    !/pg_catalog\s*\.\s*coalesce\s*\(/i.test(cleanSql) &&
      !/pg_catalog\s*\.\s*nullif\s*\(/i.test(cleanSql) &&
      !/pg_catalog\s*\.\s*greatest\s*\(/i.test(cleanSql) &&
      !/pg_catalog\s*\.\s*least\s*\(/i.test(cleanSql) &&
      !/pg_catalog\s*\.\s*trim\s*\(/i.test(cleanSql) &&
      !/pg_catalog\s*\.\s*substring\s*\([^)]*\bFROM\b/i.test(cleanSql),
    'Zero invalid pg_catalog schema-qualified SQL grammar keywords (coalesce, nullif, greatest, least, trim, substring...FROM)'
  );

  assert(
    cleanSql.includes('COALESCE(') &&
      cleanSql.includes('NULLIF(') &&
      cleanSql.includes('GREATEST(') &&
      cleanSql.includes('pg_catalog.btrim(') &&
      cleanSql.includes('pg_catalog.substr('),
    'Uses valid PostgreSQL SQL keywords (COALESCE, NULLIF, GREATEST) and real pg_proc functions (pg_catalog.btrim, pg_catalog.substr)'
  );

  assert(
    !/kryptrion\.profile_op|kryptrion\.governance_action|kryptrion\.governance_justification/i.test(cleanSql) &&
      !/current_setting\s*\(/i.test(cleanSql),
    'Migration contains ZERO custom PostgreSQL GUC authorization flags or current_setting() checks'
  );

  assert(
    !/SET\s+search_path\s*=\s*public/i.test(cleanSql) &&
      !/SET\s+search_path\s*=\s*pg_catalog/i.test(cleanSql),
    'No function uses SET search_path = public or pg_catalog; strict SET search_path = \'\' enforced'
  );

  const secDefinerMatches = cleanSql.match(/SECURITY\s+DEFINER/gi) || [];
  const emptySearchPathMatches = cleanSql.match(/SET\s+search_path\s*=\s*''/gi) || [];
  assert(
    secDefinerMatches.length === 9 && emptySearchPathMatches.length === 10,
    `All 9 SECURITY DEFINER functions (including get_user_role & get_user_status) + 1 IMMUTABLE helper enforce SET search_path = '' (found ${secDefinerMatches.length} / ${emptySearchPathMatches.length})`
  );

  assert(
    cleanSql.includes('session_user IN (\'postgres\', \'supabase_admin\')') &&
      !/\bcurrent_user\b/i.test(cleanSql) &&
      !/cli_login_postgres/i.test(cleanSql),
    'Trusted DB session predicate relies strictly on repository-evidenced session_user (postgres, supabase_admin) and never current_user or unverified CLI roles'
  );

  assert(
    cleanSql.includes("CHECK (platform_user_id IS NULL OR platform_user_id ~ '^(SA|SOC|IT|SE)[0-9]{3,}$')") &&
      cleanSql.includes('CONSTRAINT uq_user_profiles_platform_user_id UNIQUE (platform_user_id)'),
    'platform_user_id enforces unique constraint and strict ^(SA|SOC|IT|SE)[0-9]{3,}$ format check'
  );

  const idxPreflight = cleanSql.indexOf('Migration Preflight Failed');
  const idxUniqueConstraint = cleanSql.indexOf('ADD CONSTRAINT uq_user_profiles_platform_user_id');
  assert(
    idxPreflight > 0 && idxUniqueConstraint > idxPreflight,
    'Duplicate and malformed existing platform_user_id preflight runs BEFORE adding UNIQUE/CHECK constraints'
  );

  assert(
    cleanSql.includes('REVOKE ALL ON TABLE public.user_profiles FROM PUBLIC, anon, authenticated;') &&
      cleanSql.includes('GRANT SELECT ON TABLE public.user_profiles TO authenticated;') &&
      cleanSql.includes('GRANT INSERT (id, email, name, role, account_status, callsign, title)') &&
      cleanSql.includes('GRANT UPDATE (name, callsign, title, avatar_url, updated_at)'),
    'Column-level GRANT INSERT and GRANT UPDATE strictly block authenticated writes to role, status, platform_user_id, last_login_at, and audit fields'
  );

  // Verify admin_govern_user_profile lock ordering: singleton lock BEFORE v_caller SELECT BEFORE v_target FOR UPDATE
  const governFnBlock =
    cleanSql.split('CREATE OR REPLACE FUNCTION public.admin_govern_user_profile(')[1]?.split('$$;')[0] || '';
  const idxSingletonLock = governFnBlock.indexOf('FROM public.platform_bootstrap_state WHERE id = 1 FOR UPDATE');
  const idxCallerSelect = governFnBlock.indexOf('INTO v_caller');
  const idxTargetLock = governFnBlock.indexOf('INTO v_target');
  assert(
    idxSingletonLock > 0 && idxCallerSelect > idxSingletonLock && idxTargetLock > idxCallerSelect,
    'admin_govern_user_profile acquires platform_bootstrap_state FOR UPDATE lock BEFORE reading v_caller and BEFORE locking v_target'
  );

  assert(
    cleanSql.includes('REVOKE ALL ON FUNCTION public.admin_govern_user_profile(UUID, TEXT, TEXT, TEXT)') &&
      cleanSql.includes('FROM PUBLIC, anon, service_role;') &&
      cleanSql.includes('GRANT EXECUTE ON FUNCTION public.admin_govern_user_profile(UUID, TEXT, TEXT, TEXT)\n  TO authenticated;'),
    'Governance RPCs revoke execution from PUBLIC, anon, and service_role and grant exclusively to authenticated'
  );

  assert(
    cleanSql.includes("pg_catalog.substring(up.platform_user_id, '^SA([0-9]{3,})$')") &&
      cleanSql.includes("pg_catalog.substring(up.platform_user_id, '^SOC([0-9]{3,})$')") &&
      cleanSql.includes("pg_catalog.substring(up.platform_user_id, '^IT([0-9]{3,})$')") &&
      cleanSql.includes("pg_catalog.substring(up.platform_user_id, '^SE([0-9]{3,})$')") &&
      cleanSql.includes('SELECT last_value, is_called INTO v_seq_last, v_seq_called FROM public.platform_id_seq_soc;'),
    'Sequence sync uses valid 2-arg pg_catalog.substring(text, text) with 3+-digit capture and preserves non-rewinding sequence high-water marks'
  );

  assert(
    cleanSql.includes('OWNER TO postgres;') &&
      !/DROP\s+TABLE|TRUNCATE|DELETE\s+FROM\s+public\.user_profiles/i.test(cleanSql),
    'Functions specify postgres ownership and migration contains zero destructive SQL'
  );

  // =========================================================================
  // Part B: Deterministic TypeScript Behavioral Simulation (Not Live PG)
  // =========================================================================
  console.log('\n[Part B: Deterministic TypeScript Security & Backfill Simulation]');

  const db = new SimulatedPlatformDatabase();

  // Scenario 1: Direct registration creates unassigned pending profile
  const bootstrapCandidate = db.simulateAuthSignUp('u-admin-1', 'admin1@kryp.io', 'Root Admin');
  assert(
    bootstrapCandidate.role === null &&
      bootstrapCandidate.account_status === 'pending' &&
      bootstrapCandidate.platform_user_id === null &&
      bootstrapCandidate.last_login_at === null,
    'Sim Scenario 1: handle_new_user provisions pending profile with all privileged/system fields NULL'
  );

  // Scenario 2: Authenticated INSERT spoofing blocked
  expectThrows(
    () =>
      db.insertProfile(
        { pgRole: 'authenticated', authUid: 'u-attacker-1' },
        { id: 'u-attacker-1', email: 'atk@kryp.io', name: 'Atk', role: 'super_admin', account_status: 'approved' }
      ),
    /42501/,
    assert,
    'Sim Scenario 2a: Authenticated INSERT spoofing role=super_admin / approved blocked by RLS'
  );
  expectThrows(
    () =>
      db.insertProfile(
        { pgRole: 'authenticated', authUid: 'u-attacker-2' },
        { id: 'u-attacker-2', email: 'atk2@kryp.io', name: 'Atk2', platform_user_id: 'SA999' }
      ),
    /permission denied for column "platform_user_id"/,
    assert,
    'Sim Scenario 2b: Authenticated INSERT supplying platform_user_id blocked by column grant'
  );
  expectThrows(
    () =>
      db.insertProfile(
        { pgRole: 'authenticated', authUid: 'u-attacker-3' },
        { id: 'u-attacker-3', email: 'atk3@kryp.io', name: 'Atk3', last_login_at: '2026-11-15T00:00:00Z' }
      ),
    /permission denied for column "last_login_at"/,
    assert,
    'Sim Scenario 2c: Authenticated INSERT supplying last_login_at blocked by column grant'
  );

  // Scenario 3: service_role INSERT supplying platform_user_id or last_login_at rejected unconditionally
  expectThrows(
    () =>
      db.insertProfile(
        { pgRole: 'service_role', authUid: null },
        { id: 'u-svc-1', email: 'svc@kryp.io', name: 'Svc', role: 'soc_analyst', platform_user_id: 'SOC999' }
      ),
    /platform_user_id is system-generated and cannot be supplied on INSERT/,
    assert,
    'Sim Scenario 3a: service_role INSERT cannot supply platform_user_id'
  );
  expectThrows(
    () =>
      db.insertProfile(
        { pgRole: 'service_role', authUid: null },
        { id: 'u-svc-2', email: 'svc2@kryp.io', name: 'Svc2', last_login_at: '2026-11-15T00:00:00Z' }
      ),
    /last_login_at cannot be supplied on INSERT/,
    assert,
    'Sim Scenario 3b: service_role INSERT cannot supply last_login_at'
  );

  // Bootstrap initial Super Admin via service_role OR SQL-editor postgres session
  const superAdmin1 = db.bootstrapInitialSuperAdmin('admin1@kryp.io', 'sql_editor_postgres');
  assert(
    superAdmin1.role === 'super_admin' &&
      superAdmin1.account_status === 'approved' &&
      superAdmin1.platform_user_id === 'SA001' &&
      db.auditLogs.length === 1 &&
      db.auditLogs[0].action_type === 'platform_bootstrap',
    'Sim Scenario 4 (Bootstrap): SQL-editor postgres session bootstrap assigns SA001 and creates platform_bootstrap audit'
  );

  // Pending operators
  db.simulateAuthSignUp('u-soc-1', 'soc1@kryp.io', 'Analyst One');
  db.simulateAuthSignUp('u-soc-2', 'soc2@kryp.io', 'Analyst Two');
  db.simulateAuthSignUp('u-it-1', 'it1@kryp.io', 'IT Ops One');
  db.simulateAuthSignUp('u-se-1', 'se1@kryp.io', 'Sec Eng One');
  db.simulateAuthSignUp('u-rej-1', 'rej1@kryp.io', 'Rejected Candidate');

  // Approve & check sequences
  const preApproveAudits = db.auditLogs.length;
  const approvedSoc1 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-soc-1',
    'approve',
    'soc_analyst'
  );
  const approvedSoc2 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-soc-2',
    'approve',
    'soc_analyst'
  );
  const approvedIt1 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-it-1',
    'approve',
    'it_operations'
  );
  const approvedSe1 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-se-1',
    'approve',
    'security_engineer'
  );
  assert(
    approvedSoc1.platform_user_id === 'SOC001' &&
      approvedSoc2.platform_user_id === 'SOC002' &&
      approvedIt1.platform_user_id === 'IT001' &&
      approvedSe1.platform_user_id === 'SE001' &&
      db.auditLogs.length === preApproveAudits + 4,
    'Sim Scenario 5: Approvals deterministically yield SOC001, SOC002, IT001, SE001 with 1 audit row each'
  );

  // Privilege escalation & role preservation
  expectThrows(
    () =>
      db.adminGovernUserProfile(
        { pgRole: 'authenticated', authUid: superAdmin1.id },
        'u-rej-1',
        'approve',
        'super_admin'
      ),
    /Super Admin role cannot be assigned/,
    assert,
    'Sim Scenario 6: Approving user as super_admin rejected'
  );

  const roleChangedSoc1 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-soc-1',
    'change_role',
    'security_engineer'
  );
  assert(
    roleChangedSoc1.role === 'security_engineer' && roleChangedSoc1.platform_user_id === 'SOC001',
    'Sim Scenario 7: change_role preserves immutable platform_user_id (SOC001 retained)'
  );

  // Suspend, deactivate, reactivate, reject, self-mutation
  expectThrows(
    () =>
      db.adminGovernUserProfile(
        { pgRole: 'authenticated', authUid: superAdmin1.id },
        'u-soc-2',
        'suspend',
        null,
        'no'
      ),
    /Mandatory Justification Required/,
    assert,
    'Sim Scenario 8a: suspend rejects short justification'
  );
  const suspendedSoc2 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-soc-2',
    'suspend',
    null,
    'Compromised workstation investigation'
  );
  const deactivatedIt1 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-it-1',
    'deactivate',
    null,
    'Contractor access offboarded per HR request'
  );
  const reactivatedSoc2 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-soc-2',
    'reactivate'
  );
  const rejectedRej1 = db.adminGovernUserProfile(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    'u-rej-1',
    'reject'
  );
  assert(
    suspendedSoc2.account_status === 'disabled' &&
      deactivatedIt1.account_status === 'disabled' &&
      reactivatedSoc2.account_status === 'approved' &&
      reactivatedSoc2.platform_user_id === 'SOC002' &&
      rejectedRej1.account_status === 'rejected' &&
      rejectedRej1.platform_user_id === null,
    'Sim Scenario 9: suspend/deactivate/reactivate/reject enforce retention safety and preserve IDs'
  );

  expectThrows(
    () =>
      db.adminGovernUserProfile(
        { pgRole: 'authenticated', authUid: superAdmin1.id },
        superAdmin1.id,
        'suspend',
        null,
        'Self lock test'
      ),
    /cannot govern, approve, demote, suspend, or deactivate their own account/,
    assert,
    'Sim Scenario 10: Anti-self-governance blocks Super Admin self-mutation'
  );

  // TOCTOU caller-demotion test: caller suspended right as singleton lock is acquired fails post-lock check
  db.simulateAuthSignUp('u-admin-2', 'admin2@kryp.io', 'Backup Admin');
  const promotedAdmin2 = db.updateProfileDirect(
    { pgRole: 'service_role', authUid: null, sessionUser: 'postgres' },
    'u-admin-2',
    { role: 'super_admin', account_status: 'approved' }
  );
  expectThrows(
    () =>
      db.adminGovernUserProfile(
        { pgRole: 'authenticated', authUid: promotedAdmin2.id },
        'u-soc-2',
        'suspend',
        null,
        'Concurrent demotion TOCTOU check',
        () => {
          // Simulate concurrent admin suspension committing before post-lock caller check
          db.updateProfileDirect(
            { pgRole: 'service_role', authUid: null, sessionUser: 'postgres' },
            promotedAdmin2.id,
            { account_status: 'disabled' }
          );
        }
      ),
    /42501: Access Denied/,
    assert,
    'Sim Scenario 11a: Post-lock caller authorization check rejects concurrently disabled Super Admin (TOCTOU closed)'
  );

  // Last active Super Admin protection
  expectThrows(
    () =>
      db.updateProfileDirect(
        { pgRole: 'service_role', authUid: null, sessionUser: 'postgres' },
        superAdmin1.id,
        { account_status: 'disabled' }
      ),
    /Cannot demote or disable the last active Super Admin/,
    assert,
    'Sim Scenario 11b: Last active Super Admin cannot be demoted or disabled'
  );

  // Non-admin & service_role RPC rejections + direct UPDATE blocks
  expectThrows(
    () =>
      db.adminGovernUserProfile(
        { pgRole: 'authenticated', authUid: approvedSoc2.id },
        approvedSe1.id,
        'suspend',
        null,
        'Unauthorized analyst attempt'
      ),
    /42501: Access Denied/,
    assert,
    'Sim Scenario 12a: Operational user denied admin_govern_user_profile'
  );
  expectThrows(
    () =>
      db.adminGovernUserProfile(
        { pgRole: 'service_role', authUid: null },
        approvedSe1.id,
        'suspend',
        null,
        'Service role session bypass attempt'
      ),
    /42501: Authentication Required/,
    assert,
    'Sim Scenario 12b: service_role denied interactive admin_govern_user_profile'
  );

  for (const forbiddenCol of [
    { platform_user_id: 'SA000' },
    { last_login_at: '2026-11-15T10:00:00Z' },
    { role: 'super_admin' },
    { account_status: 'approved' },
    { approved_by: superAdmin1.id },
    { approved_at: '2026-11-15T10:00:00Z' },
    { last_audit_id: '00000000-0000-4000-8000-fake00000001' },
  ]) {
    const colName = Object.keys(forbiddenCol)[0];
    expectThrows(
      () =>
        db.updateProfileDirect(
          { pgRole: 'authenticated', authUid: superAdmin1.id },
          approvedSoc2.id,
          forbiddenCol
        ),
      new RegExp(`permission denied for column "${colName}"`),
      assert,
      `Sim Scenario 13 (${colName}): Direct authenticated UPDATE on ${colName} blocked`
    );
  }

  // Verified login sync + untrusted direct/non-evidenced last_login_at rejection
  const beforeSyncUpdatedAt = db.profiles.get(approvedSoc2.id)!.updated_at;
  const loginEvt = db.recordAccountActivity(approvedSoc2.id, 'login_succeeded', 'session', 'success');
  assert(
    db.profiles.get(approvedSoc2.id)!.last_login_at === loginEvt.created_at &&
      db.profiles.get(approvedSoc2.id)!.updated_at === beforeSyncUpdatedAt,
    'Sim Scenario 14: Verified login_succeeded syncs last_login_at cleanly without mutating updated_at'
  );
  expectThrows(
    () =>
      db.updateProfileDirect(
        { pgRole: 'service_role', authUid: null },
        approvedSoc2.id,
        { last_login_at: '2029-01-01T00:00:00Z' },
        0
      ),
    /last_login_at can only be updated from verified login activity/,
    assert,
    'Sim Scenario 15: Direct forged last_login_at update without trigger/evidence rejected'
  );

  // Scoped governance activity summary
  db.recordAccountActivity(approvedSoc2.id, 'profile_updated', 'profile', 'success');
  db.recordAccountActivity(approvedSoc2.id, 'login_succeeded', 'session', 'success', true);
  const summary = db.getUserGovernanceActivitySummary(
    { pgRole: 'authenticated', authUid: superAdmin1.id },
    approvedSoc2.id
  );
  assert(
    summary.length > 0 &&
      summary.every(
        (r) =>
          (r.event_category === 'account_lifecycle' ||
            r.event_category === 'session' ||
            r.event_category === 'security') &&
          !('event_description' in r) &&
          !('metadata' in r)
      ),
    'Sim Scenario 16: Scoped governance activity summary returns sanitized lifecycle/session/security fields only'
  );

  // IDs beyond 999, preflight duplicate/malformed rejection, non-rewinding sequence preservation
  const legacyBeyond999: SimProfile = {
    id: 'u-leg-1000',
    email: 'legacy1000@kryp.io',
    name: 'Legacy High Seq',
    role: 'soc_analyst',
    account_status: 'approved',
    callsign: 'LEG1000',
    title: 'Analyst',
    avatar_url: null,
    approved_by: superAdmin1.id,
    approved_at: '2026-10-20T00:00:00Z',
    last_audit_id: null,
    platform_user_id: 'SOC999',
    last_login_at: null,
    created_at: '2026-10-18T00:00:00Z',
    updated_at: '2026-10-19T11:22:33Z',
  };
  const legacyNewAnalyst: SimProfile = {
    id: 'u-leg-new',
    email: 'legacynew@kryp.io',
    name: 'Legacy Needs ID',
    role: 'soc_analyst',
    account_status: 'approved',
    callsign: 'LEGNEW',
    title: 'Analyst',
    avatar_url: null,
    approved_by: superAdmin1.id,
    approved_at: '2026-10-21T00:00:00Z',
    last_audit_id: null,
    platform_user_id: null,
    last_login_at: null,
    created_at: '2026-10-20T00:00:00Z',
    updated_at: '2026-10-21T11:22:33Z',
  };
  db.profiles.set(legacyBeyond999.id, legacyBeyond999);
  db.profiles.set(legacyNewAnalyst.id, legacyNewAnalyst);
  db.authUsers.set(legacyNewAnalyst.id, {
    id: legacyNewAnalyst.id,
    email: legacyNewAnalyst.email,
    last_sign_in_at: '2026-11-01T08:00:00Z',
  });

  const auditCountBefore = db.auditLogs.length;
  const activityCountBefore = db.accountActivity.length;
  db.runMigrationBackfill('postgres');

  assert(
    db.profiles.get('u-leg-1000')!.platform_user_id === 'SOC999' &&
      db.profiles.get('u-leg-new')!.platform_user_id === 'SOC1000' &&
      db.profiles.get('u-leg-new')!.updated_at === '2026-10-21T11:22:33Z' &&
      db.profiles.get('u-leg-new')!.last_login_at === '2026-11-01T08:00:00Z' &&
      db.profiles.get('u-rej-1')!.platform_user_id === null &&
      db.auditLogs.length === auditCountBefore &&
      db.accountActivity.length === activityCountBefore,
    'Sim Scenario 17: Backfill preserves SOC999, scales past 999 -> SOC1000, leaves role=NULL unassigned, preserves updated_at, and emits zero synthetic audit/activity rows'
  );

  // Verify non-rewinding sequence on re-run even after highest row is removed
  db.profiles.delete('u-leg-new'); // SOC1000 deleted
  db.runMigrationBackfill('postgres');
  assert(
    db.sequences.soc_analyst.val === 1000 && db.sequences.soc_analyst.isCalled === true,
    'Sim Scenario 18: Sequence high-water mark (1000) never rewinds when highest-ID user is deleted (SOC1000 is never reused)'
  );

  // Untrusted session_user fails Path B / update trigger rather than bypassing
  const untrustedBackfillTarget: SimProfile = {
    ...legacyBeyond999,
    id: 'u-leg-untrusted',
    email: 'untrusted@kryp.io',
    platform_user_id: 'SOC1001',
    last_login_at: null,
  };
  db.profiles.set(untrustedBackfillTarget.id, untrustedBackfillTarget);
  db.authUsers.set(untrustedBackfillTarget.id, {
    id: untrustedBackfillTarget.id,
    email: untrustedBackfillTarget.email,
    last_sign_in_at: '2026-11-02T00:00:00Z',
  });
  expectThrows(
    () => db.runMigrationBackfill('untrusted_role'),
    /Access Denied: Operators may only update cosmetic profile details/,
    assert,
    'Sim Scenario 19a: Untrusted session_user without service_role fails cosmetic-only trigger guard during backfill'
  );
  expectThrows(
    () =>
      db.updateProfileDirect(
        { pgRole: 'service_role', authUid: null, sessionUser: 'authenticator' },
        untrustedBackfillTarget.id,
        { last_login_at: '2026-11-02T00:00:00Z' },
        0
      ),
    /last_login_at can only be updated from verified login activity/,
    assert,
    'Sim Scenario 19b: service_role with session_user=authenticator cannot run Path B auth.users backfill'
  );
  db.profiles.delete('u-leg-untrusted');
  db.authUsers.delete('u-leg-untrusted');

  // Preflight rejects duplicate or malformed existing IDs without rewriting them
  db.profiles.set('u-bad-fmt', {
    ...legacyBeyond999,
    id: 'u-bad-fmt',
    email: 'bad@kryp.io',
    platform_user_id: 'SOC1',
  });
  expectThrows(
    () => db.runPreflightValidation(),
    /Migration Preflight Failed: Found malformed existing platform_user_id/,
    assert,
    'Sim Scenario 20a: Preflight rejects malformed existing ID (SOC1) without altering records'
  );
  db.profiles.delete('u-bad-fmt');

  db.profiles.set('u-dup-fmt', {
    ...legacyBeyond999,
    id: 'u-dup-fmt',
    email: 'dup@kryp.io',
    platform_user_id: 'SOC999',
  });
  expectThrows(
    () => db.runPreflightValidation(),
    /Migration Preflight Failed: Found duplicate existing platform_user_id/,
    assert,
    'Sim Scenario 20b: Preflight rejects duplicate existing ID (SOC999) without altering records'
  );
  db.profiles.delete('u-dup-fmt');

  console.log(`\n=== PASSED ${passed}/${total} STAGE 1 STATIC & SIMULATED TESTS (NON-LIVE PG) ===`);
  return { passed, total };
}

if (process.argv[1]?.endsWith('platformIdentityAndGovernanceTest.ts')) {
  runPlatformIdentityAndGovernanceTests()
    .then(() => process.exit(0))
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
