-- ==============================================================================
-- KRYPTRION — Stage 1G: Minimal Database Security Remediation
-- Version: 20261115000100_harden_service_role_and_security_definer_functions.sql
--
-- Scope: Forward-only security remediation ONLY (zero historical migration edits,
-- zero frontend/backend code changes, zero destructive DDL/DML, zero sequence
-- resets or ID reuse).
--
-- Remediations Enforced:
-- 1. Finding 1 (Platform ID Sequence Permissions): Revoke unnecessary UPDATE,
--    USAGE, and SELECT privileges on public.platform_id_seq_sa,
--    public.platform_id_seq_soc, public.platform_id_seq_it, and
--    public.platform_id_seq_se from service_role (and reaffirm PUBLIC, anon,
--    authenticated revocation). Sequence generation continues exclusively via
--    SECURITY DEFINER trigger function public.trg_assign_platform_user_id()
--    owned by postgres.
-- 2. Finding 2 (Excessive service_role Table Permissions):
--    - public.user_profiles: Revoke ALL from service_role and grant SELECT only
--      (matches runtime server callers copilotAuth.ts & accountActivityService.ts).
--    - public.platform_bootstrap_state: Drop permissive bootstrap_admin_mutation
--      policy and revoke ALL table permissions from service_role.
--    - public.audit_logs: Drop audit_service_insert_policy and revoke ALL table
--      permissions from service_role.
--    - Preserve required service_role EXECUTE grants on:
--        public.bootstrap_initial_super_admin(TEXT)
--        public.purge_expired_account_activity(INTEGER)
--        public.get_platform_bootstrap_status()
-- 3. Finding 3 (Legacy SECURITY DEFINER Function Hardening):
--    Enforce strict SET search_path = '' with fully schema-qualified references,
--    postgres ownership (when role exists), preserved authorization/single-use
--    invariants, and least-privilege EXECUTE grants on the 12 legacy SECURITY
--    DEFINER functions identified in Stage 1F.
-- ==============================================================================

BEGIN;

-- ------------------------------------------------------------------------------
-- 1. Finding 1 — Platform ID Sequence Permission Remediation
-- ------------------------------------------------------------------------------
-- Remove unnecessary UPDATE (and USAGE/SELECT) privileges from service_role while
-- keeping PUBLIC, anon, and authenticated revoked. trg_assign_platform_user_id()
-- executes as SECURITY DEFINER (OWNER TO postgres) and retains nextval() access
-- without altering sequence values or reusing previously allocated IDs.

REVOKE ALL ON SEQUENCE
  public.platform_id_seq_sa,
  public.platform_id_seq_soc,
  public.platform_id_seq_it,
  public.platform_id_seq_se
FROM PUBLIC, anon, authenticated, service_role;

-- ------------------------------------------------------------------------------
-- 2. Finding 2 — Least-Privilege service_role Table & Policy Remediation
-- ------------------------------------------------------------------------------

-- 2A. public.user_profiles: Reduce service_role access strictly to SELECT.
--     Internal mutations inside bootstrap_initial_super_admin() execute with
--     SECURITY DEFINER (postgres) privileges; trg_protect_user_profile_mutation()
--     still observes auth.role() = 'service_role' for one-time bootstrap.
REVOKE ALL ON TABLE public.user_profiles FROM service_role;
GRANT SELECT ON TABLE public.user_profiles TO service_role;

-- 2B. public.platform_bootstrap_state: Remove direct service_role mutation policy
--     and all direct table privileges. Reads/mutations occur strictly through
--     get_platform_bootstrap_status() and bootstrap_initial_super_admin().
DROP POLICY IF EXISTS "bootstrap_admin_mutation" ON public.platform_bootstrap_state;
REVOKE ALL ON TABLE public.platform_bootstrap_state FROM service_role;

-- 2C. public.audit_logs: Remove direct service_role insert policy and all direct
--     table privileges. Platform audit entries are emitted strictly by hardened
--     SECURITY DEFINER triggers and RPCs (WORM triggers remain unchanged).
DROP POLICY IF EXISTS "audit_service_insert_policy" ON public.audit_logs;
REVOKE ALL ON TABLE public.audit_logs FROM service_role;

-- ------------------------------------------------------------------------------
-- 3. Finding 3 — Harden Legacy SECURITY DEFINER Functions (SET search_path = '')
-- ------------------------------------------------------------------------------

-- 3A. RLS Approval Helper: public.is_approved()
CREATE OR REPLACE FUNCTION public.is_approved()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT (up.account_status = 'approved')
  FROM public.user_profiles up
  WHERE up.id = auth.uid();
$$;

REVOKE ALL ON FUNCTION public.is_approved() FROM PUBLIC, anon, service_role;
GRANT EXECUTE ON FUNCTION public.is_approved() TO authenticated;

-- 3B. Scoped IT Operations Alert Helper: public.get_it_ops_assigned_alert_ids()
CREATE OR REPLACE FUNCTION public.get_it_ops_assigned_alert_ids()
RETURNS SETOF TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT DISTINCT it.associated_alert_id
  FROM public.incident_tasks it
  WHERE it.assigned_role = 'it_operations'
    AND it.associated_alert_id IS NOT NULL
    AND public.is_approved() = true
    AND public.get_user_role() = 'it_operations';
$$;

REVOKE ALL ON FUNCTION public.get_it_ops_assigned_alert_ids() FROM PUBLIC, anon, service_role;
GRANT EXECUTE ON FUNCTION public.get_it_ops_assigned_alert_ids() TO authenticated;

-- 3C. Bootstrap Status Probe RPC: public.get_platform_bootstrap_status()
CREATE OR REPLACE FUNCTION public.get_platform_bootstrap_status()
RETURNS pg_catalog.jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_is_bootstrapped BOOLEAN := false;
BEGIN
  -- Defense-in-depth fail-closed authentication guard
  IF auth.role() IS DISTINCT FROM 'service_role' AND auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authentication required'
      USING ERRCODE = '42501',
            HINT = 'Sign in with an authenticated session';
  END IF;

  SELECT COALESCE(s.is_bootstrapped, false)
  INTO v_is_bootstrapped
  FROM public.platform_bootstrap_state s
  WHERE s.id = 1;

  RETURN pg_catalog.jsonb_build_object(
    'is_bootstrapped', COALESCE(v_is_bootstrapped, false)
  );
END;
$$;

REVOKE ALL ON FUNCTION public.get_platform_bootstrap_status() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_platform_bootstrap_status() TO authenticated, service_role;

-- 3D. One-Time Initial Super Admin Bootstrap RPC: public.bootstrap_initial_super_admin(TEXT)
CREATE OR REPLACE FUNCTION public.bootstrap_initial_super_admin(admin_email TEXT)
RETURNS pg_catalog.jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_user_id UUID;
  v_user_count INT;
  v_profile_count INT;
  v_row_count INT;
  v_audit_id UUID;
  v_clean_email TEXT;
  v_audit_record RECORD;
BEGIN
  -- 1. Validate email input format
  v_clean_email := pg_catalog.lower(pg_catalog.btrim(admin_email));
  IF v_clean_email IS NULL OR v_clean_email = '' OR position('@' in v_clean_email) = 0 THEN
    RAISE EXCEPTION 'Bootstrap Validation Error: A valid, non-empty administrator email address is required.';
  END IF;

  -- 2. Concurrency lock & single-use invariant: ensure platform has not already been bootstrapped
  PERFORM 1 FROM public.platform_bootstrap_state
  WHERE id = 1 AND is_bootstrapped = false
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Security Policy Invariant Violation: Platform has already been bootstrapped or lock row (id=1) is missing.';
  END IF;

  -- 3. Verify exactly one registered account exists in auth.users for normalized email
  SELECT pg_catalog.count(*) INTO v_user_count
  FROM auth.users u
  WHERE pg_catalog.lower(pg_catalog.btrim(u.email)) = v_clean_email;

  IF v_user_count = 0 THEN
    RAISE EXCEPTION 'Bootstrap Failure: No registered auth account exists for "%". Target user must register first.', v_clean_email;
  END IF;

  IF v_user_count > 1 THEN
    RAISE EXCEPTION 'Bootstrap Security Violation: Ambiguous account lookup. Found % accounts matching "%". Cannot proceed with bootstrap.', v_user_count, v_clean_email;
  END IF;

  -- Distinct single user ID retrieval after count verification without aggregate
  SELECT u.id INTO v_user_id
  FROM auth.users u
  WHERE pg_catalog.lower(pg_catalog.btrim(u.email)) = v_clean_email;

  IF v_user_id IS NULL THEN
    RAISE EXCEPTION 'Bootstrap Failure: Could not retrieve unique user ID for "%".', v_clean_email;
  END IF;

  -- Verify exactly one matching profile exists in public.user_profiles
  SELECT pg_catalog.count(*) INTO v_profile_count
  FROM public.user_profiles up
  WHERE up.id = v_user_id AND pg_catalog.lower(pg_catalog.btrim(up.email)) = v_clean_email;

  IF v_profile_count = 0 THEN
    RAISE EXCEPTION 'Bootstrap Failure: No corresponding user profile exists for user ID % and email "%".', v_user_id, v_clean_email;
  END IF;

  IF v_profile_count > 1 THEN
    RAISE EXCEPTION 'Bootstrap Security Violation: Ambiguous profile lookup. Found % profiles matching "%". Cannot proceed with bootstrap.', v_profile_count, v_clean_email;
  END IF;

  -- 4. Elevate the user profile to super_admin and approved status
  -- Note: This statement fires trg_protect_user_profile_mutation which creates the
  -- atomic platform audit log entry and assigns NEW.last_audit_id in the same transaction.
  UPDATE public.user_profiles
  SET role = 'super_admin',
      account_status = 'approved',
      approved_at = pg_catalog.now()
  WHERE id = v_user_id AND pg_catalog.lower(pg_catalog.btrim(email)) = v_clean_email;

  GET DIAGNOSTICS v_row_count = ROW_COUNT;
  IF v_row_count <> 1 THEN
    RAISE EXCEPTION 'Bootstrap Failure: Expected exactly 1 user profile to be updated, but updated % rows.', v_row_count;
  END IF;

  -- 5. Verify the atomic governance audit log and last_audit_id were generated
  SELECT up.last_audit_id INTO v_audit_id
  FROM public.user_profiles up
  WHERE up.id = v_user_id;

  IF v_audit_id IS NULL THEN
    RAISE EXCEPTION 'Bootstrap Invariant Failure: Persistent platform audit log ID was not assigned to user profile.';
  END IF;

  -- Verify exact referenced audit row and expected bootstrap event properties
  SELECT al.id, al.audit_category, al.action_type, al.target_resource, al.actor_role, al.status
  INTO v_audit_record
  FROM public.audit_logs al
  WHERE al.id = v_audit_id;

  IF v_audit_record.id IS NULL THEN
    RAISE EXCEPTION 'Bootstrap Invariant Failure: Audit log record % referenced by user profile does not exist in public.audit_logs.', v_audit_id;
  END IF;

  IF v_audit_record.audit_category <> 'platform' THEN
    RAISE EXCEPTION 'Bootstrap Invariant Failure: Audit log record % has invalid category "%". Expected "platform".', v_audit_id, v_audit_record.audit_category;
  END IF;

  IF v_audit_record.action_type <> 'platform_bootstrap' THEN
    RAISE EXCEPTION 'Bootstrap Invariant Failure: Audit log record % has unexpected action_type "%". Expected "platform_bootstrap".', v_audit_id, v_audit_record.action_type;
  END IF;

  -- Case-insensitive audit target verification handling NULL explicitly
  IF v_audit_record.target_resource IS NULL OR pg_catalog.lower(pg_catalog.btrim(v_audit_record.target_resource)) <> v_clean_email THEN
    RAISE EXCEPTION 'Bootstrap Invariant Failure: Audit log record % target "%" does not match administrator email "%".', v_audit_id, v_audit_record.target_resource, v_clean_email;
  END IF;

  IF v_audit_record.status <> 'SUCCESS' THEN
    RAISE EXCEPTION 'Bootstrap Invariant Failure: Audit log record % status is "%". Expected "SUCCESS".', v_audit_id, v_audit_record.status;
  END IF;

  -- Accurate attribution: automated bootstrap is attributed to 'system'
  IF v_audit_record.actor_role <> 'system' THEN
    RAISE EXCEPTION 'Bootstrap Invariant Failure: Audit log record % actor_role is "%". Expected "system".', v_audit_id, v_audit_record.actor_role;
  END IF;

  -- 6. Atomically complete the platform bootstrap singleton record
  UPDATE public.platform_bootstrap_state
  SET is_bootstrapped = true,
      bootstrapped_at = pg_catalog.now(),
      super_admin_id = v_user_id,
      super_admin_email = v_clean_email
  WHERE id = 1 AND is_bootstrapped = false;

  GET DIAGNOSTICS v_row_count = ROW_COUNT;
  IF v_row_count <> 1 THEN
    RAISE EXCEPTION 'Bootstrap Invariant Failure: Could not finalize platform_bootstrap_state record.';
  END IF;

  RETURN pg_catalog.jsonb_build_object(
    'success', true,
    'status', 'BOOTSTRAP_SUCCESS',
    'admin_email', v_clean_email,
    'admin_id', v_user_id,
    'audit_id', v_audit_id,
    'action_type', 'platform_bootstrap',
    'bootstrapped_at', pg_catalog.now()
  );
END;
$$;

REVOKE ALL ON FUNCTION public.bootstrap_initial_super_admin(TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bootstrap_initial_super_admin(TEXT) TO service_role;

-- 3E. Last Super Admin Deletion Protection Trigger Function
CREATE OR REPLACE FUNCTION public.trg_protect_last_admin_deletion()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  active_admin_count INTEGER;
BEGIN
  IF (OLD.role = 'super_admin' AND OLD.account_status = 'approved') THEN
    -- Serialize admin deletion checks using consistent exclusive lock on singleton bootstrap state
    PERFORM 1 FROM public.platform_bootstrap_state WHERE id = 1 FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Security Policy Invariant Violation: platform_bootstrap_state lock row (id=1) is missing.';
    END IF;

    SELECT pg_catalog.count(*) INTO active_admin_count
    FROM public.user_profiles up
    WHERE up.role = 'super_admin' AND up.account_status = 'approved' AND up.id <> OLD.id;

    IF active_admin_count < 1 THEN
      RAISE EXCEPTION 'Security Policy Violation: Cannot delete the last active Super Admin.';
    END IF;
  END IF;
  RETURN OLD;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_protect_last_admin_deletion() FROM PUBLIC, anon, authenticated, service_role;

-- 3F. WORM Audit Log Immutability Trigger Function
CREATE OR REPLACE FUNCTION public.trg_enforce_worm_audit_logs()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  RAISE EXCEPTION 'Audit Policy Violation: Audit log entries are strictly append-only and cannot be modified or deleted.';
END;
$$;

REVOKE ALL ON FUNCTION public.trg_enforce_worm_audit_logs() FROM PUBLIC, anon, authenticated, service_role;

-- 3G. Account Activity Server Defaults Trigger Function
CREATE OR REPLACE FUNCTION public.trg_account_activity_enforce_defaults()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_now TIMESTAMPTZ := pg_catalog.now();
  v_op TEXT := COALESCE(pg_catalog.current_setting('kryptrion.activity_op', true), '');
BEGIN
  -- Always use authoritative database server time (never client-supplied timestamps)
  NEW.created_at := v_now;

  -- Anonymized 'account_deleted' tombstone inserts are permitted strictly from the
  -- auth.users deletion trigger context, with forced non-backdatable 180-day expiry.
  IF NEW.is_anonymized = true OR NEW.user_id IS NULL THEN
    IF pg_catalog.pg_trigger_depth() < 1 OR v_op <> 'anonymize_deleted_user' THEN
      RAISE EXCEPTION 'Account Activity Policy Violation: Direct insertion of anonymized or user-less activity records is forbidden.';
    END IF;
    IF NEW.event_type <> 'account_deleted' OR NEW.user_id IS NOT NULL OR NEW.retention_subject_id IS NULL THEN
      RAISE EXCEPTION 'Account Activity Policy Violation: Invalid anonymized account_deleted tombstone payload.';
    END IF;

    NEW.is_anonymized := true;
    NEW.account_deleted_at := v_now;
    NEW.retention_expires_at := v_now + interval '180 days';
    NEW.created_at := v_now;
    RETURN NEW;
  END IF;

  -- Active inserts serialize safely against concurrent DELETE FROM auth.users
  -- using FOR KEY SHARE (preventing orphaned non-anonymized rows under READ COMMITTED).
  PERFORM 1 FROM auth.users u WHERE u.id = NEW.user_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account Activity Integrity Violation: Referenced auth user does not exist.';
  END IF;

  NEW.is_anonymized := false;
  NEW.account_deleted_at := NULL;
  NEW.retention_expires_at := NULL;
  NEW.retention_subject_id := NULL;
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_account_activity_enforce_defaults() FROM PUBLIC, anon, authenticated, service_role;

-- 3H. Account Activity WORM & Retention Immutability Trigger Function
CREATE OR REPLACE FUNCTION public.trg_enforce_immutable_account_activity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_now TIMESTAMPTZ := pg_catalog.now();
  v_op TEXT := COALESCE(pg_catalog.current_setting('kryptrion.activity_op', true), '');
BEGIN
  IF TG_OP = 'UPDATE' THEN
    -- Permit ONLY the one-way anonymization transition executed inside the
    -- auth.users deletion trigger after OLD.user_id has been deleted from auth.users.
    IF pg_catalog.pg_trigger_depth() >= 1
       AND v_op = 'anonymize_deleted_user'
       AND OLD.is_anonymized = false
       AND OLD.user_id IS NOT NULL
       AND NEW.is_anonymized = true
       AND NEW.user_id IS NULL
       AND NEW.retention_subject_id IS NOT NULL
       AND NEW.account_deleted_at = v_now
       AND NEW.retention_expires_at = (v_now + interval '180 days')
       AND NOT EXISTS (SELECT 1 FROM auth.users u WHERE u.id = OLD.user_id)
       AND NEW.id = OLD.id
       AND NEW.event_type = OLD.event_type
       AND NEW.event_category = OLD.event_category
       AND NEW.event_description = OLD.event_description
       AND NEW.event_status = OLD.event_status
       AND NEW.created_at = OLD.created_at
    THEN
      RETURN NEW;
    END IF;

    RAISE EXCEPTION 'Account Activity Policy Violation: Historical account activity records are strictly append-only and cannot be modified.';
  END IF;

  IF TG_OP = 'DELETE' THEN
    -- Permit ONLY controlled retention purge of already-anonymized rows whose
    -- 180-day post-deletion retention window has genuinely expired.
    IF v_op = 'purge_expired_retention'
       AND (
         COALESCE(auth.role(), '') = 'service_role'
         OR session_user IN ('postgres', 'supabase_admin')
       )
       AND OLD.is_anonymized = true
       AND OLD.user_id IS NULL
       AND OLD.account_deleted_at IS NOT NULL
       AND OLD.retention_expires_at IS NOT NULL
       AND OLD.retention_expires_at <= v_now
    THEN
      RETURN OLD;
    END IF;

    RAISE EXCEPTION 'Account Activity Policy Violation: Historical account activity records are strictly append-only and cannot be deleted prior to 180-day retention expiration.';
  END IF;

  RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_enforce_immutable_account_activity() FROM PUBLIC, anon, authenticated, service_role;

-- 3I. Profile Registration Activity Trigger Function
CREATE OR REPLACE FUNCTION public.trg_record_profile_insert_activity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  INSERT INTO public.account_activity (
    user_id,
    event_type,
    event_category,
    event_description,
    event_status,
    metadata
  ) VALUES (
    NEW.id,
    'account_registered',
    'account_lifecycle',
    'Operator account registered and queued for administrator review.',
    'success',
    pg_catalog.jsonb_build_object(
      'accountStatus', COALESCE(NEW.account_status, 'pending'),
      'eventKey', 'registered:' || NEW.id::pg_catalog.text
    )
  )
  ON CONFLICT (user_id, event_type, (metadata->>'eventKey')) WHERE (metadata ? 'eventKey')
  DO NOTHING;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_record_profile_insert_activity() FROM PUBLIC, anon, authenticated, service_role;

-- 3J. Profile Update Activity Trigger Function
CREATE OR REPLACE FUNCTION public.trg_record_profile_update_activity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_changed_fields TEXT[] := ARRAY[]::TEXT[];
  v_is_initial_approval BOOLEAN := false;
BEGIN
  -- 1. Profile cosmetic details (name, callsign, title)
  IF OLD.name IS DISTINCT FROM NEW.name THEN
    v_changed_fields := pg_catalog.array_append(v_changed_fields, 'name');
  END IF;
  IF OLD.callsign IS DISTINCT FROM NEW.callsign THEN
    v_changed_fields := pg_catalog.array_append(v_changed_fields, 'callsign');
  END IF;
  IF OLD.title IS DISTINCT FROM NEW.title THEN
    v_changed_fields := pg_catalog.array_append(v_changed_fields, 'title');
  END IF;

  IF pg_catalog.array_length(v_changed_fields, 1) IS NOT NULL THEN
    INSERT INTO public.account_activity (
      user_id,
      event_type,
      event_category,
      event_description,
      event_status,
      metadata
    ) VALUES (
      NEW.id,
      'profile_updated',
      'profile',
      'Profile details updated (' || pg_catalog.array_to_string(v_changed_fields, ', ') || ').',
      'success',
      pg_catalog.jsonb_build_object('changedFields', pg_catalog.to_jsonb(v_changed_fields))
    );
  END IF;

  -- 2. Avatar upload / replacement / removal
  IF OLD.avatar_url IS DISTINCT FROM NEW.avatar_url THEN
    IF OLD.avatar_url IS NULL AND NEW.avatar_url IS NOT NULL THEN
      INSERT INTO public.account_activity (
        user_id,
        event_type,
        event_category,
        event_description,
        event_status,
        metadata
      ) VALUES (
        NEW.id,
        'avatar_uploaded',
        'profile',
        'Profile photo uploaded to private storage.',
        'success',
        pg_catalog.jsonb_build_object('storageBucket', 'avatars')
      );
    ELSIF OLD.avatar_url IS NOT NULL AND NEW.avatar_url IS NOT NULL THEN
      INSERT INTO public.account_activity (
        user_id,
        event_type,
        event_category,
        event_description,
        event_status,
        metadata
      ) VALUES (
        NEW.id,
        'avatar_replaced',
        'profile',
        'Profile photo replaced in private storage.',
        'success',
        pg_catalog.jsonb_build_object('storageBucket', 'avatars')
      );
    ELSIF OLD.avatar_url IS NOT NULL AND NEW.avatar_url IS NULL THEN
      INSERT INTO public.account_activity (
        user_id,
        event_type,
        event_category,
        event_description,
        event_status,
        metadata
      ) VALUES (
        NEW.id,
        'avatar_removed',
        'profile',
        'Profile photo removed and default callsign initials restored.',
        'success',
        pg_catalog.jsonb_build_object('storageBucket', 'avatars')
      );
    END IF;
  END IF;

  -- 3. Account status governance transitions
  IF OLD.account_status IS DISTINCT FROM NEW.account_status THEN
    IF NEW.account_status = 'approved' AND OLD.account_status = 'pending' THEN
      v_is_initial_approval := true;
      INSERT INTO public.account_activity (
        user_id,
        event_type,
        event_category,
        event_description,
        event_status,
        metadata
      ) VALUES (
        NEW.id,
        'account_approved',
        'account_lifecycle',
        'Account approved for workspace access' || CASE WHEN NEW.role IS NOT NULL THEN ' with role ' || NEW.role ELSE '' END || '.',
        'success',
        pg_catalog.jsonb_build_object(
          'previousStatus', OLD.account_status,
          'newStatus', NEW.account_status,
          'role', NEW.role
        )
      );
    ELSIF NEW.account_status = 'approved' AND OLD.account_status IN ('disabled', 'rejected') THEN
      INSERT INTO public.account_activity (
        user_id,
        event_type,
        event_category,
        event_description,
        event_status,
        metadata
      ) VALUES (
        NEW.id,
        'account_reactivated',
        'account_lifecycle',
        'Account access was reactivated by a platform administrator.',
        'success',
        pg_catalog.jsonb_build_object(
          'previousStatus', OLD.account_status,
          'newStatus', NEW.account_status
        )
      );
    ELSIF NEW.account_status = 'disabled' THEN
      INSERT INTO public.account_activity (
        user_id,
        event_type,
        event_category,
        event_description,
        event_status,
        metadata
      ) VALUES (
        NEW.id,
        'account_suspended',
        'account_lifecycle',
        'Account access was suspended.',
        'success',
        pg_catalog.jsonb_build_object(
          'previousStatus', OLD.account_status,
          'newStatus', NEW.account_status
        )
      );
    ELSIF NEW.account_status = 'rejected' THEN
      INSERT INTO public.account_activity (
        user_id,
        event_type,
        event_category,
        event_description,
        event_status,
        metadata
      ) VALUES (
        NEW.id,
        'account_rejected',
        'account_lifecycle',
        'Account registration request was rejected.',
        'success',
        pg_catalog.jsonb_build_object(
          'previousStatus', OLD.account_status,
          'newStatus', NEW.account_status
        )
      );
    END IF;
  END IF;

  -- 4. Role transitions (skip duplicate event on initial pending->approved role assignment)
  IF OLD.role IS DISTINCT FROM NEW.role THEN
    IF NOT (v_is_initial_approval AND OLD.role IS NULL) THEN
      INSERT INTO public.account_activity (
        user_id,
        event_type,
        event_category,
        event_description,
        event_status,
        metadata
      ) VALUES (
        NEW.id,
        'role_changed',
        'account_lifecycle',
        'Assigned role changed from ' || COALESCE(OLD.role, 'unassigned') || ' to ' || COALESCE(NEW.role, 'unassigned') || '.',
        'success',
        pg_catalog.jsonb_build_object(
          'previousRole', OLD.role,
          'newRole', NEW.role
        )
      );
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_record_profile_update_activity() FROM PUBLIC, anon, authenticated, service_role;

-- 3K. Auth Deletion Anonymization Trigger Function
CREATE OR REPLACE FUNCTION public.handle_auth_user_deleted_activity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_deleted_at TIMESTAMPTZ := pg_catalog.now();
  v_expires_at TIMESTAMPTZ := v_deleted_at + interval '180 days';
  v_retention_subject_id UUID := pg_catalog.gen_random_uuid();
BEGIN
  PERFORM pg_catalog.set_config('kryptrion.activity_op', 'anonymize_deleted_user', true);

  -- Anonymize all existing activity rows for the deleted Auth user using an
  -- explicit non-PII metadata allowlist (discarding eventKey, session IDs, etc.).
  UPDATE public.account_activity
  SET
    user_id = NULL,
    retention_subject_id = v_retention_subject_id,
    is_anonymized = true,
    account_deleted_at = v_deleted_at,
    retention_expires_at = v_expires_at,
    metadata = pg_catalog.jsonb_strip_nulls(
      pg_catalog.jsonb_build_object(
        'anonymized', true,
        'authMethod', metadata->'authMethod',
        'scope', metadata->'scope',
        'phase', metadata->'phase',
        'previousStatus', metadata->'previousStatus',
        'newStatus', metadata->'newStatus',
        'previousRole', metadata->'previousRole',
        'newRole', metadata->'newRole',
        'accountStatus', metadata->'accountStatus',
        'changedFields', metadata->'changedFields',
        'storageBucket', metadata->'storageBucket',
        'sessionPreserved', metadata->'sessionPreserved',
        'recoveryCompleted', metadata->'recoveryCompleted',
        'retentionDays', metadata->'retentionDays'
      )
    )
  WHERE user_id = OLD.id
    AND is_anonymized = false;

  -- Record an already-anonymized tombstone event marking permanent deletion
  INSERT INTO public.account_activity (
    user_id,
    retention_subject_id,
    is_anonymized,
    account_deleted_at,
    retention_expires_at,
    event_type,
    event_category,
    event_description,
    event_status,
    metadata,
    created_at
  ) VALUES (
    NULL,
    v_retention_subject_id,
    true,
    v_deleted_at,
    v_expires_at,
    'account_deleted',
    'account_lifecycle',
    'Account permanently deleted; security activity anonymized under 180-day retention policy.',
    'success',
    pg_catalog.jsonb_build_object('anonymized', true, 'retentionDays', 180),
    v_deleted_at
  );

  PERFORM pg_catalog.set_config('kryptrion.activity_op', '', true);
  RETURN OLD;
EXCEPTION
  WHEN OTHERS THEN
    PERFORM pg_catalog.set_config('kryptrion.activity_op', '', true);
    RAISE;
END;
$$;

REVOKE ALL ON FUNCTION public.handle_auth_user_deleted_activity() FROM PUBLIC, anon, authenticated, service_role;

-- 3L. Controlled 180-Day Retention Purge Function
CREATE OR REPLACE FUNCTION public.purge_expired_account_activity(p_batch_size INTEGER DEFAULT 1000)
RETURNS pg_catalog.jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_batch_size INTEGER := LEAST(GREATEST(COALESCE(p_batch_size, 1000), 1), 10000);
  v_now TIMESTAMPTZ := pg_catalog.now();
  v_purged_count INTEGER := 0;
BEGIN
  -- Validate actual caller identity using auth.role() and session_user (NOT current_user,
  -- which switches to the function owner inside SECURITY DEFINER).
  IF COALESCE(auth.role(), '') <> 'service_role'
     AND session_user NOT IN ('postgres', 'supabase_admin') THEN
    RAISE EXCEPTION 'Access Denied: Only service_role or database maintenance roles may purge expired account activity.';
  END IF;

  PERFORM pg_catalog.set_config('kryptrion.activity_op', 'purge_expired_retention', true);

  WITH expired_batch AS (
    SELECT aa.id
    FROM public.account_activity aa
    WHERE aa.is_anonymized = true
      AND aa.user_id IS NULL
      AND aa.account_deleted_at IS NOT NULL
      AND aa.retention_expires_at IS NOT NULL
      AND aa.retention_expires_at <= v_now
    ORDER BY aa.retention_expires_at ASC
    LIMIT v_batch_size
    FOR UPDATE SKIP LOCKED
  )
  DELETE FROM public.account_activity target
  USING expired_batch
  WHERE target.id = expired_batch.id;

  GET DIAGNOSTICS v_purged_count = ROW_COUNT;

  PERFORM pg_catalog.set_config('kryptrion.activity_op', '', true);

  -- Record aggregate non-PII platform audit trail only when rows were actually purged
  IF v_purged_count > 0 THEN
    INSERT INTO public.audit_logs (
      audit_category,
      actor_id,
      actor_name,
      actor_role,
      action_type,
      target_resource,
      justification,
      status,
      is_simulated,
      system_note,
      metadata
    ) VALUES (
      'platform',
      NULL,
      'Account Activity Retention Scheduler',
      'system',
      'account_activity_retention_purge',
      'public.account_activity',
      'Scheduled 180-day post-deletion retention expiration purge.',
      'SUCCESS',
      false,
      'Automated permanent deletion of expired anonymized account_activity records.',
      pg_catalog.jsonb_build_object(
        'purgedCount', v_purged_count,
        'batchLimit', v_batch_size,
        'cutoffAt', v_now
      )
    );
  END IF;

  RETURN pg_catalog.jsonb_build_object(
    'purgedCount', v_purged_count,
    'batchLimit', v_batch_size,
    'cutoffAt', v_now
  );
EXCEPTION
  WHEN OTHERS THEN
    PERFORM pg_catalog.set_config('kryptrion.activity_op', '', true);
    RAISE;
END;
$$;

REVOKE ALL ON FUNCTION public.purge_expired_account_activity(INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.purge_expired_account_activity(INTEGER) TO service_role;

-- ------------------------------------------------------------------------------
-- 4. Guarded Function Ownership Hardening (postgres when available)
-- ------------------------------------------------------------------------------

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'postgres') THEN
    ALTER FUNCTION public.is_approved() OWNER TO postgres;
    ALTER FUNCTION public.get_it_ops_assigned_alert_ids() OWNER TO postgres;
    ALTER FUNCTION public.get_platform_bootstrap_status() OWNER TO postgres;
    ALTER FUNCTION public.bootstrap_initial_super_admin(TEXT) OWNER TO postgres;
    ALTER FUNCTION public.trg_protect_last_admin_deletion() OWNER TO postgres;
    ALTER FUNCTION public.trg_enforce_worm_audit_logs() OWNER TO postgres;
    ALTER FUNCTION public.trg_account_activity_enforce_defaults() OWNER TO postgres;
    ALTER FUNCTION public.trg_enforce_immutable_account_activity() OWNER TO postgres;
    ALTER FUNCTION public.trg_record_profile_insert_activity() OWNER TO postgres;
    ALTER FUNCTION public.trg_record_profile_update_activity() OWNER TO postgres;
    ALTER FUNCTION public.handle_auth_user_deleted_activity() OWNER TO postgres;
    ALTER FUNCTION public.purge_expired_account_activity(INTEGER) OWNER TO postgres;
  END IF;
END;
$$;

COMMIT;

-- ==============================================================================
-- End of Migration: 20261115000100_harden_service_role_and_security_definer_functions.sql
-- ==============================================================================
