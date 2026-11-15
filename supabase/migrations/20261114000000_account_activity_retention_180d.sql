-- ==============================================================================
-- KRYPTRION — Account Activity 180-Day Post-Deletion Retention Migration (Phase 5)
-- Version: 20261114000000_account_activity_retention_180d.sql
--
-- Security & Lifecycle Invariants Enforced:
-- 1. Resolves ON DELETE CASCADE + WORM DELETE trigger deadlock on auth.users deletion
--    by dropping the CASCADE FK and making public.account_activity.user_id nullable.
-- 2. Retains deleted-account security activity for exactly 180 days with user_id
--    removed, replaced by an unlinkable random per-deletion retention_subject_id.
-- 3. Uses an explicit JSONB metadata allowlist during anonymization (not a denylist)
--    so eventKey, session IDs, and any unexpected identifiers are completely stripped.
-- 4. Enforces forced server timestamps (now()) and exact 180-day expiry in triggers,
--    preventing timestamp backdating.
-- 5. Prevents active-row concurrent insert vs. auth deletion races via SELECT ... FOR KEY SHARE.
-- 6. Preserves strict WORM immutability: active rows cannot be updated/deleted;
--    anonymized rows cannot be updated or deleted before retention_expires_at <= now().
-- 7. Excludes anonymized/retained rows from ALL authenticated users & Super Admins via RLS.
-- 8. Provides bounded, privileged purge_expired_account_activity() RPC validating caller
--    via session_user / auth.role() (accounting for SECURITY DEFINER owner switch).
-- 9. Registers a guarded daily pg_cron purge schedule when pg_cron is installed.
-- ==============================================================================

-- ------------------------------------------------------------------------------
-- 1. Schema & Constraint Evolution on public.account_activity
-- ------------------------------------------------------------------------------

-- Drop existing user_id -> auth.users foreign key (default name and any custom/auto name)
ALTER TABLE public.account_activity
  DROP CONSTRAINT IF EXISTS account_activity_user_id_fkey;

DO $$
DECLARE
  v_con RECORD;
BEGIN
  FOR v_con IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_attribute a
      ON a.attrelid = c.conrelid
     AND a.attnum = ANY(c.conkey)
    WHERE c.conrelid = 'public.account_activity'::regclass
      AND c.contype = 'f'
      AND a.attname = 'user_id'
  LOOP
    EXECUTE format('ALTER TABLE public.account_activity DROP CONSTRAINT IF EXISTS %I', v_con.conname);
  END LOOP;
END;
$$;

ALTER TABLE public.account_activity
  ALTER COLUMN user_id DROP NOT NULL;

ALTER TABLE public.account_activity
  ADD COLUMN IF NOT EXISTS account_deleted_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS retention_expires_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS is_anonymized BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS retention_subject_id UUID;

-- Expand event_type CHECK constraint cleanly to include 'account_deleted'
ALTER TABLE public.account_activity
  DROP CONSTRAINT IF EXISTS account_activity_event_type_check;

DO $$
DECLARE
  v_con RECORD;
BEGIN
  FOR v_con IN
    SELECT c.conname
    FROM pg_constraint c
    WHERE c.conrelid = 'public.account_activity'::regclass
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) LIKE '%event_type%'
  LOOP
    EXECUTE format('ALTER TABLE public.account_activity DROP CONSTRAINT IF EXISTS %I', v_con.conname);
  END LOOP;
END;
$$;

ALTER TABLE public.account_activity
  ADD CONSTRAINT account_activity_event_type_check CHECK (event_type IN (
    'account_registered',
    'account_approved',
    'account_rejected',
    'account_suspended',
    'account_reactivated',
    'account_deleted',
    'role_changed',
    'profile_updated',
    'avatar_uploaded',
    'avatar_replaced',
    'avatar_removed',
    'password_changed',
    'password_recovery_completed',
    'login_succeeded',
    'logout_succeeded',
    'other_sessions_revoked',
    'all_sessions_signed_out'
  ));

-- Enforce mutually exclusive active vs. anonymized-retained state invariants.
-- Exact + interval '180 days' equality is enforced in SECURITY DEFINER triggers
-- (TIMESTAMPTZ + interval is STABLE in PostgreSQL).
ALTER TABLE public.account_activity
  DROP CONSTRAINT IF EXISTS chk_account_activity_retention_state;

ALTER TABLE public.account_activity
  ADD CONSTRAINT chk_account_activity_retention_state CHECK (
    (
      user_id IS NOT NULL
      AND is_anonymized = false
      AND account_deleted_at IS NULL
      AND retention_expires_at IS NULL
      AND retention_subject_id IS NULL
    )
    OR
    (
      user_id IS NULL
      AND is_anonymized = true
      AND account_deleted_at IS NOT NULL
      AND retention_expires_at IS NOT NULL
      AND retention_subject_id IS NOT NULL
      AND retention_expires_at > account_deleted_at
    )
  );

-- Partial index for fast, low-overhead 180-day expiration sweeps
CREATE INDEX IF NOT EXISTS idx_account_activity_retention_expires_at
  ON public.account_activity (retention_expires_at)
  WHERE is_anonymized = true AND user_id IS NULL AND retention_expires_at IS NOT NULL;

-- ------------------------------------------------------------------------------
-- 2. Harden RLS Read Policy (Strictly Exclude Retained/Anonymized Rows)
-- ------------------------------------------------------------------------------

DROP POLICY IF EXISTS "account_activity_select_own_policy" ON public.account_activity;
CREATE POLICY "account_activity_select_own_policy" ON public.account_activity
  FOR SELECT TO authenticated
  USING (
    user_id IS NOT NULL AND
    is_anonymized = false AND
    user_id = auth.uid() AND
    public.get_user_status() = 'approved'
  );

-- ------------------------------------------------------------------------------
-- 3. Insert Concurrency Validation, Timestamp Integrity & WORM Triggers
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.trg_account_activity_enforce_defaults()
RETURNS TRIGGER AS $$
DECLARE
  v_now TIMESTAMPTZ := now();
  v_op TEXT := COALESCE(current_setting('kryptrion.activity_op', true), '');
BEGIN
  -- Always use authoritative database server time (never client-supplied timestamps)
  NEW.created_at := v_now;

  -- Anonymized 'account_deleted' tombstone inserts are permitted strictly from the
  -- auth.users deletion trigger context, with forced non-backdatable 180-day expiry.
  IF NEW.is_anonymized = true OR NEW.user_id IS NULL THEN
    IF pg_trigger_depth() < 1 OR v_op <> 'anonymize_deleted_user' THEN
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
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION public.trg_account_activity_enforce_defaults() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.trg_enforce_immutable_account_activity()
RETURNS TRIGGER AS $$
DECLARE
  v_now TIMESTAMPTZ := now();
  v_op TEXT := COALESCE(current_setting('kryptrion.activity_op', true), '');
BEGIN
  IF TG_OP = 'UPDATE' THEN
    -- Permit ONLY the one-way anonymization transition executed inside the
    -- auth.users deletion trigger after OLD.user_id has been deleted from auth.users.
    IF pg_trigger_depth() >= 1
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
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION public.trg_enforce_immutable_account_activity() FROM PUBLIC, anon, authenticated;

-- Tighten EXECUTE grants on Phase 5 base trigger functions to match
REVOKE ALL ON FUNCTION public.trg_record_profile_insert_activity() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.trg_record_profile_update_activity() FROM PUBLIC, anon, authenticated;

-- ------------------------------------------------------------------------------
-- 4. Auth Deletion Anonymization Trigger (Explicit Metadata Allowlist)
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.handle_auth_user_deleted_activity()
RETURNS TRIGGER AS $$
DECLARE
  v_deleted_at TIMESTAMPTZ := now();
  v_expires_at TIMESTAMPTZ := v_deleted_at + interval '180 days';
  v_retention_subject_id UUID := gen_random_uuid();
BEGIN
  PERFORM set_config('kryptrion.activity_op', 'anonymize_deleted_user', true);

  -- Anonymize all existing activity rows for the deleted Auth user using an
  -- explicit non-PII metadata allowlist (discarding eventKey, session IDs, etc.).
  UPDATE public.account_activity
  SET
    user_id = NULL,
    retention_subject_id = v_retention_subject_id,
    is_anonymized = true,
    account_deleted_at = v_deleted_at,
    retention_expires_at = v_expires_at,
    metadata = jsonb_strip_nulls(
      jsonb_build_object(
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
    jsonb_build_object('anonymized', true, 'retentionDays', 180),
    v_deleted_at
  );

  PERFORM set_config('kryptrion.activity_op', '', true);
  RETURN OLD;
EXCEPTION
  WHEN OTHERS THEN
    PERFORM set_config('kryptrion.activity_op', '', true);
    RAISE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION public.handle_auth_user_deleted_activity() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS on_auth_user_deleted_account_activity ON auth.users;
CREATE TRIGGER on_auth_user_deleted_account_activity
  AFTER DELETE ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_auth_user_deleted_activity();

-- ------------------------------------------------------------------------------
-- 5. Controlled Retention Purge Function (Expired 180-Day Anonymized Rows Only)
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.purge_expired_account_activity(p_batch_size INTEGER DEFAULT 1000)
RETURNS JSONB AS $$
DECLARE
  v_batch_size INTEGER := LEAST(GREATEST(COALESCE(p_batch_size, 1000), 1), 10000);
  v_now TIMESTAMPTZ := now();
  v_purged_count INTEGER := 0;
BEGIN
  -- Validate actual caller identity using auth.role() and session_user (NOT current_user,
  -- which switches to the function owner inside SECURITY DEFINER).
  IF COALESCE(auth.role(), '') <> 'service_role'
     AND session_user NOT IN ('postgres', 'supabase_admin') THEN
    RAISE EXCEPTION 'Access Denied: Only service_role or database maintenance roles may purge expired account activity.';
  END IF;

  PERFORM set_config('kryptrion.activity_op', 'purge_expired_retention', true);

  WITH expired_batch AS (
    SELECT id
    FROM public.account_activity
    WHERE is_anonymized = true
      AND user_id IS NULL
      AND account_deleted_at IS NOT NULL
      AND retention_expires_at IS NOT NULL
      AND retention_expires_at <= v_now
    ORDER BY retention_expires_at ASC
    LIMIT v_batch_size
    FOR UPDATE SKIP LOCKED
  )
  DELETE FROM public.account_activity target
  USING expired_batch
  WHERE target.id = expired_batch.id;

  GET DIAGNOSTICS v_purged_count = ROW_COUNT;

  PERFORM set_config('kryptrion.activity_op', '', true);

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
      jsonb_build_object(
        'purgedCount', v_purged_count,
        'batchLimit', v_batch_size,
        'cutoffAt', v_now
      )
    );
  END IF;

  RETURN jsonb_build_object(
    'purgedCount', v_purged_count,
    'batchLimit', v_batch_size,
    'cutoffAt', v_now
  );
EXCEPTION
  WHEN OTHERS THEN
    PERFORM set_config('kryptrion.activity_op', '', true);
    RAISE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION public.purge_expired_account_activity(INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.purge_expired_account_activity(INTEGER) TO service_role;

-- ------------------------------------------------------------------------------
-- 6. Guarded Daily pg_cron Retention Schedule (With Server-Side Fallback Note)
-- ------------------------------------------------------------------------------

DO $$
DECLARE
  v_existing_job_id BIGINT;
BEGIN
  IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron')
     AND EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'cron') THEN
    SELECT jobid INTO v_existing_job_id
    FROM cron.job
    WHERE jobname = 'kryptrion-purge-expired-account-activity'
    LIMIT 1;

    IF v_existing_job_id IS NOT NULL THEN
      PERFORM cron.unschedule(v_existing_job_id);
    END IF;

    PERFORM cron.schedule(
      'kryptrion-purge-expired-account-activity',
      '0 3 * * *',
      $cron$
      DO $loop$
      DECLARE
        v_res JSONB;
      BEGIN
        LOOP
          v_res := public.purge_expired_account_activity(1000);
          EXIT WHEN COALESCE((v_res->>'purgedCount')::integer, 0) < 1000;
        END LOOP;
      END;
      $loop$;
      $cron$
    );
  ELSE
    RAISE NOTICE 'KRYPTRION Retention Setup: pg_cron extension is not active. Schedule a trusted server-side job with SUPABASE_SERVICE_ROLE_KEY to invoke public.purge_expired_account_activity(1000) daily in a bounded loop until purgedCount < 1000.';
  END IF;
END;
$$;

-- ==============================================================================
-- End of Migration: 20261114000000_account_activity_retention_180d.sql
-- ==============================================================================
