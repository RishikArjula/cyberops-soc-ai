-- ==============================================================================
-- KRYPTRION — Wave 1B Stage 1: Platform Identity & User Governance Database Upgrade
-- Version: 20261115000000_platform_identity_and_governance_upgrade.sql
--
-- Scope: Database foundation ONLY (zero frontend/UI/seed/historical-migration changes).
--
-- Security & Compatibility Invariants Enforced:
-- 1. Unique, immutable, sequence-backed platform_user_id (SA001, SOC001, IT001, SE001,
--    expanding cleanly past 999 -> 1000+) generated exclusively server-side on initial role
--    assignment and preserved across future role changes. Never client-supplied (blocked
--    even for service_role INSERTs).
-- 2. Preflight duplicate & malformed platform_user_id checks fail closed BEFORE adding
--    constraints without altering or deleting conflicting records.
-- 3. Authoritative last_login_at column on public.user_profiles synced automatically from
--    verified login_succeeded account_activity events via structural trigger guards.
-- 4. Zero custom PostgreSQL GUC authorization flags (no kryptrion.profile_op / governance_*).
--    Direct client UPDATEs are blocked by both column-level GRANTs and trigger checks.
-- 5. Valid PostgreSQL grammar under SET search_path = '': uses SQL keywords COALESCE,
--    NULLIF, GREATEST and legitimate pg_catalog functions (pg_catalog.btrim,
--    pg_catalog.substr, 2-arg pg_catalog.substring(text, text)).
-- 6. Strict SECURITY DEFINER hardening: SET search_path = '', fully schema-qualified
--    table/sequence/function references, explicit postgres ownership (when role exists),
--    and least-privilege EXECUTE grants.
-- 7. Trusted DB maintenance/SQL-editor session predicate uses repository-evidenced
--    session_user IN ('postgres', 'supabase_admin') (NEVER current_user inside
--    SECURITY DEFINER) with auth.uid() IS NULL AND COALESCE(auth.role(), '') = '' and
--    evidence-bound backfill predicates.
-- 8. Consistent governance lock ordering in admin_govern_user_profile(): validate inputs/
--    session first, acquire platform_bootstrap_state (id = 1) FOR UPDATE lock BEFORE
--    reading/validating caller profile, then lock target user_profiles FOR UPDATE.
-- 9. Deterministic, non-rewinding, idempotent backfill preserving updated_at and emitting
--    zero synthetic audit_logs or account_activity rows.
-- ==============================================================================

BEGIN;

-- ------------------------------------------------------------------------------
-- 1. Schema Evolution & Non-Destructive Preflight Validation on public.user_profiles
-- ------------------------------------------------------------------------------

ALTER TABLE public.user_profiles
  ADD COLUMN IF NOT EXISTS platform_user_id TEXT NULL,
  ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ NULL;

DO $$
DECLARE
  v_dup_count BIGINT := 0;
  v_bad_count BIGINT := 0;
  v_sample_dup TEXT;
  v_sample_bad TEXT;
BEGIN
  SELECT pg_catalog.count(*), pg_catalog.min(dups.dup_id)
  INTO v_dup_count, v_sample_dup
  FROM (
    SELECT up.platform_user_id AS dup_id
    FROM public.user_profiles up
    WHERE up.platform_user_id IS NOT NULL
    GROUP BY up.platform_user_id
    HAVING pg_catalog.count(*) > 1
  ) dups;

  IF v_dup_count > 0 THEN
    RAISE EXCEPTION
      'Migration Preflight Failed: Found % duplicate existing platform_user_id value(s) (sample: "%"). Resolve conflicting records manually before applying constraints.',
      v_dup_count, v_sample_dup;
  END IF;

  SELECT pg_catalog.count(*), pg_catalog.min(up.platform_user_id)
  INTO v_bad_count, v_sample_bad
  FROM public.user_profiles up
  WHERE up.platform_user_id IS NOT NULL
    AND up.platform_user_id !~ '^(SA|SOC|IT|SE)[0-9]{3,}$';

  IF v_bad_count > 0 THEN
    RAISE EXCEPTION
      'Migration Preflight Failed: Found % malformed existing platform_user_id value(s) (sample: "%"). Expected ^(SA|SOC|IT|SE)[0-9]{3,}$. Resolve malformed records manually before applying constraints.',
      v_bad_count, v_sample_bad;
  END IF;
END;
$$;

ALTER TABLE public.user_profiles
  DROP CONSTRAINT IF EXISTS uq_user_profiles_platform_user_id;
ALTER TABLE public.user_profiles
  ADD CONSTRAINT uq_user_profiles_platform_user_id UNIQUE (platform_user_id);

ALTER TABLE public.user_profiles
  DROP CONSTRAINT IF EXISTS chk_user_profiles_platform_user_id_format;
ALTER TABLE public.user_profiles
  ADD CONSTRAINT chk_user_profiles_platform_user_id_format
  CHECK (platform_user_id IS NULL OR platform_user_id ~ '^(SA|SOC|IT|SE)[0-9]{3,}$');

CREATE INDEX IF NOT EXISTS idx_user_profiles_created_at
  ON public.user_profiles (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_user_profiles_last_login_at
  ON public.user_profiles (last_login_at DESC NULLS LAST);

-- ------------------------------------------------------------------------------
-- 2. Dedicated Role Sequences (Locked Down from Client Access)
-- ------------------------------------------------------------------------------

CREATE SEQUENCE IF NOT EXISTS public.platform_id_seq_sa START WITH 1 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS public.platform_id_seq_soc START WITH 1 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS public.platform_id_seq_it START WITH 1 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS public.platform_id_seq_se START WITH 1 INCREMENT BY 1;

REVOKE ALL ON SEQUENCE
  public.platform_id_seq_sa,
  public.platform_id_seq_soc,
  public.platform_id_seq_it,
  public.platform_id_seq_se
FROM PUBLIC, anon, authenticated;

GRANT USAGE, SELECT, UPDATE ON SEQUENCE
  public.platform_id_seq_sa,
  public.platform_id_seq_soc,
  public.platform_id_seq_it,
  public.platform_id_seq_se
TO service_role;

-- ------------------------------------------------------------------------------
-- 3. Immutable Prefix Mapping & Hardened Role/Status Helpers (search_path = '')
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.get_platform_id_prefix(p_role TEXT)
RETURNS TEXT
LANGUAGE sql
IMMUTABLE
SET search_path = ''
AS $$
  SELECT CASE p_role
    WHEN 'super_admin' THEN 'SA'
    WHEN 'soc_analyst' THEN 'SOC'
    WHEN 'it_operations' THEN 'IT'
    WHEN 'security_engineer' THEN 'SE'
    ELSE NULL
  END;
$$;

REVOKE ALL ON FUNCTION public.get_platform_id_prefix(TEXT) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_platform_id_prefix(TEXT) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION public.get_user_role()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT up.role FROM public.user_profiles up WHERE up.id = auth.uid();
$$;

REVOKE ALL ON FUNCTION public.get_user_role() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_user_role() TO authenticated, service_role;

CREATE OR REPLACE FUNCTION public.get_user_status()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT up.account_status FROM public.user_profiles up WHERE up.id = auth.uid();
$$;

REVOKE ALL ON FUNCTION public.get_user_status() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_user_status() TO authenticated, service_role;

-- ------------------------------------------------------------------------------
-- 4. Privilege & RLS Hardening on public.user_profiles
-- ------------------------------------------------------------------------------

REVOKE ALL ON TABLE public.user_profiles FROM PUBLIC, anon, authenticated;

GRANT SELECT ON TABLE public.user_profiles TO authenticated;

-- Direct client INSERT restricted strictly to registration payload columns
GRANT INSERT (id, email, name, role, account_status, callsign, title)
  ON TABLE public.user_profiles TO authenticated;

-- Direct client UPDATE restricted strictly to self-service cosmetic columns
GRANT UPDATE (name, callsign, title, avatar_url, updated_at)
  ON TABLE public.user_profiles TO authenticated;

GRANT ALL ON TABLE public.user_profiles TO service_role;

-- Harden INSERT policy so authenticated self-registration cannot supply privileged/system fields
DROP POLICY IF EXISTS "profiles_insert_policy" ON public.user_profiles;
CREATE POLICY "profiles_insert_policy" ON public.user_profiles
  FOR INSERT TO authenticated
  WITH CHECK (
    id = auth.uid()
    AND role IS NULL
    AND account_status = 'pending'
    AND approved_by IS NULL
    AND approved_at IS NULL
    AND platform_user_id IS NULL
    AND last_login_at IS NULL
    AND last_audit_id IS NULL
  );

-- ------------------------------------------------------------------------------
-- 5. Auth Signup Provisioning Trigger Function (Strict search_path = '')
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_name TEXT;
  v_callsign TEXT;
BEGIN
  v_name := COALESCE(
    NEW.raw_user_meta_data->>'full_name',
    NEW.raw_user_meta_data->>'name',
    pg_catalog.split_part(NEW.email, '@', 1)
  );

  v_callsign := pg_catalog.upper(
    pg_catalog.substr(
      pg_catalog.regexp_replace(v_name, '[^a-zA-Z0-9]', '', 'g'),
      1,
      8
    )
  );
  IF v_callsign = '' OR v_callsign IS NULL THEN
    v_callsign := 'OPERATOR';
  END IF;

  INSERT INTO public.user_profiles (
    id,
    email,
    name,
    role,
    account_status,
    callsign,
    title,
    created_at,
    updated_at
  ) VALUES (
    NEW.id,
    NEW.email,
    v_name,
    NULL,
    'pending',
    v_callsign,
    'Pending Operator',
    pg_catalog.now(),
    pg_catalog.now()
  )
  ON CONFLICT (id) DO NOTHING;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;

-- ------------------------------------------------------------------------------
-- 6. INSERT Protection Trigger (Unconditional System-Column Guard)
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.trg_enforce_new_profile_defaults()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  -- System-generated identity and activity-synced columns cannot be supplied on INSERT
  -- by ANY caller, including service_role.
  IF NEW.platform_user_id IS NOT NULL THEN
    RAISE EXCEPTION 'Security Policy Violation: platform_user_id is system-generated and cannot be supplied on INSERT.';
  END IF;
  NEW.platform_user_id := NULL;

  IF NEW.last_login_at IS NOT NULL THEN
    RAISE EXCEPTION 'Security Policy Violation: last_login_at cannot be supplied on INSERT; it is populated solely from verified login activity.';
  END IF;
  NEW.last_login_at := NULL;

  -- Non-service-role registrations must strictly enter as unassigned pending profiles
  IF COALESCE(auth.role(), '') IS DISTINCT FROM 'service_role' THEN
    IF auth.uid() IS NOT NULL AND (
      NEW.role IS NOT NULL
      OR NEW.account_status IS DISTINCT FROM 'pending'
      OR NEW.approved_by IS NOT NULL
      OR NEW.approved_at IS NOT NULL
      OR NEW.last_audit_id IS NOT NULL
    ) THEN
      RAISE EXCEPTION 'Security Policy Violation: Direct registration cannot assign roles, approval status, or system-managed identity fields.';
    END IF;

    NEW.role := NULL;
    NEW.account_status := 'pending';
    NEW.approved_by := NULL;
    NEW.approved_at := NULL;
    NEW.last_audit_id := NULL;
    NEW.created_at := pg_catalog.now();
    NEW.updated_at := pg_catalog.now();
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_enforce_new_profile_defaults() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_new_profile_defaults ON public.user_profiles;
CREATE TRIGGER trg_new_profile_defaults
  BEFORE INSERT ON public.user_profiles
  FOR EACH ROW EXECUTE FUNCTION public.trg_enforce_new_profile_defaults();

-- ------------------------------------------------------------------------------
-- 7. UPDATE Protection Trigger (Zero Custom GUCs, Evidence-Bound Syncs & Audit)
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.trg_protect_user_profile_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  active_admin_count INTEGER;
  v_audit_id UUID;
  v_now TIMESTAMPTZ := pg_catalog.now();
  v_is_last_login_sync BOOLEAN := false;
  v_is_backfill_only BOOLEAN := false;
  v_has_valid_pre_audit BOOLEAN := false;
  -- Identify original maintenance/SQL-editor connection strictly via session_user
  -- (never current_user, which changes to function owner inside SECURITY DEFINER)
  -- and only when no PostgREST JWT claim context exists.
  v_is_trusted_db_session BOOLEAN := (
    session_user IN ('postgres', 'supabase_admin')
    AND auth.uid() IS NULL
    AND COALESCE(auth.role(), '') = ''
  );
BEGIN
  -- Structural immutability invariants
  NEW.id := OLD.id;
  NEW.created_at := OLD.created_at;

  -- Preserve already-assigned platform_user_id unconditionally
  IF OLD.platform_user_id IS NOT NULL THEN
    NEW.platform_user_id := OLD.platform_user_id;
  END IF;

  -- Non-super-admin authenticated operators may ONLY mutate cosmetic profile fields
  IF COALESCE(auth.role(), '') IS DISTINCT FROM 'service_role'
     AND NOT v_is_trusted_db_session
     AND (
       public.get_user_role() IS DISTINCT FROM 'super_admin'
       OR public.get_user_status() IS DISTINCT FROM 'approved'
     ) THEN
    IF (
      OLD.email IS DISTINCT FROM NEW.email OR
      OLD.role IS DISTINCT FROM NEW.role OR
      OLD.account_status IS DISTINCT FROM NEW.account_status OR
      OLD.approved_by IS DISTINCT FROM NEW.approved_by OR
      OLD.approved_at IS DISTINCT FROM NEW.approved_at OR
      OLD.last_audit_id IS DISTINCT FROM NEW.last_audit_id OR
      OLD.platform_user_id IS DISTINCT FROM NEW.platform_user_id OR
      OLD.last_login_at IS DISTINCT FROM NEW.last_login_at
    ) THEN
      RAISE EXCEPTION 'Access Denied: Operators may only update cosmetic profile details (name, callsign, title, avatar_url).';
    END IF;
  END IF;

  -- Handle last_login_at mutations: allowed ONLY from account_activity trigger or
  -- evidence-bound migration backfill with matching activity/auth login timestamp.
  IF OLD.last_login_at IS DISTINCT FROM NEW.last_login_at THEN
    IF (
      OLD.email IS DISTINCT FROM NEW.email OR
      OLD.name IS DISTINCT FROM NEW.name OR
      OLD.role IS DISTINCT FROM NEW.role OR
      OLD.account_status IS DISTINCT FROM NEW.account_status OR
      OLD.callsign IS DISTINCT FROM NEW.callsign OR
      OLD.title IS DISTINCT FROM NEW.title OR
      OLD.avatar_url IS DISTINCT FROM NEW.avatar_url OR
      OLD.approved_by IS DISTINCT FROM NEW.approved_by OR
      OLD.approved_at IS DISTINCT FROM NEW.approved_at OR
      OLD.last_audit_id IS DISTINCT FROM NEW.last_audit_id OR
      OLD.platform_user_id IS DISTINCT FROM NEW.platform_user_id OR
      NEW.last_login_at IS NULL
    ) THEN
      RAISE EXCEPTION 'Security Policy Violation: last_login_at updates must be isolated and non-null.';
    END IF;

    -- Path A: Runtime AFTER INSERT trigger on public.account_activity (login_succeeded)
    IF pg_catalog.pg_trigger_depth() >= 2
       AND NEW.last_login_at >= COALESCE(OLD.last_login_at, '-infinity'::pg_catalog.timestamptz)
       AND EXISTS (
         SELECT 1
         FROM public.account_activity aa
         WHERE aa.user_id = OLD.id
           AND aa.event_type = 'login_succeeded'
           AND aa.event_status = 'success'
           AND aa.is_anonymized = false
           AND aa.created_at = NEW.last_login_at
       ) THEN
      v_is_last_login_sync := true;
    -- Path B: Evidence-bound migration backfill (trusted DB session + exact evidence match)
    ELSIF v_is_trusted_db_session
       AND (
         NEW.last_login_at = (
           SELECT pg_catalog.max(aa.created_at)
           FROM public.account_activity aa
           WHERE aa.user_id = OLD.id
             AND aa.event_type = 'login_succeeded'
             AND aa.event_status = 'success'
             AND aa.is_anonymized = false
         )
         OR (
           OLD.last_login_at IS NULL
           AND OLD.account_status = 'approved'
           AND NEW.last_login_at = (
             SELECT au.last_sign_in_at
             FROM auth.users au
             WHERE au.id = OLD.id
           )
         )
       ) THEN
      v_is_last_login_sync := true;
    END IF;

    IF NOT v_is_last_login_sync THEN
      RAISE EXCEPTION 'Security Policy Violation: last_login_at can only be updated from verified login activity or evidence-bound migration backfill.';
    END IF;

    NEW.updated_at := OLD.updated_at;
    RETURN NEW;
  END IF;

  -- Protect the last active Super Admin from demotion or disabling using consistent
  -- lock ordering on singleton platform_bootstrap_state (id = 1) FIRST.
  IF (OLD.role = 'super_admin' AND OLD.account_status = 'approved')
     AND (NEW.role IS DISTINCT FROM 'super_admin' OR NEW.account_status IS DISTINCT FROM 'approved') THEN
    PERFORM 1 FROM public.platform_bootstrap_state WHERE id = 1 FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Security Policy Invariant Violation: platform_bootstrap_state lock row (id=1) is missing.';
    END IF;

    SELECT pg_catalog.count(*) INTO active_admin_count
    FROM public.user_profiles
    WHERE role = 'super_admin' AND account_status = 'approved' AND id <> OLD.id;

    IF active_admin_count < 1 THEN
      RAISE EXCEPTION 'Security Policy Violation: Cannot demote or disable the last active Super Admin.';
    END IF;
  END IF;

  -- Check for role or status governance mutation
  IF (OLD.role IS DISTINCT FROM NEW.role OR OLD.account_status IS DISTINCT FROM NEW.account_status) THEN
    IF COALESCE(auth.role(), '') IS DISTINCT FROM 'service_role'
       AND NOT v_is_trusted_db_session THEN
      IF (
        public.get_user_role() IS DISTINCT FROM 'super_admin'
        OR public.get_user_status() IS DISTINCT FROM 'approved'
      ) THEN
        RAISE EXCEPTION 'Access Denied: Only approved Super Admins can assign roles or change account statuses.';
      END IF;

      -- Anti-self-approval / anti-self-demotion guard
      IF OLD.id = auth.uid() THEN
        RAISE EXCEPTION 'Security Policy Violation: Administrators cannot approve themselves or alter their own roles.';
      END IF;

      -- Anti-privilege-escalation: Super Admin role can only be provisioned by bootstrap
      IF (NEW.role = 'super_admin' AND (OLD.role IS DISTINCT FROM NEW.role OR OLD.role IS NULL)) THEN
        RAISE EXCEPTION 'Security Policy Violation: Super Admin role can only be provisioned through server bootstrap.';
      END IF;

      -- Permitted operational roles restriction
      IF NEW.role IS NOT NULL AND NEW.role NOT IN ('soc_analyst', 'security_engineer', 'it_operations') THEN
        IF NOT (NEW.role = 'super_admin' AND OLD.role = 'super_admin') THEN
          RAISE EXCEPTION 'Security Policy Violation: Invalid operational role assigned.';
        END IF;
      END IF;
    END IF;

    -- Stamp approval metadata when transitioning into approved state
    IF (NEW.account_status = 'approved' AND OLD.account_status IS DISTINCT FROM 'approved') THEN
      NEW.approved_by := COALESCE(auth.uid(), OLD.approved_by);
      NEW.approved_at := v_now;
    END IF;

    -- Validate or synthesize single WORM platform audit entry (zero duplicates)
    IF NEW.last_audit_id IS NOT NULL AND NEW.last_audit_id IS DISTINCT FROM OLD.last_audit_id THEN
      PERFORM 1
      FROM public.audit_logs al
      WHERE al.id = NEW.last_audit_id
        AND al.audit_category = 'platform'
        AND pg_catalog.lower(pg_catalog.btrim(al.target_resource)) = pg_catalog.lower(pg_catalog.btrim(OLD.email))
        AND al.actor_id IS NOT DISTINCT FROM auth.uid()
        AND NOT EXISTS (
          SELECT 1
          FROM public.user_profiles up
          WHERE up.last_audit_id = NEW.last_audit_id
            AND up.id <> OLD.id
        );

      IF NOT FOUND THEN
        RAISE EXCEPTION 'Security Policy Violation: Invalid or unauthorized last_audit_id governance correlation.';
      END IF;

      v_has_valid_pre_audit := true;
    END IF;

    IF NOT v_has_valid_pre_audit THEN
      v_audit_id := pg_catalog.gen_random_uuid();
      INSERT INTO public.audit_logs (
        id,
        audit_category,
        actor_id,
        actor_name,
        actor_role,
        action_type,
        target_resource,
        justification,
        status,
        is_simulated,
        system_note
      ) VALUES (
        v_audit_id,
        'platform',
        auth.uid(),
        COALESCE(
          (SELECT up.name FROM public.user_profiles up WHERE up.id = auth.uid()),
          CASE
            WHEN auth.role() = 'service_role' OR v_is_trusted_db_session THEN 'Platform Bootstrap Service'
            ELSE 'Platform Administrator'
          END
        ),
        CASE
          WHEN (NEW.role = 'super_admin' AND (OLD.role IS DISTINCT FROM NEW.role OR OLD.role IS NULL)) THEN 'system'
          ELSE 'super_admin'
        END,
        CASE
          WHEN (NEW.role = 'super_admin' AND (OLD.role IS DISTINCT FROM NEW.role OR OLD.role IS NULL)) THEN 'platform_bootstrap'
          WHEN NEW.account_status = 'approved' THEN 'unlock_account'
          ELSE 'lock_account'
        END,
        pg_catalog.lower(pg_catalog.btrim(NEW.email)),
        CASE
          WHEN (NEW.role = 'super_admin' AND (OLD.role IS DISTINCT FROM NEW.role OR OLD.role IS NULL)) THEN 'Initial Super Admin platform bootstrap authorization.'
          WHEN NEW.account_status = 'approved' THEN 'Operator access approved. Assigned role: ' || COALESCE(NEW.role, 'unassigned')
          WHEN NEW.account_status = 'rejected' THEN 'Operator access request rejected.'
          ELSE 'Account status changed to ' || NEW.account_status
        END,
        'SUCCESS',
        false,
        CASE
          WHEN (NEW.role = 'super_admin' AND (OLD.role IS DISTINCT FROM NEW.role OR OLD.role IS NULL)) THEN 'Automated database governance audit record generated during initial Super Admin bootstrap.'
          ELSE 'Automated database governance audit record generated during user_profiles mutation.'
        END
      );

      NEW.last_audit_id := v_audit_id;
    END IF;
  END IF;

  -- Preserve updated_at ONLY during trusted migration platform_user_id backfill where no
  -- profile fields change (runs before trg_z_assign_platform_user_id, so check OLD.platform_user_id IS NULL).
  IF (
    OLD.email IS NOT DISTINCT FROM NEW.email
    AND OLD.name IS NOT DISTINCT FROM NEW.name
    AND OLD.role IS NOT DISTINCT FROM NEW.role
    AND OLD.account_status IS NOT DISTINCT FROM NEW.account_status
    AND OLD.callsign IS NOT DISTINCT FROM NEW.callsign
    AND OLD.title IS NOT DISTINCT FROM NEW.title
    AND OLD.avatar_url IS NOT DISTINCT FROM NEW.avatar_url
    AND OLD.approved_by IS NOT DISTINCT FROM NEW.approved_by
    AND OLD.approved_at IS NOT DISTINCT FROM NEW.approved_at
    AND OLD.last_audit_id IS NOT DISTINCT FROM NEW.last_audit_id
    AND OLD.last_login_at IS NOT DISTINCT FROM NEW.last_login_at
    AND OLD.updated_at IS NOT DISTINCT FROM NEW.updated_at
    AND OLD.platform_user_id IS NULL
    AND NEW.role IS NOT NULL
    AND v_is_trusted_db_session
  ) THEN
    v_is_backfill_only := true;
  END IF;

  IF v_is_backfill_only THEN
    NEW.updated_at := OLD.updated_at;
  ELSE
    NEW.updated_at := v_now;
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_protect_user_profile_mutation() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_protect_profile_mutation ON public.user_profiles;
CREATE TRIGGER trg_protect_profile_mutation
  BEFORE UPDATE ON public.user_profiles
  FOR EACH ROW EXECUTE FUNCTION public.trg_protect_user_profile_mutation();

-- ------------------------------------------------------------------------------
-- 8. Server-Side Platform User ID Assignment Trigger (Alphabetically Final BEFORE Trigger)
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.trg_assign_platform_user_id()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_prefix TEXT;
  v_seq_name TEXT;
  v_seq BIGINT;
BEGIN
  -- Once assigned, platform_user_id is permanent across role changes and status transitions
  IF TG_OP = 'UPDATE' AND OLD.platform_user_id IS NOT NULL THEN
    NEW.platform_user_id := OLD.platform_user_id;
    RETURN NEW;
  END IF;

  -- Defense-in-depth independent of trigger firing order
  IF TG_OP = 'INSERT'
     AND COALESCE(auth.role(), '') IS DISTINCT FROM 'service_role'
     AND NEW.role IS NOT NULL THEN
    RAISE EXCEPTION 'Security Policy Violation: Non-service inserts cannot assign a platform role or platform_user_id.';
  END IF;

  -- Pending users with unassigned role do not receive a platform_user_id yet
  IF NEW.role IS NULL THEN
    NEW.platform_user_id := NULL;
    RETURN NEW;
  END IF;

  -- Discard any caller-supplied ID; always generate from the trusted role sequence
  NEW.platform_user_id := NULL;

  CASE NEW.role
    WHEN 'super_admin' THEN
      v_prefix := 'SA';
      v_seq_name := 'public.platform_id_seq_sa';
    WHEN 'soc_analyst' THEN
      v_prefix := 'SOC';
      v_seq_name := 'public.platform_id_seq_soc';
    WHEN 'it_operations' THEN
      v_prefix := 'IT';
      v_seq_name := 'public.platform_id_seq_it';
    WHEN 'security_engineer' THEN
      v_prefix := 'SE';
      v_seq_name := 'public.platform_id_seq_se';
    ELSE
      RAISE EXCEPTION 'Security Policy Violation: Unsupported role "%" for platform_user_id assignment.', NEW.role;
  END CASE;

  v_seq := pg_catalog.nextval(v_seq_name::pg_catalog.regclass);
  NEW.platform_user_id := v_prefix || CASE
    WHEN v_seq < 1000 THEN pg_catalog.lpad(v_seq::pg_catalog.text, 3, '0')
    ELSE v_seq::pg_catalog.text
  END;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_assign_platform_user_id() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_z_assign_platform_user_id ON public.user_profiles;
CREATE TRIGGER trg_z_assign_platform_user_id
  BEFORE INSERT OR UPDATE ON public.user_profiles
  FOR EACH ROW EXECUTE FUNCTION public.trg_assign_platform_user_id();

-- ------------------------------------------------------------------------------
-- 9. Synchronize last_login_at from Verified login_succeeded Account Activity
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.sync_user_last_login_from_activity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NEW.event_type = 'login_succeeded'
     AND NEW.event_status = 'success'
     AND NEW.is_anonymized = false
     AND NEW.user_id IS NOT NULL THEN
    UPDATE public.user_profiles
    SET last_login_at = GREATEST(
      COALESCE(last_login_at, '-infinity'::pg_catalog.timestamptz),
      NEW.created_at
    )
    WHERE id = NEW.user_id
      AND (last_login_at IS NULL OR last_login_at < NEW.created_at);
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.sync_user_last_login_from_activity() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_sync_user_last_login ON public.account_activity;
CREATE TRIGGER trg_sync_user_last_login
  AFTER INSERT ON public.account_activity
  FOR EACH ROW
  WHEN (
    NEW.event_type = 'login_succeeded'
    AND NEW.event_status = 'success'
    AND NEW.is_anonymized = false
    AND NEW.user_id IS NOT NULL
  )
  EXECUTE FUNCTION public.sync_user_last_login_from_activity();

-- ------------------------------------------------------------------------------
-- 10. Authoritative Super Admin Governance RPC (Consistent Lock Ordering, Zero GUCs)
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.admin_govern_user_profile(
  p_target_user_id UUID,
  p_action TEXT,
  p_new_role TEXT DEFAULT NULL,
  p_justification TEXT DEFAULT NULL
)
RETURNS pg_catalog.jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_actor_id UUID := auth.uid();
  v_actor_role TEXT := auth.role();
  v_caller RECORD;
  v_target RECORD;
  v_updated RECORD;
  v_action TEXT := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_action, '')));
  v_new_role TEXT := NULLIF(pg_catalog.lower(pg_catalog.btrim(COALESCE(p_new_role, ''))), '');
  v_justification TEXT := pg_catalog.btrim(COALESCE(p_justification, ''));
  v_next_role TEXT;
  v_next_status TEXT;
  v_next_approved_by UUID;
  v_next_approved_at TIMESTAMPTZ;
  v_audit_id UUID;
  v_audit_action_type TEXT;
  v_audit_justification TEXT;
  v_audit_system_note TEXT;
  v_active_admin_count INTEGER;
  v_now TIMESTAMPTZ := pg_catalog.now();
BEGIN
  -- 1. Validate basic authenticated session and input invariants before acquiring locks
  IF v_actor_id IS NULL OR COALESCE(v_actor_role, '') IS DISTINCT FROM 'authenticated' THEN
    RAISE EXCEPTION 'Authentication Required: Interactive governance requires an authenticated human operator session.'
      USING ERRCODE = '42501';
  END IF;

  IF p_target_user_id IS NULL THEN
    RAISE EXCEPTION 'Governance Validation Error: Target user ID is required.'
      USING ERRCODE = '22023';
  END IF;

  -- Anti-self-mutation invariant
  IF p_target_user_id = v_actor_id THEN
    RAISE EXCEPTION 'Security Policy Violation: Administrators cannot govern, approve, demote, suspend, or deactivate their own account.'
      USING ERRCODE = '42501';
  END IF;

  IF v_action NOT IN ('approve', 'reject', 'change_role', 'suspend', 'deactivate', 'reactivate') THEN
    RAISE EXCEPTION 'Governance Validation Error: Unsupported governance action "%".', v_action
      USING ERRCODE = '22023';
  END IF;

  -- 2. Consistent lock ordering: acquire singleton platform_bootstrap_state (id = 1)
  --    exclusive lock FIRST before reading caller authorization or locking target user.
  PERFORM 1 FROM public.platform_bootstrap_state WHERE id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Security Policy Invariant Violation: platform_bootstrap_state lock row (id=1) is missing.';
  END IF;

  -- 3. Read and validate caller authorization profile under the singleton lock
  SELECT up.id, up.name, up.email, up.role, up.account_status, up.platform_user_id
  INTO v_caller
  FROM public.user_profiles up
  WHERE up.id = v_actor_id;

  IF NOT FOUND
     OR v_caller.role IS DISTINCT FROM 'super_admin'
     OR v_caller.account_status IS DISTINCT FROM 'approved' THEN
    RAISE EXCEPTION 'Access Denied: Only approved Super Admins may perform user governance actions.'
      USING ERRCODE = '42501';
  END IF;

  -- 4. Lock target user profile row
  SELECT up.*
  INTO v_target
  FROM public.user_profiles up
  WHERE up.id = p_target_user_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Governance Error: Target user profile (%) was not found.', p_target_user_id
      USING ERRCODE = 'P0002';
  END IF;

  -- 5. Validate action-specific rules and target state transitions
  v_next_role := v_target.role;
  v_next_status := v_target.account_status;
  v_next_approved_by := v_target.approved_by;
  v_next_approved_at := v_target.approved_at;

  IF v_action = 'approve' THEN
    IF v_target.account_status IS DISTINCT FROM 'pending' THEN
      RAISE EXCEPTION 'Governance State Error: Only pending accounts can be approved (current status: %).', v_target.account_status;
    END IF;
    IF v_new_role = 'super_admin' THEN
      RAISE EXCEPTION 'Security Policy Violation: Super Admin role cannot be assigned through user governance.';
    END IF;
    IF v_new_role IS NULL OR v_new_role NOT IN ('soc_analyst', 'security_engineer', 'it_operations') THEN
      RAISE EXCEPTION 'Governance Validation Error: Approval requires an operational role (soc_analyst, security_engineer, or it_operations).';
    END IF;

    v_next_role := v_new_role;
    v_next_status := 'approved';
    v_next_approved_by := v_actor_id;
    v_next_approved_at := v_now;
    v_audit_action_type := 'unlock_account';
    v_audit_justification := COALESCE(
      NULLIF(v_justification, ''),
      'Operator access approved. Assigned role: ' || v_next_role
    );
    v_audit_system_note := 'User account approved via hardened admin_govern_user_profile RPC.';

  ELSIF v_action = 'reject' THEN
    IF v_target.account_status IS DISTINCT FROM 'pending' THEN
      RAISE EXCEPTION 'Governance State Error: Only pending accounts can be rejected (current status: %).', v_target.account_status;
    END IF;

    v_next_status := 'rejected';
    v_audit_action_type := 'lock_account';
    v_audit_justification := COALESCE(
      NULLIF(v_justification, ''),
      'Operator registration request rejected.'
    );
    v_audit_system_note := 'Pending user registration rejected via hardened admin_govern_user_profile RPC.';

  ELSIF v_action = 'change_role' THEN
    IF v_target.account_status IN ('pending', 'rejected') THEN
      RAISE EXCEPTION 'Governance State Error: Role reassignment is prohibited while account status is "%".', v_target.account_status;
    END IF;
    IF v_new_role = 'super_admin' THEN
      RAISE EXCEPTION 'Security Policy Violation: Super Admin role cannot be assigned through user governance.';
    END IF;
    IF v_new_role IS NULL OR v_new_role NOT IN ('soc_analyst', 'security_engineer', 'it_operations') THEN
      RAISE EXCEPTION 'Governance Validation Error: Invalid operational role "%".', COALESCE(v_new_role, 'null');
    END IF;
    IF v_target.role IS NOT DISTINCT FROM v_new_role THEN
      RAISE EXCEPTION 'Governance Validation Error: Target user is already assigned role "%".', v_new_role;
    END IF;

    IF v_target.role = 'super_admin' AND v_target.account_status = 'approved' THEN
      SELECT pg_catalog.count(*) INTO v_active_admin_count
      FROM public.user_profiles up
      WHERE up.role = 'super_admin' AND up.account_status = 'approved' AND up.id <> v_target.id;
      IF v_active_admin_count < 1 THEN
        RAISE EXCEPTION 'Security Policy Violation: Cannot demote or disable the last active Super Admin.';
      END IF;
    END IF;

    v_next_role := v_new_role;
    v_audit_action_type := CASE WHEN v_next_status = 'approved' THEN 'unlock_account' ELSE 'lock_account' END;
    v_audit_justification := COALESCE(
      NULLIF(v_justification, ''),
      'Role reassigned from ' || COALESCE(v_target.role, 'unassigned') || ' to ' || v_next_role || '.'
    );
    v_audit_system_note := 'Operator role reassigned via hardened admin_govern_user_profile RPC.';

  ELSIF v_action IN ('suspend', 'deactivate') THEN
    IF pg_catalog.length(v_justification) < 5 THEN
      RAISE EXCEPTION 'Mandatory Justification Required: At least 5 non-whitespace characters are required to % an account.', v_action;
    END IF;
    IF v_target.account_status IN ('disabled', 'rejected') THEN
      RAISE EXCEPTION 'Governance State Error: Target account is already "%".', v_target.account_status;
    END IF;

    IF v_target.role = 'super_admin' AND v_target.account_status = 'approved' THEN
      SELECT pg_catalog.count(*) INTO v_active_admin_count
      FROM public.user_profiles up
      WHERE up.role = 'super_admin' AND up.account_status = 'approved' AND up.id <> v_target.id;
      IF v_active_admin_count < 1 THEN
        RAISE EXCEPTION 'Security Policy Violation: Cannot demote or disable the last active Super Admin.';
      END IF;
    END IF;

    v_next_status := 'disabled';
    v_audit_action_type := 'lock_account';
    v_audit_justification := v_justification;
    v_audit_system_note := CASE
      WHEN v_action = 'deactivate' THEN 'Account deactivated (retention-safe disable) via hardened admin_govern_user_profile RPC.'
      ELSE 'Account suspended via hardened admin_govern_user_profile RPC.'
    END;

  ELSIF v_action = 'reactivate' THEN
    IF v_target.account_status NOT IN ('disabled', 'rejected') THEN
      RAISE EXCEPTION 'Governance State Error: Only disabled or rejected accounts can be reactivated (current status: %).', v_target.account_status;
    END IF;

    IF v_new_role IS NOT NULL THEN
      IF v_new_role = 'super_admin' THEN
        RAISE EXCEPTION 'Security Policy Violation: Super Admin role cannot be assigned through user governance.';
      END IF;
      IF v_new_role NOT IN ('soc_analyst', 'security_engineer', 'it_operations') THEN
        RAISE EXCEPTION 'Governance Validation Error: Invalid operational role "%".', v_new_role;
      END IF;
      IF v_target.role = 'super_admin' AND v_target.account_status = 'approved' THEN
        SELECT pg_catalog.count(*) INTO v_active_admin_count
        FROM public.user_profiles up
        WHERE up.role = 'super_admin' AND up.account_status = 'approved' AND up.id <> v_target.id;
        IF v_active_admin_count < 1 THEN
          RAISE EXCEPTION 'Security Policy Violation: Cannot demote the last active Super Admin.';
        END IF;
      END IF;
      v_next_role := v_new_role;
    ELSIF v_target.role IS NULL THEN
      RAISE EXCEPTION 'Governance Validation Error: Reactivating an unassigned account requires specifying an operational role.';
    END IF;

    v_next_status := 'approved';
    v_next_approved_by := v_actor_id;
    v_next_approved_at := v_now;
    v_audit_action_type := 'unlock_account';
    v_audit_justification := COALESCE(
      NULLIF(v_justification, ''),
      'Account access reactivated with role ' || v_next_role || '.'
    );
    v_audit_system_note := 'User account reactivated via hardened admin_govern_user_profile RPC.';
  END IF;

  -- Create authoritative WORM platform audit record BEFORE updating user_profiles.last_audit_id
  v_audit_id := pg_catalog.gen_random_uuid();
  INSERT INTO public.audit_logs (
    id,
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
    v_audit_id,
    'platform',
    v_actor_id,
    v_caller.name,
    'super_admin',
    v_audit_action_type,
    pg_catalog.lower(pg_catalog.btrim(v_target.email)),
    v_audit_justification,
    'SUCCESS',
    false,
    v_audit_system_note,
    pg_catalog.jsonb_strip_nulls(
      pg_catalog.jsonb_build_object(
        'governance_action', v_action,
        'target_user_id', v_target.id,
        'target_platform_user_id', v_target.platform_user_id,
        'previous_role', v_target.role,
        'new_role', v_next_role,
        'previous_status', v_target.account_status,
        'new_status', v_next_status,
        'actor_platform_user_id', v_caller.platform_user_id
      )
    )
  );

  UPDATE public.user_profiles
  SET
    role = v_next_role,
    account_status = v_next_status,
    approved_by = v_next_approved_by,
    approved_at = v_next_approved_at,
    last_audit_id = v_audit_id
  WHERE id = v_target.id
  RETURNING * INTO v_updated;

  RETURN pg_catalog.jsonb_build_object(
    'id', v_updated.id,
    'platform_user_id', v_updated.platform_user_id,
    'email', v_updated.email,
    'name', v_updated.name,
    'role', v_updated.role,
    'account_status', v_updated.account_status,
    'approved_by', v_updated.approved_by,
    'approved_at', v_updated.approved_at,
    'last_audit_id', v_updated.last_audit_id,
    'last_login_at', v_updated.last_login_at,
    'updated_at', v_updated.updated_at,
    'governance_action', v_action
  );
END;
$$;

REVOKE ALL ON FUNCTION public.admin_govern_user_profile(UUID, TEXT, TEXT, TEXT)
  FROM PUBLIC, anon, service_role;
GRANT EXECUTE ON FUNCTION public.admin_govern_user_profile(UUID, TEXT, TEXT, TEXT)
  TO authenticated;

-- ------------------------------------------------------------------------------
-- 11. Scoped Super Admin Governance Activity Summary RPC (Sanitized Metadata Only)
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.get_user_governance_activity_summary(p_target_user_id UUID)
RETURNS TABLE (
  id UUID,
  event_type TEXT,
  event_category TEXT,
  event_status TEXT,
  created_at TIMESTAMPTZ
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_actor_id UUID := auth.uid();
  v_caller RECORD;
BEGIN
  IF v_actor_id IS NULL OR COALESCE(auth.role(), '') IS DISTINCT FROM 'authenticated' THEN
    RAISE EXCEPTION 'Authentication Required: Governance activity summary requires an authenticated session.'
      USING ERRCODE = '42501';
  END IF;

  IF p_target_user_id IS NULL THEN
    RAISE EXCEPTION 'Validation Error: Target user ID is required.'
      USING ERRCODE = '22023';
  END IF;

  SELECT up.role, up.account_status
  INTO v_caller
  FROM public.user_profiles up
  WHERE up.id = v_actor_id;

  IF NOT FOUND
     OR v_caller.role IS DISTINCT FROM 'super_admin'
     OR v_caller.account_status IS DISTINCT FROM 'approved' THEN
    RAISE EXCEPTION 'Access Denied: Only approved Super Admins may view user governance activity summaries.'
      USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
  SELECT
    aa.id,
    aa.event_type,
    aa.event_category,
    aa.event_status,
    aa.created_at
  FROM public.account_activity aa
  WHERE aa.user_id = p_target_user_id
    AND aa.is_anonymized = false
    AND aa.event_category IN ('account_lifecycle', 'session', 'security')
  ORDER BY aa.created_at DESC, aa.id DESC
  LIMIT 25;
END;
$$;

REVOKE ALL ON FUNCTION public.get_user_governance_activity_summary(UUID)
  FROM PUBLIC, anon, service_role;
GRANT EXECUTE ON FUNCTION public.get_user_governance_activity_summary(UUID)
  TO authenticated;

-- ------------------------------------------------------------------------------
-- 12. Explicit Function Ownership Hardening (postgres when available)
-- ------------------------------------------------------------------------------

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'postgres') THEN
    ALTER FUNCTION public.get_user_role() OWNER TO postgres;
    ALTER FUNCTION public.get_user_status() OWNER TO postgres;
    ALTER FUNCTION public.handle_new_user() OWNER TO postgres;
    ALTER FUNCTION public.trg_enforce_new_profile_defaults() OWNER TO postgres;
    ALTER FUNCTION public.trg_protect_user_profile_mutation() OWNER TO postgres;
    ALTER FUNCTION public.trg_assign_platform_user_id() OWNER TO postgres;
    ALTER FUNCTION public.sync_user_last_login_from_activity() OWNER TO postgres;
    ALTER FUNCTION public.admin_govern_user_profile(UUID, TEXT, TEXT, TEXT) OWNER TO postgres;
    ALTER FUNCTION public.get_user_governance_activity_summary(UUID) OWNER TO postgres;
  END IF;
END;
$$;

-- ------------------------------------------------------------------------------
-- 13. Deterministic, Non-Rewinding & Idempotent Backfill (Zero Audit/Activity Noise)
-- ------------------------------------------------------------------------------

DO $$
DECLARE
  v_max_sa BIGINT := 0;
  v_max_soc BIGINT := 0;
  v_max_it BIGINT := 0;
  v_max_se BIGINT := 0;
  v_seq_last BIGINT := 1;
  v_seq_called BOOLEAN := false;
  v_eff_sa BIGINT := 0;
  v_eff_soc BIGINT := 0;
  v_eff_it BIGINT := 0;
  v_eff_se BIGINT := 0;
  v_rec RECORD;
BEGIN
  -- 13A. Synchronize sequences safely using 2-arg pg_catalog.substring(text, text)
  --      and monotonic max(existing rows, existing sequence high-water mark) so
  --      previously allocated sequence numbers are never reused.
  SELECT COALESCE(
    pg_catalog.max((pg_catalog.substring(up.platform_user_id, '^SA([0-9]{3,})$'))::BIGINT),
    0
  ) INTO v_max_sa
  FROM public.user_profiles up
  WHERE up.platform_user_id ~ '^SA[0-9]{3,}$';

  SELECT COALESCE(
    pg_catalog.max((pg_catalog.substring(up.platform_user_id, '^SOC([0-9]{3,})$'))::BIGINT),
    0
  ) INTO v_max_soc
  FROM public.user_profiles up
  WHERE up.platform_user_id ~ '^SOC[0-9]{3,}$';

  SELECT COALESCE(
    pg_catalog.max((pg_catalog.substring(up.platform_user_id, '^IT([0-9]{3,})$'))::BIGINT),
    0
  ) INTO v_max_it
  FROM public.user_profiles up
  WHERE up.platform_user_id ~ '^IT[0-9]{3,}$';

  SELECT COALESCE(
    pg_catalog.max((pg_catalog.substring(up.platform_user_id, '^SE([0-9]{3,})$'))::BIGINT),
    0
  ) INTO v_max_se
  FROM public.user_profiles up
  WHERE up.platform_user_id ~ '^SE[0-9]{3,}$';

  SELECT last_value, is_called INTO v_seq_last, v_seq_called FROM public.platform_id_seq_sa;
  v_eff_sa := GREATEST(v_max_sa, CASE WHEN v_seq_called THEN v_seq_last ELSE 0 END);
  IF v_eff_sa > 0 THEN
    PERFORM pg_catalog.setval('public.platform_id_seq_sa', v_eff_sa, true);
  ELSE
    PERFORM pg_catalog.setval('public.platform_id_seq_sa', 1, false);
  END IF;

  SELECT last_value, is_called INTO v_seq_last, v_seq_called FROM public.platform_id_seq_soc;
  v_eff_soc := GREATEST(v_max_soc, CASE WHEN v_seq_called THEN v_seq_last ELSE 0 END);
  IF v_eff_soc > 0 THEN
    PERFORM pg_catalog.setval('public.platform_id_seq_soc', v_eff_soc, true);
  ELSE
    PERFORM pg_catalog.setval('public.platform_id_seq_soc', 1, false);
  END IF;

  SELECT last_value, is_called INTO v_seq_last, v_seq_called FROM public.platform_id_seq_it;
  v_eff_it := GREATEST(v_max_it, CASE WHEN v_seq_called THEN v_seq_last ELSE 0 END);
  IF v_eff_it > 0 THEN
    PERFORM pg_catalog.setval('public.platform_id_seq_it', v_eff_it, true);
  ELSE
    PERFORM pg_catalog.setval('public.platform_id_seq_it', 1, false);
  END IF;

  SELECT last_value, is_called INTO v_seq_last, v_seq_called FROM public.platform_id_seq_se;
  v_eff_se := GREATEST(v_max_se, CASE WHEN v_seq_called THEN v_seq_last ELSE 0 END);
  IF v_eff_se > 0 THEN
    PERFORM pg_catalog.setval('public.platform_id_seq_se', v_eff_se, true);
  ELSE
    PERFORM pg_catalog.setval('public.platform_id_seq_se', 1, false);
  END IF;

  -- 13B. Deterministically backfill platform_user_id for existing role-assigned profiles
  FOR v_rec IN
    SELECT up.id, up.updated_at
    FROM public.user_profiles up
    WHERE up.platform_user_id IS NULL
      AND up.role IS NOT NULL
    ORDER BY up.created_at ASC, up.id ASC
  LOOP
    UPDATE public.user_profiles
    SET updated_at = v_rec.updated_at
    WHERE id = v_rec.id
      AND platform_user_id IS NULL;
  END LOOP;

  -- 13C. Backfill last_login_at from latest verified login_succeeded activity first
  FOR v_rec IN
    SELECT up.id, aa_max.max_login_at
    FROM public.user_profiles up
    JOIN (
      SELECT aa.user_id, pg_catalog.max(aa.created_at) AS max_login_at
      FROM public.account_activity aa
      WHERE aa.event_type = 'login_succeeded'
        AND aa.event_status = 'success'
        AND aa.is_anonymized = false
        AND aa.user_id IS NOT NULL
      GROUP BY aa.user_id
    ) aa_max ON aa_max.user_id = up.id
    WHERE up.last_login_at IS NULL
       OR up.last_login_at < aa_max.max_login_at
  LOOP
    UPDATE public.user_profiles
    SET last_login_at = v_rec.max_login_at
    WHERE id = v_rec.id
      AND (last_login_at IS NULL OR last_login_at < v_rec.max_login_at);
  END LOOP;

  -- 13D. Fallback last_login_at backfill from auth.users.last_sign_in_at only where missing
  FOR v_rec IN
    SELECT up.id, au.last_sign_in_at
    FROM public.user_profiles up
    JOIN auth.users au ON au.id = up.id
    WHERE up.last_login_at IS NULL
      AND up.account_status = 'approved'
      AND au.last_sign_in_at IS NOT NULL
  LOOP
    UPDATE public.user_profiles
    SET last_login_at = v_rec.last_sign_in_at
    WHERE id = v_rec.id
      AND last_login_at IS NULL;
  END LOOP;
END;
$$;

COMMIT;

-- ==============================================================================
-- End of Migration: 20261115000000_platform_identity_and_governance_upgrade.sql
-- ==============================================================================
