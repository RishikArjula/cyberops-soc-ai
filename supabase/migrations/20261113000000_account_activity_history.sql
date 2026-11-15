-- ==============================================================================
-- KRYPTRION — Dedicated Account Activity History Migration (Phase 5)
-- Version: 20261113000000_account_activity_history.sql
--
-- Security Invariants Enforced:
-- 1. Dedicated personal account activity table (public.account_activity) kept
--    strictly separate from operational SOC public.audit_logs.
-- 2. Strict RLS: Authenticated users can SELECT ONLY their own records
--    (user_id = auth.uid() AND public.get_user_status() = 'approved').
--    Super Admins have ZERO privileged access to other users' account activity.
-- 3. Ordinary authenticated/anon users CANNOT INSERT, UPDATE, or DELETE rows.
-- 4. Append-only WORM immutability triggers block all UPDATE/DELETE mutations.
-- 5. Server-generated timestamps enforced via BEFORE INSERT trigger.
-- 6. Safe metadata constraint prevents storing passwords, tokens, URLs, or secrets.
-- 7. Partial unique index prevents duplicate events keyed by eventKey.
-- 8. Additive AFTER INSERT / AFTER UPDATE triggers on public.user_profiles
--    record registration, profile edits, avatar changes, and account governance
--    transitions without altering existing audit_logs or triggers.
-- ==============================================================================

-- ------------------------------------------------------------------------------
-- 1. Table Definition: public.account_activity
-- ------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.account_activity (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL CHECK (event_type IN (
    'account_registered',
    'account_approved',
    'account_rejected',
    'account_suspended',
    'account_reactivated',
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
  )),
  event_category TEXT NOT NULL CHECK (event_category IN (
    'account_lifecycle',
    'profile',
    'security',
    'session'
  )),
  event_description TEXT NOT NULL CHECK (length(trim(event_description)) > 0 AND length(event_description) <= 500),
  event_status TEXT NOT NULL CHECK (event_status IN ('success', 'failure')),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_account_activity_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
  CONSTRAINT chk_account_activity_safe_metadata CHECK (
    NOT (
      metadata ?| ARRAY[
        'password',
        'currentPassword',
        'current_password',
        'newPassword',
        'new_password',
        'passwordHash',
        'encrypted_password',
        'accessToken',
        'access_token',
        'refreshToken',
        'refresh_token',
        'token',
        'recoveryUrl',
        'recovery_url',
        'actionLink',
        'action_link',
        'signedUrl',
        'signed_url',
        'secret',
        'serviceRoleKey',
        'service_role_key'
      ]
    )
  )
);

-- Optimized index for reverse-chronological per-user pagination
CREATE INDEX IF NOT EXISTS idx_account_activity_user_created_at
  ON public.account_activity (user_id, created_at DESC, id DESC);

-- Partial unique index for idempotent event deduplication when metadata.eventKey is set
CREATE UNIQUE INDEX IF NOT EXISTS idx_account_activity_user_event_key
  ON public.account_activity (user_id, event_type, (metadata->>'eventKey'))
  WHERE (metadata ? 'eventKey');

-- ------------------------------------------------------------------------------
-- 2. Server Timestamp & WORM Immutability Triggers
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.trg_account_activity_enforce_defaults()
RETURNS TRIGGER AS $$
BEGIN
  -- Always use authoritative database server time
  NEW.created_at := now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE EXECUTE ON FUNCTION public.trg_account_activity_enforce_defaults() FROM public, anon;

DROP TRIGGER IF EXISTS trg_account_activity_enforce_defaults ON public.account_activity;
CREATE TRIGGER trg_account_activity_enforce_defaults
  BEFORE INSERT ON public.account_activity
  FOR EACH ROW EXECUTE FUNCTION public.trg_account_activity_enforce_defaults();

CREATE OR REPLACE FUNCTION public.trg_enforce_immutable_account_activity()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'Account Activity Policy Violation: Historical account activity records are strictly append-only and cannot be modified or deleted.';
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE EXECUTE ON FUNCTION public.trg_enforce_immutable_account_activity() FROM public, anon;

DROP TRIGGER IF EXISTS trg_account_activity_immutable_upd ON public.account_activity;
CREATE TRIGGER trg_account_activity_immutable_upd
  BEFORE UPDATE ON public.account_activity
  FOR EACH ROW EXECUTE FUNCTION public.trg_enforce_immutable_account_activity();

DROP TRIGGER IF EXISTS trg_account_activity_immutable_del ON public.account_activity;
CREATE TRIGGER trg_account_activity_immutable_del
  BEFORE DELETE ON public.account_activity
  FOR EACH ROW EXECUTE FUNCTION public.trg_enforce_immutable_account_activity();

-- ------------------------------------------------------------------------------
-- 3. Automatic Profile & Governance Activity Triggers on public.user_profiles
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.trg_record_profile_insert_activity()
RETURNS TRIGGER AS $$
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
    jsonb_build_object(
      'accountStatus', COALESCE(NEW.account_status, 'pending'),
      'eventKey', 'registered:' || NEW.id::text
    )
  )
  ON CONFLICT (user_id, event_type, (metadata->>'eventKey')) WHERE (metadata ? 'eventKey')
  DO NOTHING;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE EXECUTE ON FUNCTION public.trg_record_profile_insert_activity() FROM public, anon;

DROP TRIGGER IF EXISTS trg_record_profile_insert_activity ON public.user_profiles;
CREATE TRIGGER trg_record_profile_insert_activity
  AFTER INSERT ON public.user_profiles
  FOR EACH ROW EXECUTE FUNCTION public.trg_record_profile_insert_activity();

CREATE OR REPLACE FUNCTION public.trg_record_profile_update_activity()
RETURNS TRIGGER AS $$
DECLARE
  v_changed_fields TEXT[] := ARRAY[]::TEXT[];
  v_is_initial_approval BOOLEAN := false;
BEGIN
  -- 1. Profile cosmetic details (name, callsign, title)
  IF OLD.name IS DISTINCT FROM NEW.name THEN
    v_changed_fields := array_append(v_changed_fields, 'name');
  END IF;
  IF OLD.callsign IS DISTINCT FROM NEW.callsign THEN
    v_changed_fields := array_append(v_changed_fields, 'callsign');
  END IF;
  IF OLD.title IS DISTINCT FROM NEW.title THEN
    v_changed_fields := array_append(v_changed_fields, 'title');
  END IF;

  IF array_length(v_changed_fields, 1) IS NOT NULL THEN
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
      'Profile details updated (' || array_to_string(v_changed_fields, ', ') || ').',
      'success',
      jsonb_build_object('changedFields', to_jsonb(v_changed_fields))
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
        jsonb_build_object('storageBucket', 'avatars')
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
        jsonb_build_object('storageBucket', 'avatars')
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
        jsonb_build_object('storageBucket', 'avatars')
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
        jsonb_build_object(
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
        jsonb_build_object(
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
        jsonb_build_object(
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
        jsonb_build_object(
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
        jsonb_build_object(
          'previousRole', OLD.role,
          'newRole', NEW.role
        )
      );
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE EXECUTE ON FUNCTION public.trg_record_profile_update_activity() FROM public, anon;

DROP TRIGGER IF EXISTS trg_record_profile_update_activity ON public.user_profiles;
CREATE TRIGGER trg_record_profile_update_activity
  AFTER UPDATE ON public.user_profiles
  FOR EACH ROW EXECUTE FUNCTION public.trg_record_profile_update_activity();

-- ------------------------------------------------------------------------------
-- 4. Least-Privilege Grants & Row-Level Security (RLS)
-- ------------------------------------------------------------------------------

REVOKE ALL ON public.account_activity FROM anon, public;
REVOKE ALL ON public.account_activity FROM authenticated;

-- Authenticated clients receive read-only SELECT privileges; all writes go through
-- database triggers or trusted server-side service_role operations.
GRANT SELECT ON public.account_activity TO authenticated;
GRANT ALL ON public.account_activity TO service_role;

ALTER TABLE public.account_activity ENABLE ROW LEVEL SECURITY;

-- SELECT: Strictly own records only (Super Admins cannot read other users' personal activity)
DROP POLICY IF EXISTS "account_activity_select_own_policy" ON public.account_activity;
CREATE POLICY "account_activity_select_own_policy" ON public.account_activity
  FOR SELECT TO authenticated
  USING (
    user_id = auth.uid() AND
    public.get_user_status() = 'approved'
  );

-- INSERT: Restricted exclusively to trusted backend service_role
DROP POLICY IF EXISTS "account_activity_service_insert_policy" ON public.account_activity;
CREATE POLICY "account_activity_service_insert_policy" ON public.account_activity
  FOR INSERT TO service_role
  WITH CHECK (true);

-- Explicitly no INSERT, UPDATE, or DELETE policies for anon or authenticated roles.

-- ==============================================================================
-- End of Migration: 20261113000000_account_activity_history.sql
-- ==============================================================================
