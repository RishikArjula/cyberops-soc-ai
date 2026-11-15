-- ==============================================================================
-- KRYPTRION — Auth Account Deletion Foreign-Key Compatibility Migration (Phase 5)
-- Version: 20261114000100_auth_deletion_fk_compatibility.sql
--
-- Security & Evidence Preservation Invariants:
-- 1. Resolves pre-existing Auth deletion FK blockers WITHOUT mutating, updating, or
--    deleting any historical audit_logs, alert_notes, or recommendation records.
-- 2. public.audit_logs.actor_id: drops ON DELETE SET NULL FK so WORM UPDATE trigger
--    (trg_audit_logs_immutable_upd) is never tripped and actor attribution stays intact.
-- 3. public.alert_notes.author_id: drops ON DELETE RESTRICT FK while retaining
--    BEFORE INSERT validation requiring new notes to reference a valid auth.users row.
-- 4. public.detection_improvement_recommendations (created_by & reviewed_by):
--    drops conflicting auth.users FKs while preserving creator/reviewer snapshots,
--    WORM protection, and Auth validation for newly created/assigned references.
-- 5. public.platform_bootstrap_state.super_admin_id: switches ON DELETE RESTRICT to
--    ON DELETE SET NULL, preserving singleton bootstrap state (is_bootstrapped,
--    bootstrapped_at, super_admin_email, bootstrap_ip).
-- 6. Preserves trg_protect_admin_deletion unchanged: deleting the last active,
--    approved Super Admin remains strictly blocked; deleting the original bootstrap
--    Super Admin succeeds ONLY when another active, approved Super Admin exists.
-- ==============================================================================

-- ------------------------------------------------------------------------------
-- 1. public.audit_logs.actor_id — Remove ON DELETE SET NULL FK (Preserve WORM)
-- ------------------------------------------------------------------------------

ALTER TABLE public.audit_logs
  DROP CONSTRAINT IF EXISTS audit_logs_actor_id_fkey;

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
    WHERE c.conrelid = 'public.audit_logs'::regclass
      AND c.contype = 'f'
      AND a.attname = 'actor_id'
  LOOP
    EXECUTE format('ALTER TABLE public.audit_logs DROP CONSTRAINT IF EXISTS %I', v_con.conname);
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION public.trg_audit_logs_validate_actor()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.actor_id IS NOT NULL THEN
    PERFORM 1 FROM auth.users u WHERE u.id = NEW.actor_id FOR KEY SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Audit Integrity Violation: Referenced actor_id does not exist in auth.users.';
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION public.trg_audit_logs_validate_actor() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_audit_logs_validate_actor ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_validate_actor
  BEFORE INSERT ON public.audit_logs
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_logs_validate_actor();

-- ------------------------------------------------------------------------------
-- 2. public.alert_notes.author_id — Remove ON DELETE RESTRICT FK + Validate Inserts
-- ------------------------------------------------------------------------------

ALTER TABLE public.alert_notes
  DROP CONSTRAINT IF EXISTS alert_notes_author_id_fkey;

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
    WHERE c.conrelid = 'public.alert_notes'::regclass
      AND c.contype = 'f'
      AND a.attname = 'author_id'
  LOOP
    EXECUTE format('ALTER TABLE public.alert_notes DROP CONSTRAINT IF EXISTS %I', v_con.conname);
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION public.trg_alert_notes_validate_author()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.author_id IS NULL THEN
    RAISE EXCEPTION 'Investigation Policy Violation: Alert note author_id is required.';
  END IF;

  PERFORM 1 FROM auth.users u WHERE u.id = NEW.author_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Investigation Integrity Violation: Referenced author_id does not exist in auth.users.';
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION public.trg_alert_notes_validate_author() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_alert_notes_validate_author ON public.alert_notes;
CREATE TRIGGER trg_alert_notes_validate_author
  BEFORE INSERT ON public.alert_notes
  FOR EACH ROW EXECUTE FUNCTION public.trg_alert_notes_validate_author();

-- ------------------------------------------------------------------------------
-- 3. public.detection_improvement_recommendations — Remove Auth FKs + Validate New Refs
-- ------------------------------------------------------------------------------

ALTER TABLE public.detection_improvement_recommendations
  DROP CONSTRAINT IF EXISTS detection_improvement_recommendations_created_by_fkey;

ALTER TABLE public.detection_improvement_recommendations
  DROP CONSTRAINT IF EXISTS detection_improvement_recommendations_reviewed_by_fkey;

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
    WHERE c.conrelid = 'public.detection_improvement_recommendations'::regclass
      AND c.contype = 'f'
      AND a.attname IN ('created_by', 'reviewed_by')
  LOOP
    EXECUTE format(
      'ALTER TABLE public.detection_improvement_recommendations DROP CONSTRAINT IF EXISTS %I',
      v_con.conname
    );
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION public.trg_recommendations_validate_auth_refs()
RETURNS TRIGGER AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.created_by IS NOT NULL THEN
      PERFORM 1 FROM auth.users u WHERE u.id = NEW.created_by FOR KEY SHARE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Recommendation Integrity Violation: Referenced created_by does not exist in auth.users.';
      END IF;
    END IF;

    IF NEW.reviewed_by IS NOT NULL THEN
      PERFORM 1 FROM auth.users u WHERE u.id = NEW.reviewed_by FOR KEY SHARE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Recommendation Integrity Violation: Referenced reviewed_by does not exist in auth.users.';
      END IF;
    END IF;
  ELSIF TG_OP = 'UPDATE' THEN
    -- Validate only newly assigned reviewer references so existing records authored by
    -- a previously deleted engineer can still be reviewed/completed.
    IF (OLD.reviewed_by IS DISTINCT FROM NEW.reviewed_by) AND NEW.reviewed_by IS NOT NULL THEN
      PERFORM 1 FROM auth.users u WHERE u.id = NEW.reviewed_by FOR KEY SHARE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Recommendation Integrity Violation: Referenced reviewed_by does not exist in auth.users.';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION public.trg_recommendations_validate_auth_refs() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_recommendations_validate_auth_refs ON public.detection_improvement_recommendations;
CREATE TRIGGER trg_recommendations_validate_auth_refs
  BEFORE INSERT OR UPDATE ON public.detection_improvement_recommendations
  FOR EACH ROW EXECUTE FUNCTION public.trg_recommendations_validate_auth_refs();

-- ------------------------------------------------------------------------------
-- 4. public.platform_bootstrap_state.super_admin_id — Permit ON DELETE SET NULL
-- ------------------------------------------------------------------------------

ALTER TABLE public.platform_bootstrap_state
  DROP CONSTRAINT IF EXISTS platform_bootstrap_state_super_admin_id_fkey;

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
    WHERE c.conrelid = 'public.platform_bootstrap_state'::regclass
      AND c.contype = 'f'
      AND a.attname = 'super_admin_id'
  LOOP
    EXECUTE format(
      'ALTER TABLE public.platform_bootstrap_state DROP CONSTRAINT IF EXISTS %I',
      v_con.conname
    );
  END LOOP;
END;
$$;

ALTER TABLE public.platform_bootstrap_state
  ADD CONSTRAINT platform_bootstrap_state_super_admin_id_fkey
  FOREIGN KEY (super_admin_id)
  REFERENCES auth.users(id)
  ON DELETE SET NULL;

-- Note: trg_protect_admin_deletion (BEFORE DELETE ON public.user_profiles) remains
-- unchanged and continues to block deletion of the last active, approved Super Admin.

-- ==============================================================================
-- End of Migration: 20261114000100_auth_deletion_fk_compatibility.sql
-- ==============================================================================
