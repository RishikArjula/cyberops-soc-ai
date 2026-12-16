-- ==============================================================================
-- KRYPTRION — Role-Based Platform User ID Preflight Report & Idempotent Backfill
-- File: supabase/scripts/review_and_backfill_platform_user_ids.sql
--
-- STATUS: REVIEW ONLY — DO NOT EXECUTE AGAINST PRODUCTION WITHOUT EXPLICIT APPROVAL.
--
-- Prerequisites (must already be reviewed and applied in order):
--   1. supabase/migrations/20261115000000_platform_identity_and_governance_upgrade.sql
--   2. supabase/migrations/20261115000100_harden_service_role_and_security_definer_functions.sql
--
-- Authoritative Identifier Design:
--   - Uses existing `public.user_profiles.platform_user_id` (no duplicate `user_code`
--     column or secondary user table).
--   - Preserves `auth.users.id` and `public.user_profiles.id` UUIDs untouched.
--   - Role Prefixes (independent PostgreSQL sequences):
--       soc_analyst       -> SOC (public.platform_id_seq_soc) -> SOC001, SOC002, ...
--       security_engineer -> SE  (public.platform_id_seq_se)  -> SE001, SE002, ...
--       it_operations     -> IT  (public.platform_id_seq_it)  -> IT001, IT002, ...
--       super_admin       -> SA  (public.platform_id_seq_sa)  -> SA001, SA002, ...
--   - IDs expand cleanly past 999 (e.g., SOC999 -> SOC1000) without truncation.
--   - IDs are immutable after assignment (preserved across profile edits and role changes).
--   - Safe to review and rerun (idempotent, monotonic non-rewinding sequence sync,
--     preserves `updated_at`, emits zero synthetic `audit_logs` or `account_activity` rows).
-- ==============================================================================

-- ==============================================================================
-- SECTION 1: READ-ONLY PREFLIGHT INSPECTION (SAFE TO RUN BEFORE ANY MUTATION)
-- ==============================================================================

-- 1A. Verify required column, constraints, sequences, and triggers exist
SELECT
  EXISTS (
    SELECT 1
    FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'user_profiles'
      AND column_name = 'platform_user_id'
  ) AS has_platform_user_id_column,
  EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint
    WHERE conname = 'uq_user_profiles_platform_user_id'
  ) AS has_unique_constraint,
  EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint
    WHERE conname = 'chk_user_profiles_platform_user_id_format'
  ) AS has_format_constraint,
  EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = 'user_profiles'
      AND t.tgname = 'trg_z_assign_platform_user_id'
      AND NOT t.tgisinternal
  ) AS has_auto_assign_trigger,
  (
    SELECT pg_catalog.count(*)
    FROM pg_catalog.pg_sequences
    WHERE schemaname = 'public'
      AND sequencename IN (
        'platform_id_seq_soc',
        'platform_id_seq_se',
        'platform_id_seq_it',
        'platform_id_seq_sa'
      )
  ) AS installed_role_sequences_count;

-- 1B. Per-role backfill estimate (how many profiles already have an ID vs require one)
--     Note: Pending users with role IS NULL intentionally wait until role approval.
SELECT
  COALESCE(up.role, 'unassigned_pending') AS role_bucket,
  CASE up.role
    WHEN 'soc_analyst' THEN 'SOC'
    WHEN 'security_engineer' THEN 'SE'
    WHEN 'it_operations' THEN 'IT'
    WHEN 'super_admin' THEN 'SA'
    ELSE 'NONE (pending role assignment)'
  END AS id_prefix,
  pg_catalog.count(*) AS total_profiles,
  pg_catalog.count(*) FILTER (WHERE up.platform_user_id IS NOT NULL) AS profiles_with_id,
  pg_catalog.count(*) FILTER (WHERE up.platform_user_id IS NULL AND up.role IS NOT NULL) AS profiles_requiring_backfill,
  pg_catalog.count(*) FILTER (WHERE up.platform_user_id IS NULL AND up.role IS NULL) AS pending_unassigned_profiles
FROM public.user_profiles up
GROUP BY up.role
ORDER BY
  CASE up.role
    WHEN 'super_admin' THEN 1
    WHEN 'soc_analyst' THEN 2
    WHEN 'security_engineer' THEN 3
    WHEN 'it_operations' THEN 4
    ELSE 5
  END;

-- 1C. Preflight data integrity check (duplicates or malformed existing IDs)
SELECT
  (
    SELECT pg_catalog.count(*)
    FROM (
      SELECT up.platform_user_id
      FROM public.user_profiles up
      WHERE up.platform_user_id IS NOT NULL
      GROUP BY up.platform_user_id
      HAVING pg_catalog.count(*) > 1
    ) d
  ) AS duplicate_id_groups,
  (
    SELECT pg_catalog.count(*)
    FROM public.user_profiles up
    WHERE up.platform_user_id IS NOT NULL
      AND up.platform_user_id !~ '^(SA|SOC|IT|SE)[0-9]{3,}$'
  ) AS malformed_id_count;


-- ==============================================================================
-- SECTION 2: TRANSACTIONAL, IDEMPOTENT BACKFILL (EXECUTE ONLY AFTER APPROVAL)
-- ==============================================================================
-- Run as a trusted database maintenance session (`postgres` or `supabase_admin`)
-- with no PostgREST JWT context, AFTER applying migrations 20261115000000 and
-- 20261115000100.

BEGIN;

DO $$
DECLARE
  v_has_col BOOLEAN := false;
  v_seq_count INTEGER := 0;
  v_dup_count BIGINT := 0;
  v_bad_count BIGINT := 0;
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
  v_assigned_count INTEGER := 0;
  v_rec RECORD;
BEGIN
  -- 2A. Fail closed if Wave 1B schema foundation is not yet installed
  SELECT EXISTS (
    SELECT 1
    FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'user_profiles'
      AND column_name = 'platform_user_id'
  ) INTO v_has_col;

  IF NOT v_has_col THEN
    RAISE EXCEPTION
      'Backfill Aborted: public.user_profiles.platform_user_id does not exist. Apply 20261115000000_platform_identity_and_governance_upgrade.sql and 20261115000100_harden_service_role_and_security_definer_functions.sql first.';
  END IF;

  SELECT pg_catalog.count(*) INTO v_seq_count
  FROM pg_catalog.pg_sequences
  WHERE schemaname = 'public'
    AND sequencename IN (
      'platform_id_seq_soc',
      'platform_id_seq_se',
      'platform_id_seq_it',
      'platform_id_seq_sa'
    );

  IF v_seq_count <> 4 THEN
    RAISE EXCEPTION
      'Backfill Aborted: Expected 4 role ID sequences, found %. Apply 20261115000000_platform_identity_and_governance_upgrade.sql first.',
      v_seq_count;
  END IF;

  -- 2B. Fail closed if existing data contains duplicates or malformed IDs
  SELECT pg_catalog.count(*) INTO v_dup_count
  FROM (
    SELECT up.platform_user_id
    FROM public.user_profiles up
    WHERE up.platform_user_id IS NOT NULL
    GROUP BY up.platform_user_id
    HAVING pg_catalog.count(*) > 1
  ) dups;

  IF v_dup_count > 0 THEN
    RAISE EXCEPTION
      'Backfill Aborted: Found % duplicate platform_user_id group(s). Resolve duplicates manually before running backfill.',
      v_dup_count;
  END IF;

  SELECT pg_catalog.count(*) INTO v_bad_count
  FROM public.user_profiles up
  WHERE up.platform_user_id IS NOT NULL
    AND up.platform_user_id !~ '^(SA|SOC|IT|SE)[0-9]{3,}$';

  IF v_bad_count > 0 THEN
    RAISE EXCEPTION
      'Backfill Aborted: Found % malformed platform_user_id value(s). Expected ^(SA|SOC|IT|SE)[0-9]{3,}$.',
      v_bad_count;
  END IF;

  -- 2C. Synchronize each role sequence monotonically (never rewinds below existing max or high-water mark)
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

  -- 2D. Deterministically assign IDs ONLY to existing role-assigned profiles lacking one.
  --     Trigger `trg_z_assign_platform_user_id` allocates from the authoritative role sequence.
  --     Trigger `trg_protect_profile_mutation` preserves `updated_at` and emits zero audit/activity noise.
  FOR v_rec IN
    SELECT up.id, up.updated_at
    FROM public.user_profiles up
    WHERE up.platform_user_id IS NULL
      AND up.role IS NOT NULL
    ORDER BY up.created_at ASC, up.id ASC
    FOR UPDATE
  LOOP
    UPDATE public.user_profiles
    SET updated_at = v_rec.updated_at
    WHERE id = v_rec.id
      AND platform_user_id IS NULL;

    v_assigned_count := v_assigned_count + 1;
  END LOOP;

  RAISE NOTICE 'KRYPTRION Role-Based User ID Backfill Complete: assigned % profile(s).', v_assigned_count;
END;
$$;

COMMIT;

-- ==============================================================================
-- SECTION 3: POST-BACKFILL VERIFICATION REPORT (READ-ONLY)
-- ==============================================================================

SELECT
  COALESCE(up.role, 'unassigned_pending') AS role_bucket,
  pg_catalog.count(*) AS total_profiles,
  pg_catalog.count(*) FILTER (WHERE up.platform_user_id IS NOT NULL) AS profiles_with_id,
  pg_catalog.count(*) FILTER (WHERE up.platform_user_id IS NULL AND up.role IS NOT NULL) AS remaining_missing_ids
FROM public.user_profiles up
GROUP BY up.role
ORDER BY role_bucket;
