-- ==============================================================================
-- KRYPTRION — Forward-Only Security Hardening: Restrict incident_tasks UPDATE RLS
-- Version: 20261117000000_restrict_incident_tasks_update_policy.sql
--
-- Scope: Forward-only, non-destructive RLS remediation ONLY:
-- - Drops and recreates "tasks_update_policy" on public.incident_tasks.
-- - Permits UPDATE strictly for:
--     1. Approved SOC Analysts (public.get_user_role() = 'soc_analyst'), or
--     2. Approved IT Operations users on rows where assigned_role = 'it_operations'.
-- - Excludes security_engineer and super_admin from UPDATE in both USING and
--   WITH CHECK clauses, aligning PostgreSQL RLS with ROLE_PERMISSIONS.
-- - Preserves "tasks_select_policy" unchanged so Security Engineers retain
--   read-only SELECT visibility (incident:read).
-- - Does NOT modify triggers, grants, historical migrations, users, or data.
-- ==============================================================================

BEGIN;

DROP POLICY IF EXISTS "tasks_update_policy" ON public.incident_tasks;

CREATE POLICY "tasks_update_policy" ON public.incident_tasks
  FOR UPDATE TO authenticated
  USING (
    public.get_user_status() = 'approved'
    AND (
      public.get_user_role() = 'soc_analyst'
      OR (
        public.get_user_role() = 'it_operations'
        AND assigned_role = 'it_operations'
      )
    )
  )
  WITH CHECK (
    public.get_user_status() = 'approved'
    AND (
      public.get_user_role() = 'soc_analyst'
      OR (
        public.get_user_role() = 'it_operations'
        AND assigned_role = 'it_operations'
      )
    )
  );

COMMIT;

-- ==============================================================================
-- End of Migration: 20261117000000_restrict_incident_tasks_update_policy.sql
-- ==============================================================================
