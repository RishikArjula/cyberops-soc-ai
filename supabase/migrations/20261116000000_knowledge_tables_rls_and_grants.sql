-- ==============================================================================
-- KRYPTRION — Forward-Only Knowledge Tables RLS & Least-Privilege Grants
-- Version: 20261116000000_knowledge_tables_rls_and_grants.sql
--
-- Scope: Forward-only, non-destructive security hardening for the three RAG
-- knowledge reference tables queried by the KRYPTRION AI Copilot under caller
-- request-scoped JWT identity:
--   1. public.soc_analyst_knowledge       -> approved soc_analyst only
--   2. public.security_engineer_knowledge -> approved security_engineer only
--   3. public.it_operations_knowledge     -> approved it_operations only
--
-- Security & Compatibility Invariants:
-- - Zero DROP TABLE, CREATE TABLE, TRUNCATE, or row deletions (non-destructive).
-- - Drops both prior staging policy names (*_read_own_knowledge) and this
--   migration's canonical policy names (*_knowledge_select_policy) before
--   recreation for safe idempotent re-runs with zero stale permissive policies.
-- - Revokes ALL table privileges from PUBLIC, anon, authenticated, and
--   service_role, then grants SELECT only to authenticated.
-- - Keeps RLS enabled on all three knowledge tables.
-- - Super Admin remains excluded from raw knowledge table SELECT access;
--   Platform Intelligence continues using existing SECURITY DEFINER RPC
--   public.get_reference_datasets_summary() without modifying that RPC/grants.
-- - Enforces both account approval (public.is_approved() = true) and exact
--   authoritative role match (public.get_user_role()).
-- ==============================================================================

BEGIN;

-- ------------------------------------------------------------------------------
-- 1. public.soc_analyst_knowledge (SOC Analyst Exclusive SELECT)
-- ------------------------------------------------------------------------------
ALTER TABLE public.soc_analyst_knowledge ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.soc_analyst_knowledge FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.soc_analyst_knowledge FROM service_role;
GRANT SELECT ON TABLE public.soc_analyst_knowledge TO authenticated;

DROP POLICY IF EXISTS "soc_analyst_read_own_knowledge" ON public.soc_analyst_knowledge;
DROP POLICY IF EXISTS "soc_analyst_knowledge_select_policy" ON public.soc_analyst_knowledge;
CREATE POLICY "soc_analyst_knowledge_select_policy" ON public.soc_analyst_knowledge
  FOR SELECT TO authenticated
  USING (
    public.is_approved() = true
    AND public.get_user_role() = 'soc_analyst'
  );

-- ------------------------------------------------------------------------------
-- 2. public.security_engineer_knowledge (Security Engineer Exclusive SELECT)
-- ------------------------------------------------------------------------------
ALTER TABLE public.security_engineer_knowledge ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.security_engineer_knowledge FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.security_engineer_knowledge FROM service_role;
GRANT SELECT ON TABLE public.security_engineer_knowledge TO authenticated;

DROP POLICY IF EXISTS "security_engineer_read_own_knowledge" ON public.security_engineer_knowledge;
DROP POLICY IF EXISTS "security_engineer_knowledge_select_policy" ON public.security_engineer_knowledge;
CREATE POLICY "security_engineer_knowledge_select_policy" ON public.security_engineer_knowledge
  FOR SELECT TO authenticated
  USING (
    public.is_approved() = true
    AND public.get_user_role() = 'security_engineer'
  );

-- ------------------------------------------------------------------------------
-- 3. public.it_operations_knowledge (IT Operations Exclusive SELECT)
-- ------------------------------------------------------------------------------
ALTER TABLE public.it_operations_knowledge ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.it_operations_knowledge FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.it_operations_knowledge FROM service_role;
GRANT SELECT ON TABLE public.it_operations_knowledge TO authenticated;

DROP POLICY IF EXISTS "it_operations_read_own_knowledge" ON public.it_operations_knowledge;
DROP POLICY IF EXISTS "it_operations_knowledge_select_policy" ON public.it_operations_knowledge;
CREATE POLICY "it_operations_knowledge_select_policy" ON public.it_operations_knowledge
  FOR SELECT TO authenticated
  USING (
    public.is_approved() = true
    AND public.get_user_role() = 'it_operations'
  );

COMMIT;

-- ==============================================================================
-- End of Migration: 20261116000000_knowledge_tables_rls_and_grants.sql
-- ==============================================================================
