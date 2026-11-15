-- ==============================================================================
-- CyberOps SOC — Wave 1 Step 1: Secure public.platform_bootstrap_state
-- Migration: 20261114000300_secure_platform_bootstrap_state.sql
--
-- Security Hardening Applied (Finding 1):
-- 1. Revoke all privileges on public.platform_bootstrap_state from PUBLIC and anon
--    so anonymous clients cannot read Super Admin metadata (super_admin_id,
--    super_admin_email, bootstrap_ip, bootstrapped_at).
-- 2. Restrict authenticated table privileges strictly to SELECT (no client writes)
--    and drop the permissive bootstrap_read_policy (TO authenticated, anon USING (true)).
-- 3. Enforce strict RLS SELECT policy allowing ONLY approved super_admin users
--    (public.is_approved() = true AND public.get_user_role() = 'super_admin').
--    Pending, disabled, rejected, and non-admin operational roles receive 0 rows.
-- 4. Provide a minimal SECURITY DEFINER status RPC public.get_platform_bootstrap_status()
--    with locked search_path returning ONLY {"is_bootstrapped": <boolean>} for
--    authenticated connectivity probes and status checks without exposing any
--    Super Admin identity columns.
-- 5. Preserve service_role mutation policy (bootstrap_admin_mutation),
--    bootstrap_initial_super_admin(), existing triggers, FKs, and singleton row (id = 1).
-- ==============================================================================

BEGIN;

-- ------------------------------------------------------------------------------
-- 1. Table-Level Privilege Hardening (Least Privilege)
-- ------------------------------------------------------------------------------

-- Eliminate all anonymous and public role privileges on platform_bootstrap_state
REVOKE ALL ON TABLE public.platform_bootstrap_state FROM PUBLIC, anon;

-- Reset authenticated privileges to SELECT only (RLS strictly filters rows)
REVOKE ALL ON TABLE public.platform_bootstrap_state FROM authenticated;
GRANT SELECT ON TABLE public.platform_bootstrap_state TO authenticated;

-- Preserve full administrative privileges for backend service_role
GRANT ALL ON TABLE public.platform_bootstrap_state TO service_role;

-- Ensure Row-Level Security remains enabled
ALTER TABLE public.platform_bootstrap_state ENABLE ROW LEVEL SECURITY;

-- ------------------------------------------------------------------------------
-- 2. RLS Policy Replacement (Super Admin Read-Only)
-- ------------------------------------------------------------------------------

-- Remove legacy overly permissive read policy (formerly TO authenticated, anon USING (true))
DROP POLICY IF EXISTS "bootstrap_read_policy" ON public.platform_bootstrap_state;

-- Replace / create strict SELECT policy restricted to approved Super Admins only
DROP POLICY IF EXISTS "bootstrap_super_admin_read_policy" ON public.platform_bootstrap_state;
CREATE POLICY "bootstrap_super_admin_read_policy" ON public.platform_bootstrap_state
  FOR SELECT TO authenticated
  USING (
    public.is_approved() = true
    AND public.get_user_role() = 'super_admin'
  );

-- Note: "bootstrap_admin_mutation" (FOR ALL TO service_role USING (true) WITH CHECK (true))
-- from initial schema migration remains intact and untouched.

-- ------------------------------------------------------------------------------
-- 3. Minimal Bootstrap Status RPC (Boolean Only, Zero Super Admin PII)
-- ------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.get_platform_bootstrap_status()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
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

  RETURN jsonb_build_object(
    'is_bootstrapped', COALESCE(v_is_bootstrapped, false)
  );
END;
$$;

-- Revoke default public and anonymous execute permissions immediately
REVOKE ALL ON FUNCTION public.get_platform_bootstrap_status() FROM PUBLIC, anon;

-- Grant execute strictly to authenticated sessions and service_role
GRANT EXECUTE ON FUNCTION public.get_platform_bootstrap_status() TO authenticated, service_role;

COMMIT;
