-- KRYPTRION: Restrict account_activity service_role permissions.
-- Server activity recording requires INSERT only.
-- Retention cleanup and account deletion use SECURITY DEFINER functions.

REVOKE ALL ON TABLE public.account_activity FROM service_role;

GRANT INSERT ON TABLE public.account_activity TO service_role;
