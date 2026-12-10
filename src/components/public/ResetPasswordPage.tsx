import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
  Lock,
  Eye,
  EyeOff,
  AlertCircle,
  CheckCircle2,
  KeyRound,
  ArrowLeft,
  Info,
  ShieldCheck,
} from 'lucide-react';
import {
  useAuth,
  isRecoverySession,
  isVerifiedRecoverySession,
  isBootRecoveryCallbackContext,
} from '../../context/AuthContext';
import {
  MIN_PASSWORD_LENGTH,
  validatePasswordStrength,
  validateResetPasswordInput,
} from '../../types/auth';
import {
  supabase,
  isSupabaseConfigured,
  extractInitialAuthCallbackSnapshot,
  getInitialAuthCallbackSnapshot,
  consumeInitialAuthCallbackError,
} from '../../lib/supabaseClient';
import { BrandLogo } from '../common/BrandLogo';
import { PublicRoute } from './PublicHeader';

interface ResetPasswordPageProps {
  onNavigate: (route: PublicRoute) => void;
  onResetComplete?: (signInMessage: string) => void;
}

export const ResetPasswordPage: React.FC<ResetPasswordPageProps> = ({
  onNavigate,
  onResetComplete,
}) => {
  const {
    updatePassword,
    verifyRecoveryOtp,
    exchangeRecoveryCode,
    cancelPasswordRecovery,
    isPasswordRecovery,
    isAuthReady,
  } = useAuth();

  const isLive = isSupabaseConfigured();

  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [recoverySessionStatus, setRecoverySessionStatus] = useState<
    'checking' | 'valid' | 'invalid'
  >(() => (isLive ? 'checking' : 'valid'));
  const [isVerifyingLink, setIsVerifyingLink] = useState<boolean>(() => {
    if (!isLive || typeof window === 'undefined') return false;
    const live = extractInitialAuthCallbackSnapshot(
      window.location.search || '',
      window.location.hash || '',
      window.location.pathname || ''
    );
    const boot = getInitialAuthCallbackSnapshot();
    const hasError = Boolean(
      live.errorCode || live.errorDescription || boot?.errorCode || boot?.errorDescription
    );
    if (hasError) return false;
    const tokenHash = live.tokenHash || boot?.tokenHash;
    const type = live.type || boot?.type;
    const pkceCode = live.code || boot?.code;
    return Boolean((tokenHash && type === 'recovery') || pkceCode);
  });
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [resetSuccessStatus, setResetSuccessStatus] = useState<string | null>(null);

  const submitInFlightRef = useRef(false);
  const urlErrorLockRef = useRef(false);
  const verifiedCallbackRef = useRef(false);

  const passwordStrength = useMemo(
    () => validatePasswordStrength(newPassword),
    [newPassword]
  );

  const passwordsMatch =
    confirmNewPassword.length > 0 && newPassword === confirmNewPassword;
  const passwordsMismatch =
    confirmNewPassword.length > 0 && newPassword !== confirmNewPassword;

  const cleanUrlToResetRoute = useCallback(() => {
    if (typeof window === 'undefined') return;
    try {
      const normalizedPath = window.location.pathname.toLowerCase().replace(/\/+$/, '');
      const targetPath = normalizedPath === '/reset-password' ? '/' : window.location.pathname;
      window.history.replaceState(
        { route: 'reset-password' },
        '',
        `${targetPath}#reset-password`
      );
    } catch {
      // Ignore history API restrictions
    }
  }, []);

  const finishAndNavigateToSignIn = useCallback(
    (accountStatus: string) => {
      const message =
        accountStatus === 'approved'
          ? 'Your password has been updated. Please sign in with your new credentials.'
          : `Your password has been updated. Sign in remains subject to administrative approval (current status: ${accountStatus}).`;

      if (typeof window !== 'undefined') {
        try {
          sessionStorage.setItem('cyberops_soc_public_route', 'login');
          const normalizedPath = window.location.pathname.toLowerCase().replace(/\/+$/, '');
          const targetPath = normalizedPath === '/reset-password' ? '/' : window.location.pathname;
          window.history.replaceState({ route: 'login' }, '', `${targetPath}#login`);
        } catch {
          // Ignore storage/history restrictions
        }
      }

      if (onResetComplete) {
        onResetComplete(message);
      } else {
        onNavigate('login');
      }
    },
    [onNavigate, onResetComplete]
  );

  // Step 1: Parse and verify recovery link parameters (error, token_hash, PKCE code) strictly once on mount
  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (verifiedCallbackRef.current) return;

    const liveSnapshot = extractInitialAuthCallbackSnapshot(
      window.location.search || '',
      window.location.hash || '',
      window.location.pathname || ''
    );
    const bootSnapshot = consumeInitialAuthCallbackError();

    const errorCode = liveSnapshot.errorCode || bootSnapshot?.errorCode;
    const errorDescription = liveSnapshot.errorDescription || bootSnapshot?.errorDescription;
    const tokenHash = liveSnapshot.tokenHash || bootSnapshot?.tokenHash;
    const type = liveSnapshot.type || bootSnapshot?.type;
    const pkceCode = liveSnapshot.code || bootSnapshot?.code;

    if (errorCode || errorDescription) {
      verifiedCallbackRef.current = true;
      urlErrorLockRef.current = true;
      setIsVerifyingLink(false);
      cancelPasswordRecovery().catch(() => {});
      setRecoverySessionStatus('invalid');

      if (
        errorCode === 'otp_expired' ||
        (errorDescription && errorDescription.toLowerCase().includes('expired'))
      ) {
        setErrorMessage(
          'This password recovery link is invalid or has expired. Please request a new recovery link.'
        );
      } else {
        let decodedDesc = errorDescription || errorCode || 'Password recovery verification failed.';
        try {
          decodedDesc = decodeURIComponent(decodedDesc.replace(/\+/g, ' '));
        } catch {
          // Use raw value if malformed URI sequence
        }
        setErrorMessage(decodedDesc);
      }
      cleanUrlToResetRoute();
      return;
    }

    // Token-hash recovery verification (email template link with ?token_hash=...&type=recovery)
    if (tokenHash && type === 'recovery') {
      verifiedCallbackRef.current = true;
      setIsVerifyingLink(true);
      setRecoverySessionStatus('checking');
      cleanUrlToResetRoute();
      verifyRecoveryOtp(tokenHash).then((res) => {
        if (res.success) {
          setRecoverySessionStatus('valid');
          setErrorMessage(null);
          setIsVerifyingLink(false);
        } else {
          urlErrorLockRef.current = true;
          cancelPasswordRecovery().catch(() => {});
          setRecoverySessionStatus('invalid');
          setErrorMessage(
            res.error ||
              'This password recovery link is invalid or has expired. Please request a new recovery link.'
          );
          setIsVerifyingLink(false);
        }
      });
      return;
    }

    // PKCE code exchange (Supabase Auth PKCE recovery link with ?code=...)
    if (pkceCode) {
      verifiedCallbackRef.current = true;
      setIsVerifyingLink(true);
      setRecoverySessionStatus('checking');
      cleanUrlToResetRoute();
      exchangeRecoveryCode(pkceCode).then((res) => {
        if (res.success) {
          setRecoverySessionStatus('valid');
          setErrorMessage(null);
          setIsVerifyingLink(false);
        } else {
          urlErrorLockRef.current = true;
          cancelPasswordRecovery().catch(() => {});
          setRecoverySessionStatus('invalid');
          setErrorMessage(
            res.error ||
              'This password recovery link is invalid or has expired. Please request a new recovery link.'
          );
          setIsVerifyingLink(false);
        }
      });
      return;
    }

    setIsVerifyingLink(false);
  }, [verifyRecoveryOtp, exchangeRecoveryCode, cancelPasswordRecovery, cleanUrlToResetRoute]);

  // Step 2: Validate active Supabase recovery session & server-verified token freshness
  useEffect(() => {
    if (resetSuccessStatus || urlErrorLockRef.current) {
      return;
    }
    if (!isLive) {
      setRecoverySessionStatus('valid');
      return;
    }
    if (!isAuthReady || isVerifyingLink) {
      setRecoverySessionStatus('checking');
      return;
    }

    let cancelled = false;
    setRecoverySessionStatus('checking');

    if (!supabase) {
      setRecoverySessionStatus('invalid');
      return;
    }

    const client = supabase;
    const confirmedBootRecovery = isBootRecoveryCallbackContext(
      getInitialAuthCallbackSnapshot()
    );

    client.auth
      .getSession()
      .then(async ({ data }) => {
        if (cancelled) return;
        const session = data?.session;
        const notExpired =
          typeof session?.expires_at !== 'number' ||
          session.expires_at * 1000 > Date.now();
        const hasValidRecoverySession =
          Boolean(session?.access_token) &&
          (isRecoverySession(session) ||
            isVerifiedRecoverySession(session, {
              confirmedRecoveryContext: isPasswordRecovery || confirmedBootRecovery,
            }));

        if (!session?.access_token || !hasValidRecoverySession || !notExpired) {
          setRecoverySessionStatus('invalid');
          return;
        }

        // Verify token validity against Supabase Auth server to detect revoked/expired recovery links
        const { data: userData, error: userError } = await client.auth.getUser(
          session.access_token
        );
        if (cancelled) return;

        if (userError || !userData?.user) {
          setRecoverySessionStatus('invalid');
          return;
        }

        setRecoverySessionStatus('valid');
      })
      .catch(() => {
        if (!cancelled) {
          setRecoverySessionStatus('invalid');
        }
      });

    return () => {
      cancelled = true;
    };
  }, [isLive, isAuthReady, isVerifyingLink, isPasswordRecovery, resetSuccessStatus]);

  // Step 3: Auto-redirect to Sign In cleanly after successful reset
  useEffect(() => {
    if (!resetSuccessStatus) return;
    const completedStatus = resetSuccessStatus;
    const timer = setTimeout(() => {
      finishAndNavigateToSignIn(completedStatus);
    }, 2500);
    return () => clearTimeout(timer);
  }, [resetSuccessStatus, finishAndNavigateToSignIn]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isSubmitting || submitInFlightRef.current) return;

    setErrorMessage(null);

    if (recoverySessionStatus !== 'valid') {
      setErrorMessage(
        'Your password recovery session is invalid or has expired. Please request a new recovery link.'
      );
      return;
    }

    const validation = validateResetPasswordInput({
      newPassword,
      confirmNewPassword,
    });
    if (!validation.valid) {
      setErrorMessage(
        validation.error || 'Password does not meet KRYPTRION security requirements.'
      );
      return;
    }

    submitInFlightRef.current = true;
    setIsSubmitting(true);

    try {
      const res = await updatePassword(newPassword, confirmNewPassword);
      if (res.success) {
        setNewPassword('');
        setConfirmNewPassword('');
        setShowNewPassword(false);
        setShowConfirmPassword(false);
        setResetSuccessStatus(res.accountStatus || 'pending');
      } else {
        setErrorMessage(
          res.error || 'Password update failed. The recovery link may have expired.'
        );
      }
    } catch {
      setErrorMessage('An unexpected error occurred while updating your password. Please try again.');
    } finally {
      submitInFlightRef.current = false;
      setIsSubmitting(false);
    }
  };

  const handleRequestNewLink = () => {
    cancelPasswordRecovery().catch(() => {});
    setNewPassword('');
    setConfirmNewPassword('');
    setShowNewPassword(false);
    setShowConfirmPassword(false);
    setErrorMessage(null);
    onNavigate('forgot-password');
  };

  const handleCancelToSignIn = () => {
    cancelPasswordRecovery().catch(() => {});
    setNewPassword('');
    setConfirmNewPassword('');
    setShowNewPassword(false);
    setShowConfirmPassword(false);
    setErrorMessage(null);
    onNavigate('login');
  };

  return (
    <div className="max-w-md mx-auto px-4 py-8 sm:py-14">
      <div className="bg-white dark:bg-[#080c22]/95 rounded-2xl p-6 sm:p-8 border border-slate-200 dark:border-purple-500/30 shadow-2xl dark:shadow-[0_0_50px_rgba(139,92,246,0.18)] flex flex-col justify-between backdrop-blur-md relative overflow-hidden">
        {/* Subtle Ambient Glow */}
        <div className="absolute -top-24 -right-24 w-48 h-48 bg-purple-500/15 rounded-full blur-2xl pointer-events-none" />
        <div className="absolute -bottom-24 -left-24 w-48 h-48 bg-cyan-500/15 rounded-full blur-2xl pointer-events-none" />

        <div className="space-y-6 relative z-10">
          {/* Card Header */}
          <div className="text-center space-y-2.5">
            <BrandLogo
              variant="stacked"
              size="lg"
              badge="AI SOC PLATFORM"
              badgeClassName="text-[9px] leading-none self-center"
              className="mx-auto"
            />
            <div>
              <h1 className="text-base font-bold font-heading text-slate-900 dark:text-slate-100">
                Reset Account Password
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 font-sans">
                Create a new strong access password for your KRYPTRION operator account.
              </p>
            </div>
          </div>

          {/* Error Alert Banner */}
          {errorMessage && (
            <div
              role="alert"
              className="p-3 bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 rounded-lg text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2"
            >
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{errorMessage}</span>
            </div>
          )}

          {/* STATE 1: PASSWORD RESET COMPLETED */}
          {resetSuccessStatus ? (
            <div className="p-4 bg-emerald-50/80 dark:bg-emerald-950/40 rounded-xl border border-emerald-200 dark:border-emerald-800/80 space-y-3 text-xs">
              <div className="flex items-center gap-2 text-emerald-800 dark:text-emerald-300 font-semibold">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                Password Reset Completed
              </div>

              {resetSuccessStatus === 'approved' ? (
                <p className="text-slate-700 dark:text-slate-300 text-xs leading-relaxed">
                  Your password has been updated securely and your recovery session has been closed. Redirecting you to Sign In...
                </p>
              ) : (
                <div className="p-2.5 bg-amber-50 dark:bg-amber-950/60 border border-amber-200 dark:border-amber-800 rounded-lg text-amber-900 dark:text-amber-200 text-[11px] space-y-1">
                  <div className="font-bold">Pending Administrative Clearance</div>
                  <p>
                    Your password was updated, but your account status is currently{' '}
                    <strong>{resetSuccessStatus}</strong>. Operational workspace access remains locked until a Platform Administrator approves your account.
                  </p>
                </div>
              )}

              <button
                type="button"
                onClick={() => finishAndNavigateToSignIn(resetSuccessStatus)}
                className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-sm hover:shadow transition cursor-pointer"
              >
                Proceed to Sign In
              </button>
            </div>
          ) : recoverySessionStatus === 'checking' ? (
            /* STATE 2: VERIFYING RECOVERY LINK */
            <div className="p-5 bg-slate-50 dark:bg-slate-950/80 rounded-xl border border-purple-200 dark:border-purple-800/60 text-xs text-slate-600 dark:text-slate-300 flex items-center gap-3">
              <div className="w-3 h-3 rounded-full bg-purple-600 dark:bg-cyan-400 animate-ping shrink-0" />
              <div>
                <div className="font-semibold text-slate-800 dark:text-slate-100">
                  Verifying Recovery Link
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  Validating cryptographic token integrity and expiration...
                </p>
              </div>
            </div>
          ) : recoverySessionStatus === 'invalid' ? (
            /* STATE 3: INVALID OR EXPIRED LINK */
            <div className="p-4 bg-rose-50/90 dark:bg-rose-950/40 rounded-xl border border-rose-200 dark:border-rose-800 space-y-3 text-xs">
              <div className="flex items-center gap-2 text-rose-800 dark:text-rose-300 font-semibold">
                <KeyRound className="w-4 h-4 shrink-0" />
                Recovery Link Invalid or Expired
              </div>
              <p className="text-rose-700 dark:text-rose-300/90 text-xs leading-relaxed">
                Your password recovery session is missing, invalid, or has expired. Recovery links are single-use and time-limited for your protection.
              </p>
              <div className="space-y-2 pt-1">
                <button
                  type="button"
                  onClick={handleRequestNewLink}
                  className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-sm hover:shadow transition cursor-pointer"
                >
                  Request New Recovery Link
                </button>
                <button
                  type="button"
                  onClick={handleCancelToSignIn}
                  className="w-full py-2 rounded-xl text-xs font-medium text-slate-700 dark:text-slate-300 hover:underline cursor-pointer"
                >
                  Return to Sign In
                </button>
              </div>
            </div>
          ) : (
            /* STATE 4: VERIFIED RECOVERY FORM */
            <form onSubmit={handleSubmit} className="space-y-4">
              <div className="p-3 bg-purple-50/80 dark:bg-purple-950/40 border border-purple-200/90 dark:border-purple-800/60 rounded-xl space-y-1 text-[11px] text-purple-900 dark:text-purple-300">
                <div className="font-bold flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
                  Recovery Session Verified
                </div>
                <p className="text-slate-600 dark:text-slate-400 font-sans leading-normal">
                  Enter and confirm your new password below. After updating, you will be redirected to sign in with your new credentials.
                </p>
              </div>

              {/* New Password */}
              <div>
                <label
                  htmlFor="reset-new-password"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                >
                  New Password <span className="text-rose-500">*</span>
                </label>
                <div className="relative">
                  <input
                    id="reset-new-password"
                    type={showNewPassword ? 'text' : 'password'}
                    value={newPassword}
                    onChange={(e) => {
                      setNewPassword(e.target.value);
                      if (errorMessage) setErrorMessage(null);
                    }}
                    placeholder={`Minimum ${MIN_PASSWORD_LENGTH} characters`}
                    autoComplete="new-password"
                    disabled={isSubmitting}
                    aria-describedby="reset-password-strength reset-password-requirements"
                    className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 pr-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden disabled:opacity-60"
                    required
                  />
                  <Lock className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <button
                    type="button"
                    onClick={() => setShowNewPassword((prev) => !prev)}
                    disabled={isSubmitting}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer disabled:opacity-50"
                    aria-label={showNewPassword ? 'Hide new password' : 'Show new password'}
                  >
                    {showNewPassword ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>

                {/* Live 5-Segment Password Strength Meter */}
                <div id="reset-password-strength" className="pt-2 space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-slate-500 dark:text-slate-400">
                      Password Strength
                    </span>
                    <span
                      className={`font-mono font-semibold uppercase ${
                        newPassword.length === 0
                          ? 'text-slate-400 dark:text-slate-500'
                          : passwordStrength.strength === 'strong'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : passwordStrength.strength === 'good'
                          ? 'text-cyan-600 dark:text-cyan-400'
                          : passwordStrength.strength === 'fair'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {newPassword.length === 0 ? 'Not Set' : passwordStrength.strength}
                    </span>
                  </div>
                  <div className="grid grid-cols-5 gap-1 h-1.5" aria-hidden="true">
                    {[1, 2, 3, 4, 5].map((segment) => {
                      const active = passwordStrength.score >= segment;
                      const barColor =
                        passwordStrength.strength === 'strong'
                          ? 'bg-emerald-500'
                          : passwordStrength.strength === 'good'
                          ? 'bg-cyan-500'
                          : passwordStrength.strength === 'fair'
                          ? 'bg-amber-500'
                          : 'bg-rose-500';
                      return (
                        <div
                          key={segment}
                          className={`rounded-full transition-colors ${
                            active ? barColor : 'bg-slate-200 dark:bg-slate-800'
                          }`}
                        />
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Confirm New Password */}
              <div>
                <label
                  htmlFor="reset-confirm-password"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                >
                  Confirm New Password <span className="text-rose-500">*</span>
                </label>
                <div className="relative">
                  <input
                    id="reset-confirm-password"
                    type={showConfirmPassword ? 'text' : 'password'}
                    value={confirmNewPassword}
                    onChange={(e) => {
                      setConfirmNewPassword(e.target.value);
                      if (errorMessage) setErrorMessage(null);
                    }}
                    placeholder="Re-enter new password"
                    autoComplete="new-password"
                    disabled={isSubmitting}
                    aria-invalid={passwordsMismatch}
                    className={`w-full bg-[#F8FAFD] dark:bg-[#060814] border rounded-lg px-3 py-2 pl-9 pr-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:outline-hidden disabled:opacity-60 ${
                      passwordsMismatch
                        ? 'border-rose-400 focus:ring-rose-400'
                        : passwordsMatch
                        ? 'border-emerald-400 dark:border-emerald-600 focus:ring-emerald-500'
                        : 'border-slate-300 dark:border-purple-900/40 focus:ring-purple-500 dark:focus:ring-cyan-500'
                    }`}
                    required
                  />
                  <Lock className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <button
                    type="button"
                    onClick={() => setShowConfirmPassword((prev) => !prev)}
                    disabled={isSubmitting}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer disabled:opacity-50"
                    aria-label={
                      showConfirmPassword
                        ? 'Hide confirm new password'
                        : 'Show confirm new password'
                    }
                  >
                    {showConfirmPassword ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>

                {confirmNewPassword.length > 0 && (
                  <p
                    className={`text-[11px] flex items-center gap-1 mt-1 ${
                      passwordsMatch
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    {passwordsMatch ? (
                      <>
                        <CheckCircle2 className="w-3 h-3 shrink-0" />
                        <span>Passwords match</span>
                      </>
                    ) : (
                      <>
                        <AlertCircle className="w-3 h-3 shrink-0" />
                        <span>Passwords do not match</span>
                      </>
                    )}
                  </p>
                )}
              </div>

              {/* Password Security Requirements Checklist */}
              <div
                id="reset-password-requirements"
                className="p-3 bg-slate-50 dark:bg-slate-950/70 rounded-xl border border-slate-200 dark:border-purple-900/30 space-y-2"
              >
                <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                  Password Requirements
                </div>
                <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[10px]">
                  {passwordStrength.requirements.map((req) => (
                    <li
                      key={req.id}
                      className={`flex items-center gap-1.5 ${
                        req.met
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      <CheckCircle2
                        className={`w-3 h-3 shrink-0 ${
                          req.met
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-slate-300 dark:text-slate-600'
                        }`}
                      />
                      <span>{req.label}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-[0_4px_14px_rgba(124,58,237,0.3)] hover:shadow-[0_6px_20px_rgba(124,58,237,0.45)] transition cursor-pointer disabled:opacity-50"
              >
                {isSubmitting ? 'Updating Password...' : 'Save New Access Password'}
              </button>

              <div className="text-center pt-1">
                <button
                  type="button"
                  onClick={handleCancelToSignIn}
                  disabled={isSubmitting}
                  className="inline-flex items-center gap-1 text-xs text-purple-700 dark:text-purple-400 hover:underline font-medium cursor-pointer disabled:opacity-50"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Cancel and Return to Sign In</span>
                </button>
              </div>
            </form>
          )}
        </div>

        {/* Security Verification Notice */}
        <div className="p-3 bg-[#F8FAFD] dark:bg-[#070a18] border border-slate-200/90 dark:border-purple-900/30 rounded-lg text-[10px] text-slate-500 dark:text-slate-400 font-mono space-y-1 mt-6">
          <div className="flex items-center gap-1.5 text-slate-700 dark:text-slate-300 font-bold">
            <Info className="w-3.5 h-3.5 text-purple-700 dark:text-cyan-400" />
            RECOVERY SESSION SECURITY
          </div>
          <p className="font-sans leading-normal">
            Recovery links are time-limited and verified server-side. Completing a password reset terminates the temporary recovery token and requires a fresh sign-in.
          </p>
        </div>
      </div>
    </div>
  );
};
