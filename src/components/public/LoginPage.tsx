import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Shield,
  Lock,
  Eye,
  EyeOff,
  UserCheck,
  ArrowRight,
  AlertCircle,
  Info,
  Clock,
  UserPlus,
  Mail,
  User,
  KeyRound,
  CheckCircle2,
} from 'lucide-react';
import {
  useAuth,
  isRecoverySession,
  isVerifiedRecoverySession,
} from '../../context/AuthContext';
import {
  UserRole,
  DEMO_PERSONAS,
  MIN_PASSWORD_LENGTH,
  validatePasswordStrength,
  validateResetPasswordInput,
} from '../../types/auth';
import {
  supabase,
  isSupabaseConfigured,
  extractInitialAuthCallbackSnapshot,
  consumeInitialAuthCallbackError,
} from '../../lib/supabaseClient';
import { BrandLogo } from '../common/BrandLogo';

export type AuthPageMode = 'signin' | 'register' | 'forgot_password' | 'reset_password' | 'confirmation';

interface LoginPageProps {
  initialMode?: 'signin' | 'register' | 'forgot_password' | 'reset_password';
  initialSuccessMessage?: string | null;
  onClearInitialSuccessMessage?: () => void;
  onLoginSuccess: () => void;
  onNavigate?: (route: any) => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({
  initialMode = 'signin',
  initialSuccessMessage = null,
  onClearInitialSuccessMessage,
  onLoginSuccess,
  onNavigate,
}) => {
  const {
    loginAs,
    loginWithCredentials,
    register,
    requestPasswordReset,
    updatePassword,
    verifyEmailOtp,
    verifyRecoveryOtp,
    cancelPasswordRecovery,
    isPasswordRecovery,
    isAuthenticated,
    isAuthReady,
    currentUser,
    rememberMe,
    setRememberMe,
  } = useAuth();
  const isLive = isSupabaseConfigured();

  // Mode: 'signin' | 'register' | 'forgot_password' | 'reset_password' | 'confirmation'
  const [mode, setMode] = useState<AuthPageMode>(initialMode);

  // Auto-redirect to authorized workspace ONLY when not in password recovery/reset flow
  useEffect(() => {
    if (
      isAuthenticated &&
      currentUser?.accountStatus === 'approved' &&
      !isPasswordRecovery &&
      mode !== 'reset_password'
    ) {
      onLoginSuccess();
    }
  }, [isAuthenticated, currentUser?.accountStatus, isPasswordRecovery, mode, onLoginSuccess]);

  // Sign In form states
  const [email, setEmail] = useState(isLive ? '' : 'alex.mercer@soc.internal');
  const [password, setPassword] = useState(isLive ? '' : '••••••••••••');
  const [showPassword, setShowPassword] = useState(false);

  // Registration form states
  const [regFullName, setRegFullName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regPassword, setRegPassword] = useState('');
  const [regConfirmPassword, setRegConfirmPassword] = useState('');
  const [showRegPassword, setShowRegPassword] = useState(false);
  const [showRegConfirmPassword, setShowRegConfirmPassword] = useState(false);

  // Recovery / Reset Password states
  const [recoveryEmail, setRecoveryEmail] = useState('');
  const [recoveryConfirmation, setRecoveryConfirmation] = useState<string | null>(null);
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmNewPassword, setShowConfirmNewPassword] = useState(false);
  const [resetSuccessStatus, setResetSuccessStatus] = useState<string | null>(null);
  const [signInSuccessMessage, setSignInSuccessMessage] = useState<string | null>(
    initialSuccessMessage
  );
  const [recoverySessionStatus, setRecoverySessionStatus] = useState<'checking' | 'valid' | 'invalid'>(
    () => (isLive ? 'checking' : 'valid')
  );
  const [isVerifyingRecovery, setIsVerifyingRecovery] = useState(false);
  const urlErrorLockRef = useRef(false);
  const resetCompletedLockRef = useRef(false);
  const forgotPasswordNavLockRef = useRef(false);

  // Registration Confirmation & Email Verification state
  const [registeredEmail, setRegisteredEmail] = useState('');
  const [requiresEmailConfirmation, setRequiresEmailConfirmation] = useState(false);
  const [isEmailConfirmed, setIsEmailConfirmed] = useState(false);
  const [isVerifyingEmail, setIsVerifyingEmail] = useState(false);

  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const regPasswordStrength = useMemo(
    () => validatePasswordStrength(regPassword),
    [regPassword]
  );
  const regPasswordsMatch =
    regConfirmPassword.length > 0 && regPassword === regConfirmPassword;
  const regPasswordsMismatch =
    regConfirmPassword.length > 0 && regPassword !== regConfirmPassword;

  const resetPasswordStrength = useMemo(
    () => validatePasswordStrength(newPassword),
    [newPassword]
  );
  const resetPasswordsMatch =
    confirmNewPassword.length > 0 && newPassword === confirmNewPassword;
  const resetPasswordsMismatch =
    confirmNewPassword.length > 0 && newPassword !== confirmNewPassword;

  useEffect(() => {
    if (initialSuccessMessage) {
      setSignInSuccessMessage(initialSuccessMessage);
    }
  }, [initialSuccessMessage]);

  useEffect(() => {
    if (urlErrorLockRef.current || resetCompletedLockRef.current) return;
    if (forgotPasswordNavLockRef.current) {
      forgotPasswordNavLockRef.current = false;
      return;
    }
    setMode(initialMode);
    setErrorMessage(null);
  }, [initialMode]);

  // Check URL search, hash, and initial pre-GoTrue callback snapshot on mount
  useEffect(() => {
    if (typeof window === 'undefined') return;

    const liveSnapshot = extractInitialAuthCallbackSnapshot(
      window.location.search || '',
      window.location.hash || ''
    );
    const bootSnapshot = consumeInitialAuthCallbackError();

    const errorCode = liveSnapshot.errorCode || bootSnapshot?.errorCode;
    const errorDescription = liveSnapshot.errorDescription || bootSnapshot?.errorDescription;
    const tokenHash = liveSnapshot.tokenHash || bootSnapshot?.tokenHash;
    const type = liveSnapshot.type || bootSnapshot?.type;
    const hasRecoveryRoute = liveSnapshot.hasRecoveryRoute || Boolean(bootSnapshot?.hasRecoveryRoute);

    if (errorCode || errorDescription) {
      urlErrorLockRef.current = true;
      cancelPasswordRecovery().catch(() => {});
      if (
        errorCode === 'otp_expired' ||
        (errorDescription && errorDescription.toLowerCase().includes('expired'))
      ) {
        setErrorMessage(
          'The verification or recovery link is invalid or has expired. Please request a new link.'
        );
      } else {
        let decodedDesc = errorDescription || errorCode || 'Verification failed.';
        try {
          decodedDesc = decodeURIComponent(decodedDesc.replace(/\+/g, ' '));
        } catch {}
        setErrorMessage(decodedDesc);
      }
      setMode('signin');
      try {
        window.history.replaceState({ route: 'login' }, '', window.location.pathname + '#login');
      } catch {}
      return;
    }

    // Recovery flow via token_hash (must run BEFORE general type=recovery return)
    if (tokenHash && type === 'recovery') {
      setIsVerifyingRecovery(true);
      setRecoverySessionStatus('checking');
      setMode('reset_password');
      verifyRecoveryOtp(tokenHash).then((res) => {
        setIsVerifyingRecovery(false);
        if (res.success) {
          setRecoverySessionStatus('valid');
          try {
            window.history.replaceState(
              { route: 'login' },
              '',
              window.location.pathname + '#reset-password'
            );
          } catch {}
        } else {
          setRecoverySessionStatus('invalid');
          setErrorMessage(
            res.error || 'The password recovery link is invalid or has expired. Please request a new link.'
          );
        }
      });
      return;
    }

    if (type === 'recovery' || hasRecoveryRoute) {
      setMode('reset_password');
      return;
    }

    // Cross-device email verification via token_hash
    if (tokenHash) {
      setIsVerifyingEmail(true);
      verifyEmailOtp(tokenHash, type === 'email' ? 'email' : 'signup').then((res) => {
        setIsVerifyingEmail(false);
        if (res.success) {
          setIsEmailConfirmed(true);
          setRequiresEmailConfirmation(false);
          setMode('confirmation');
          try {
            window.history.replaceState(null, '', window.location.pathname + '#login');
          } catch {}
        } else {
          setErrorMessage(res.error || 'Email verification link is invalid or has expired.');
          setMode('signin');
        }
      });
      return;
    }

    // Direct redirect from Supabase Auth verify endpoint where backend already confirmed user
    if (type === 'signup') {
      setIsEmailConfirmed(true);
      setRequiresEmailConfirmation(false);
      setMode('confirmation');
      try {
        window.history.replaceState(null, '', window.location.pathname + '#login');
      } catch {}
    }
  }, [verifyEmailOtp, verifyRecoveryOtp, cancelPasswordRecovery]);

  // React to AuthContext recovery signal (never override an explicit URL error banner)
  useEffect(() => {
    if (isPasswordRecovery && !urlErrorLockRef.current) {
      setMode('reset_password');
      setErrorMessage(null);
    }
  }, [isPasswordRecovery]);

  // Verify live Supabase recovery session readiness when rendering Reset Password form
  useEffect(() => {
    if (mode !== 'reset_password' || resetSuccessStatus) {
      return;
    }
    if (!isLive) {
      setRecoverySessionStatus('valid');
      return;
    }
    if (!isAuthReady || isVerifyingRecovery) {
      setRecoverySessionStatus('checking');
      return;
    }

    let cancelled = false;
    setRecoverySessionStatus('checking');
    if (!supabase) {
      setRecoverySessionStatus('invalid');
      return;
    }

    supabase.auth
      .getSession()
      .then(({ data }) => {
        if (cancelled) return;
        const session = data?.session;
        const notExpired =
          typeof session?.expires_at !== 'number' ||
          session.expires_at * 1000 > Date.now();
        if (
          session?.access_token &&
          (isRecoverySession(session) ||
            isVerifiedRecoverySession(session, { confirmedRecoveryContext: isPasswordRecovery })) &&
          notExpired
        ) {
          setRecoverySessionStatus('valid');
        } else {
          setRecoverySessionStatus('invalid');
        }
      })
      .catch(() => {
        if (!cancelled) {
          setRecoverySessionStatus('invalid');
        }
      });

    return () => {
      cancelled = true;
    };
  }, [mode, isLive, isAuthReady, isVerifyingRecovery, isPasswordRecovery, resetSuccessStatus]);

  // Auto-redirect cleanly to Sign In after successful password reset
  useEffect(() => {
    if (mode !== 'reset_password' || !resetSuccessStatus) return;
    const statusAtCompletion = resetSuccessStatus;
    const timer = setTimeout(() => {
      resetCompletedLockRef.current = false;
      setResetSuccessStatus(null);
      setMode('signin');
      setErrorMessage(null);
      setSignInSuccessMessage(
        statusAtCompletion === 'approved'
          ? 'Your password has been updated. Please sign in with your new credentials.'
          : `Your password has been updated. Sign in remains subject to administrative approval (current status: ${statusAtCompletion}).`
      );
    }, 2500);

    return () => clearTimeout(timer);
  }, [mode, resetSuccessStatus]);

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setSignInSuccessMessage(null);
    onClearInitialSuccessMessage?.();
    setIsLoading(true);

    try {
      const res = await loginWithCredentials(email, password, rememberMe);
      if (res.success) {
        onLoginSuccess();
      } else {
        setErrorMessage(res.error || 'Authentication failed.');
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    if (!regFullName.trim()) {
      setErrorMessage('Please provide your full legal name.');
      return;
    }

    if (!regEmail.trim() || !regEmail.includes('@')) {
      setErrorMessage('Please provide a valid enterprise email address.');
      return;
    }

    const regPasswordValidation = validatePasswordStrength(regPassword);
    if (!regPasswordValidation.valid) {
      setErrorMessage(
        regPasswordValidation.error || 'Password does not meet KRYPTRION security requirements.'
      );
      return;
    }

    if (regPassword !== regConfirmPassword) {
      setErrorMessage('Passwords do not match. Please re-enter your confirmation password.');
      return;
    }

    setIsLoading(true);

    try {
      const res = await register(regEmail, regPassword, regFullName);
      if (res.success) {
        setRegisteredEmail(regEmail);
        setRequiresEmailConfirmation(Boolean(res.requiresEmailConfirmation));
        setMode('confirmation');
      } else {
        setErrorMessage(res.error || 'Registration failed.');
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleForgotPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setSignInSuccessMessage(null);

    const cleanRecoveryEmail = recoveryEmail.trim();
    if (!cleanRecoveryEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanRecoveryEmail)) {
      setErrorMessage('Please provide a valid enterprise email address.');
      return;
    }

    setIsLoading(true);
    try {
      const res = await requestPasswordReset(cleanRecoveryEmail);
      if (res.success) {
        setRecoveryConfirmation(
          'If an account matches that email address, password recovery instructions have been dispatched. Please check your inbox and spam folder.'
        );
      } else {
        setErrorMessage(res.error || 'Password recovery request failed.');
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleResetPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    if (recoverySessionStatus !== 'valid') {
      setErrorMessage(
        'Password reset session is invalid or has expired. Please request a new recovery link.'
      );
      return;
    }

    const resetPasswordValidation = validateResetPasswordInput({
      newPassword,
      confirmNewPassword,
    });
    if (!resetPasswordValidation.valid) {
      setErrorMessage(
        resetPasswordValidation.error || 'Password does not meet KRYPTRION security requirements.'
      );
      return;
    }

    setIsLoading(true);
    try {
      const res = await updatePassword(newPassword, confirmNewPassword);
      if (res.success) {
        resetCompletedLockRef.current = true;
        setNewPassword('');
        setConfirmNewPassword('');
        setShowNewPassword(false);
        setShowConfirmNewPassword(false);
        setMode('reset_password');
        setResetSuccessStatus(res.accountStatus || 'pending');
        if (typeof window !== 'undefined') {
          try {
            sessionStorage.setItem('cyberops_soc_public_route', 'login');
          } catch {}
          window.history.replaceState({ route: 'login' }, '', window.location.pathname + '#login');
        }
      } else {
        setErrorMessage(res.error || 'Password update failed. The recovery session may have expired.');
      }
    } finally {
      setIsLoading(false);
    }
  };

  const isProd = Boolean(import.meta.env?.PROD);

  const handleFastPersona = (role: UserRole) => {
    if (isProd || isLive) {
      setErrorMessage(
        'Fast demo persona login is disabled in live database mode. Please authenticate with your registered credentials.'
      );
      return;
    }
    loginAs(role, rememberMe);
    onLoginSuccess();
  };

  const showTabs = mode === 'signin' || mode === 'register';

  return (
    <div className="max-w-md mx-auto px-4 py-8 sm:py-14">
      {/* Centered Authentication Card */}
      <div className="bg-white dark:bg-[#080c22]/95 rounded-2xl p-6 sm:p-8 border border-slate-200 dark:border-purple-500/30 shadow-2xl dark:shadow-[0_0_50px_rgba(139,92,246,0.18)] flex flex-col justify-between backdrop-blur-md relative overflow-hidden">
        {/* Subtle Ambient Glow */}
        <div className="absolute -top-24 -right-24 w-48 h-48 bg-purple-500/15 rounded-full blur-2xl pointer-events-none" />
        <div className="absolute -bottom-24 -left-24 w-48 h-48 bg-cyan-500/15 rounded-full blur-2xl pointer-events-none" />

        <div className="space-y-6 relative z-10">
          {/* Card Top Brand & Title */}
          <div className="text-center space-y-2.5">
            <BrandLogo
              variant="stacked"
              size="lg"
              badge="AI SOC PLATFORM"
              badgeClassName="text-[9px] leading-none self-center"
              className="mx-auto"
            />
            <div>
              <p className="text-[11px] font-semibold text-purple-700 dark:text-cyan-400 tracking-wide">
                See the Threat. Understand the Risk. Respond Smarter.
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 font-sans">
                {mode === 'signin'
                  ? 'Sign in to access authorized operational workspace.'
                  : mode === 'register'
                  ? 'Register for SOC access. Requires administrative approval.'
                  : mode === 'forgot_password'
                  ? 'Enterprise credential recovery and password reset.'
                  : mode === 'reset_password'
                  ? 'Set a new secure access password for your account.'
                  : 'Account registration request status.'}
              </p>
            </div>
          </div>

          {/* Mode Switcher Tabs (Sign In vs Create Account) */}
          {showTabs && (
            <div className="flex items-center p-1 bg-slate-100 dark:bg-slate-950/80 rounded-xl border border-slate-200 dark:border-purple-900/40">
              <button
                type="button"
                onClick={() => {
                  setMode('signin');
                  setErrorMessage(null);
                }}
                className={`flex-1 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                  mode === 'signin'
                    ? 'bg-white dark:bg-purple-900/60 text-purple-700 dark:text-purple-200 shadow-xs border border-purple-200/80 dark:border-purple-500/40'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setErrorMessage(null);
                }}
                className={`flex-1 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                  mode === 'register'
                    ? 'bg-white dark:bg-purple-900/60 text-purple-700 dark:text-purple-200 shadow-xs border border-purple-200/80 dark:border-purple-500/40'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Create Account
              </button>
            </div>
          )}

          {/* Sign-In Success Banner (e.g. post-password reset redirect) */}
          {signInSuccessMessage && mode === 'signin' && (
            <div
              role="status"
              className="p-3 bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 rounded-lg text-xs text-emerald-800 dark:text-emerald-300 flex items-center gap-2"
            >
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <span>{signInSuccessMessage}</span>
            </div>
          )}

          {/* Error Message Display */}
          {errorMessage && (
            <div
              role="alert"
              className="p-3 bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 rounded-lg text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2"
            >
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{errorMessage}</span>
            </div>
          )}

          {/* VIEW A: SIGN IN FORM */}
          {mode === 'signin' && (
            <form onSubmit={handleManualSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Enterprise Work Email
                </label>
                <div className="relative">
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="operator@soc.internal"
                    className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                    required
                  />
                  <Mail className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Access Password
                </label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 pr-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                    required
                  />
                  <Lock className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {/* Compact Login Options Row: Remember Me (Left) & Forgot Password? (Right) */}
              <div className="flex items-center justify-between text-xs py-1">
                <label
                  htmlFor="remember-me-checkbox"
                  className="flex items-center gap-2 cursor-pointer select-none text-slate-700 dark:text-slate-300"
                >
                  <input
                    id="remember-me-checkbox"
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="w-3.5 h-3.5 rounded border-slate-300 dark:border-purple-900/60 text-purple-600 focus:ring-purple-500 cursor-pointer accent-purple-600"
                  />
                  <span className="font-medium text-xs">Remember me</span>
                </label>
                <button
                  type="button"
                  onClick={() => {
                    setMode('forgot_password');
                    setErrorMessage(null);
                    setRecoveryConfirmation(null);
                    setSignInSuccessMessage(null);
                    onClearInitialSuccessMessage?.();
                    onNavigate?.('forgot-password');
                  }}
                  className="text-purple-600 dark:text-purple-400 hover:text-purple-700 dark:hover:text-purple-300 font-medium hover:underline cursor-pointer transition text-xs shrink-0"
                >
                  Forgot Password?
                </button>
              </div>

              <button
                type="submit"
                disabled={isLoading}
                className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-[0_4px_14px_rgba(124,58,237,0.3)] hover:shadow-[0_6px_20px_rgba(124,58,237,0.45)] transition cursor-pointer disabled:opacity-50"
              >
                {isLoading ? 'Authenticating...' : 'Sign In to Authorized Session'}
              </button>

              {/* Fast Operational Personas Grid (Development / Demo Mode Only) */}
              {!isProd && !isLive && (
                <div className="pt-2 border-t border-slate-200/90 dark:border-purple-900/30">
                  <div className="flex items-center justify-between text-[11px] font-mono font-bold text-slate-500 dark:text-slate-400 uppercase tracking-wider mb-2">
                    <span className="flex items-center gap-1.5">
                      <UserCheck className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
                      Fast Personas (Dev Demo):
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => handleFastPersona('soc_analyst')}
                      className="p-2 bg-slate-50 dark:bg-[#090d24] hover:border-purple-500 dark:hover:border-cyan-400 border border-slate-200/90 dark:border-purple-900/40 rounded-lg text-left transition flex items-center justify-between group cursor-pointer shadow-2xs"
                    >
                      <div className="min-w-0">
                        <div className="text-[11px] font-bold text-slate-900 dark:text-slate-100 truncate group-hover:text-purple-700 dark:group-hover:text-cyan-300">
                          {DEMO_PERSONAS.soc_analyst.name}
                        </div>
                        <div className="text-[9px] font-mono text-slate-500 dark:text-slate-400">
                          SOC Analyst
                        </div>
                      </div>
                      <ArrowRight className="w-3 h-3 text-slate-400 group-hover:text-purple-700 dark:group-hover:text-cyan-400 shrink-0 ml-1" />
                    </button>

                    <button
                      type="button"
                      onClick={() => handleFastPersona('security_engineer')}
                      className="p-2 bg-slate-50 dark:bg-[#090d24] hover:border-purple-500 dark:hover:border-blue-400 border border-slate-200/90 dark:border-purple-900/40 rounded-lg text-left transition flex items-center justify-between group cursor-pointer shadow-2xs"
                    >
                      <div className="min-w-0">
                        <div className="text-[11px] font-bold text-slate-900 dark:text-slate-100 truncate group-hover:text-purple-700 dark:group-hover:text-blue-300">
                          {DEMO_PERSONAS.security_engineer.name}
                        </div>
                        <div className="text-[9px] font-mono text-slate-500 dark:text-slate-400">
                          Sec Engineer
                        </div>
                      </div>
                      <ArrowRight className="w-3 h-3 text-slate-400 group-hover:text-purple-700 dark:group-hover:text-blue-400 shrink-0 ml-1" />
                    </button>

                    <button
                      type="button"
                      onClick={() => handleFastPersona('it_operations')}
                      className="p-2 bg-slate-50 dark:bg-[#090d24] hover:border-purple-500 dark:hover:border-amber-400 border border-slate-200/90 dark:border-purple-900/40 rounded-lg text-left transition flex items-center justify-between group cursor-pointer shadow-2xs"
                    >
                      <div className="min-w-0">
                        <div className="text-[11px] font-bold text-slate-900 dark:text-slate-100 truncate group-hover:text-purple-700 dark:group-hover:text-amber-300">
                          {DEMO_PERSONAS.it_operations.name}
                        </div>
                        <div className="text-[9px] font-mono text-slate-500 dark:text-slate-400">
                          IT Operations
                        </div>
                      </div>
                      <ArrowRight className="w-3 h-3 text-slate-400 group-hover:text-purple-700 dark:group-hover:text-amber-400 shrink-0 ml-1" />
                    </button>

                    <button
                      type="button"
                      onClick={() => handleFastPersona('super_admin')}
                      className="p-2 bg-slate-50 dark:bg-[#090d24] hover:border-purple-500 border border-slate-200/90 dark:border-purple-900/40 rounded-lg text-left transition flex items-center justify-between group cursor-pointer shadow-2xs"
                    >
                      <div className="min-w-0">
                        <div className="text-[11px] font-bold text-slate-900 dark:text-slate-100 truncate group-hover:text-purple-700 dark:group-hover:text-purple-300">
                          {DEMO_PERSONAS.super_admin.name}
                        </div>
                        <div className="text-[9px] font-mono text-slate-500 dark:text-slate-400">
                          Super Admin
                        </div>
                      </div>
                      <ArrowRight className="w-3 h-3 text-slate-400 group-hover:text-purple-700 dark:group-hover:text-purple-400 shrink-0 ml-1" />
                    </button>
                  </div>
                </div>
              )}

              <div className="text-center pt-2">
                <button
                  type="button"
                  onClick={() => {
                    setMode('register');
                    setErrorMessage(null);
                  }}
                  className="text-xs text-purple-700 dark:text-purple-400 hover:underline font-medium cursor-pointer"
                >
                  Need an operator account? Register for approval &rarr;
                </button>
              </div>
            </form>
          )}

          {/* VIEW B: CREATE ACCOUNT (REGISTRATION) FORM */}
          {mode === 'register' && (
            <form onSubmit={handleRegisterSubmit} className="space-y-4">
              <div className="p-3 bg-purple-50 dark:bg-purple-950/40 border border-purple-200 dark:border-purple-800/60 rounded-xl space-y-1 text-[11px] text-purple-900 dark:text-purple-300">
                <div className="font-bold flex items-center gap-1.5">
                  <UserPlus className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
                  Zero-Trust Access Governance Policy
                </div>
                <p className="text-slate-600 dark:text-slate-400 font-sans leading-normal">
                  New accounts are provisioned in a <strong>Pending Approval</strong> state with no operational permissions. A Platform Super Admin must verify your credentials and assign your operational role.
                </p>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Full Legal Name
                </label>
                <div className="relative">
                  <input
                    type="text"
                    placeholder="e.g. Jordan Hayes"
                    value={regFullName}
                    onChange={(e) => setRegFullName(e.target.value)}
                    className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                    required
                  />
                  <User className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Enterprise Work Email
                </label>
                <div className="relative">
                  <input
                    type="email"
                    placeholder="jordan.hayes@soc.internal"
                    value={regEmail}
                    onChange={(e) => setRegEmail(e.target.value)}
                    className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                    required
                  />
                  <Mail className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Password (Min {MIN_PASSWORD_LENGTH} Characters)
                </label>
                <div className="relative">
                  <input
                    type={showRegPassword ? 'text' : 'password'}
                    value={regPassword}
                    onChange={(e) => {
                      setRegPassword(e.target.value);
                      if (errorMessage) setErrorMessage(null);
                    }}
                    placeholder={`Minimum ${MIN_PASSWORD_LENGTH} characters`}
                    autoComplete="new-password"
                    className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 pr-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                    required
                  />
                  <Lock className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <button
                    type="button"
                    onClick={() => setShowRegPassword(!showRegPassword)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                    aria-label={showRegPassword ? 'Hide password' : 'Show password'}
                  >
                    {showRegPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                <p className="text-[10px] text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                  Requires at least {MIN_PASSWORD_LENGTH} characters, uppercase, lowercase, number, special character, and no leading/trailing spaces.
                </p>
                {regPassword.length > 0 && (
                  <ul className="mt-1.5 grid grid-cols-1 sm:grid-cols-2 gap-1 text-[10px]">
                    {regPasswordStrength.requirements.map((req) => (
                      <li
                        key={req.id}
                        className={`flex items-center gap-1 ${
                          req.met
                            ? 'text-emerald-600 dark:text-emerald-400'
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
                )}
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Confirm Password
                </label>
                <div className="relative">
                  <input
                    type={showRegConfirmPassword ? 'text' : 'password'}
                    value={regConfirmPassword}
                    onChange={(e) => {
                      setRegConfirmPassword(e.target.value);
                      if (errorMessage) setErrorMessage(null);
                    }}
                    placeholder="Re-enter password"
                    autoComplete="new-password"
                    aria-invalid={regPasswordsMismatch}
                    className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 pr-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                    required
                  />
                  <Lock className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <button
                    type="button"
                    onClick={() => setShowRegConfirmPassword((prev) => !prev)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                    aria-label={
                      showRegConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                    }
                  >
                    {showRegConfirmPassword ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>
                {regConfirmPassword.length > 0 && (
                  <p
                    className={`text-[11px] flex items-center gap-1 mt-1 ${
                      regPasswordsMatch
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    {regPasswordsMatch ? (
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

              <button
                type="submit"
                disabled={isLoading}
                className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-[0_4px_14px_rgba(124,58,237,0.3)] hover:shadow-[0_6px_20px_rgba(124,58,237,0.45)] transition cursor-pointer disabled:opacity-50"
              >
                {isLoading ? 'Creating Account...' : 'Submit Registration Request'}
              </button>

              <div className="text-center pt-2">
                <button
                  type="button"
                  onClick={() => {
                    setMode('signin');
                    setErrorMessage(null);
                  }}
                  className="text-xs text-purple-700 dark:text-purple-400 hover:underline font-medium cursor-pointer"
                >
                  Already have an approved account? Sign in &rarr;
                </button>
              </div>
            </form>
          )}

          {/* VIEW C: FORGOT PASSWORD FORM */}
          {mode === 'forgot_password' && (
            <form onSubmit={handleForgotPasswordSubmit} className="space-y-4">
              <div className="p-3 bg-purple-50/80 dark:bg-purple-950/40 border border-purple-200/90 dark:border-purple-800/60 rounded-xl space-y-1 text-[11px] text-purple-900 dark:text-purple-300">
                <div className="font-bold flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
                  Secure Password Recovery
                </div>
                <p className="text-slate-600 dark:text-slate-400 font-sans leading-normal">
                  Enter your registered enterprise work email address. If an account is located, a cryptographically signed recovery dispatch will be issued.
                </p>
              </div>

              {recoveryConfirmation ? (
                <div className="p-4 bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800 rounded-xl space-y-3 text-xs">
                  <div className="flex items-center gap-2 text-emerald-800 dark:text-emerald-300 font-semibold">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    Recovery Request Dispatched
                  </div>
                  <p className="text-emerald-700 dark:text-emerald-300/90 text-xs leading-relaxed">
                    {recoveryConfirmation}
                  </p>
                  <div className="pt-2">
                    <button
                      type="button"
                      onClick={() => {
                        setMode('signin');
                        setRecoveryConfirmation(null);
                        setErrorMessage(null);
                        onNavigate?.('login');
                      }}
                      className="w-full py-2.5 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white shadow-sm transition cursor-pointer"
                    >
                      Return to Sign In
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      Enterprise Work Email
                    </label>
                    <div className="relative">
                      <input
                        type="email"
                        value={recoveryEmail}
                        onChange={(e) => setRecoveryEmail(e.target.value)}
                        placeholder="operator@soc.internal"
                        className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                        required
                      />
                      <Mail className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={isLoading}
                    className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-[0_4px_14px_rgba(124,58,237,0.3)] hover:shadow-[0_6px_20px_rgba(124,58,237,0.45)] transition cursor-pointer disabled:opacity-50"
                  >
                    {isLoading ? 'Dispatching Recovery Link...' : 'Send Password Recovery Link'}
                  </button>

                  <div className="text-center pt-2">
                    <button
                      type="button"
                      onClick={() => {
                        setMode('signin');
                        setErrorMessage(null);
                        onNavigate?.('login');
                      }}
                      className="text-xs text-purple-700 dark:text-purple-400 hover:underline font-medium cursor-pointer"
                    >
                      &larr; Back to Sign In
                    </button>
                  </div>
                </>
              )}
            </form>
          )}

          {/* VIEW D: RESET PASSWORD FORM */}
          {mode === 'reset_password' && (
            <form onSubmit={handleResetPasswordSubmit} className="space-y-4">
              <div className="p-3 bg-purple-50/80 dark:bg-purple-950/40 border border-purple-200/90 dark:border-purple-800/60 rounded-xl space-y-1 text-[11px] text-purple-900 dark:text-purple-300">
                <div className="font-bold flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
                  Set New Secure Password
                </div>
                <p className="text-slate-600 dark:text-slate-400 font-sans leading-normal">
                  Configure a new access password for your KRYPTRION account. Passwords must meet enterprise complexity standards (minimum {MIN_PASSWORD_LENGTH} characters with uppercase, lowercase, number, and special character, and no leading/trailing whitespace).
                </p>
              </div>

              {resetSuccessStatus ? (
                <div className="p-4 bg-slate-50 dark:bg-slate-950/80 rounded-xl border border-purple-200 dark:border-purple-800 space-y-3 text-xs">
                  <div className="flex items-center gap-2 text-purple-800 dark:text-purple-300 font-semibold">
                    <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
                    Password Reset Completed
                  </div>

                  {resetSuccessStatus === 'approved' ? (
                    <p className="text-slate-600 dark:text-slate-300 text-xs leading-relaxed">
                      Your access credentials have been securely updated. Redirecting to the Sign In screen...
                    </p>
                  ) : (
                    <div className="p-2.5 bg-amber-50 dark:bg-amber-950/60 border border-amber-200 dark:border-amber-800 rounded-lg text-amber-900 dark:text-amber-200 text-[11px] space-y-1">
                      <div className="font-bold">Pending Administrative Clearance</div>
                      <p>
                        Your password was updated, but your account is in <strong>{resetSuccessStatus}</strong> status. Operational workspace access remains locked until a Super Admin approves your account.
                      </p>
                    </div>
                  )}

                  <button
                    type="button"
                    onClick={() => {
                      const completedStatus = resetSuccessStatus;
                      resetCompletedLockRef.current = false;
                      setResetSuccessStatus(null);
                      setMode('signin');
                      setErrorMessage(null);
                      setSignInSuccessMessage(
                        completedStatus === 'approved'
                          ? 'Your password has been updated. Please sign in with your new credentials.'
                          : `Your password has been updated. Sign in remains subject to administrative approval (current status: ${completedStatus}).`
                      );
                    }}
                    className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 text-white shadow-sm hover:shadow transition cursor-pointer"
                  >
                    Proceed to Sign In Screen
                  </button>
                </div>
              ) : recoverySessionStatus === 'checking' ? (
                <div className="p-4 bg-slate-50 dark:bg-slate-950/80 rounded-xl border border-purple-200 dark:border-purple-800/60 text-xs text-slate-600 dark:text-slate-300 flex items-center gap-2.5">
                  <div className="w-3 h-3 rounded-full bg-purple-600 dark:bg-cyan-400 animate-ping shrink-0" />
                  <span>Verifying password recovery session...</span>
                </div>
              ) : recoverySessionStatus === 'invalid' ? (
                <div className="p-4 bg-rose-50/90 dark:bg-rose-950/50 rounded-xl border border-rose-200 dark:border-rose-800 space-y-3 text-xs">
                  <div className="flex items-center gap-2 text-rose-800 dark:text-rose-300 font-semibold">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    Recovery Link Invalid or Expired
                  </div>
                  <p className="text-rose-700 dark:text-rose-300/90 text-xs leading-relaxed">
                    Your password recovery session is missing, invalid, or has expired. Please request a fresh password recovery email to continue.
                  </p>
                  <div className="space-y-2 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        forgotPasswordNavLockRef.current = initialMode === 'reset_password';
                        cancelPasswordRecovery().catch(() => {});
                        setErrorMessage(null);
                        setRecoveryConfirmation(null);
                        setMode('forgot_password');
                        if (typeof window !== 'undefined') {
                          window.history.replaceState({ route: 'login' }, '', window.location.pathname + '#login');
                        }
                      }}
                      className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 text-white shadow-sm hover:shadow transition cursor-pointer"
                    >
                      Request New Recovery Link
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        cancelPasswordRecovery().catch(() => {});
                        setErrorMessage(null);
                        setMode('signin');
                        if (typeof window !== 'undefined') {
                          window.history.replaceState({ route: 'login' }, '', window.location.pathname + '#login');
                        }
                      }}
                      className="w-full py-2 rounded-xl text-xs font-medium text-slate-700 dark:text-slate-300 hover:underline cursor-pointer"
                    >
                      Return to Sign In
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      New Password (Min {MIN_PASSWORD_LENGTH} Characters)
                    </label>
                    <div className="relative">
                      <input
                        type={showNewPassword ? 'text' : 'password'}
                        value={newPassword}
                        onChange={(e) => {
                          setNewPassword(e.target.value);
                          if (errorMessage) setErrorMessage(null);
                        }}
                        placeholder={`Minimum ${MIN_PASSWORD_LENGTH} characters`}
                        autoComplete="new-password"
                        className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 pr-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                        required
                      />
                      <Lock className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                      <button
                        type="button"
                        onClick={() => setShowNewPassword(!showNewPassword)}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                        aria-label={showNewPassword ? 'Hide password' : 'Show password'}
                      >
                        {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>

                    <ul className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-1 text-[10px]">
                      {resetPasswordStrength.requirements.map((req) => (
                        <li
                          key={req.id}
                          className={`flex items-center gap-1 ${
                            req.met
                              ? 'text-emerald-600 dark:text-emerald-400'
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

                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      Confirm New Password
                    </label>
                    <div className="relative">
                      <input
                        type={showConfirmNewPassword ? 'text' : 'password'}
                        value={confirmNewPassword}
                        onChange={(e) => {
                          setConfirmNewPassword(e.target.value);
                          if (errorMessage) setErrorMessage(null);
                        }}
                        placeholder="Re-enter new password"
                        autoComplete="new-password"
                        aria-invalid={resetPasswordsMismatch}
                        className="w-full bg-[#F8FAFD] dark:bg-[#060814] border border-slate-300 dark:border-purple-900/40 rounded-lg px-3 py-2 pl-9 pr-9 text-xs text-slate-900 dark:text-slate-100 focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-500 focus:outline-hidden"
                        required
                      />
                      <Lock className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                      <button
                        type="button"
                        onClick={() => setShowConfirmNewPassword((prev) => !prev)}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                        aria-label={
                          showConfirmNewPassword
                            ? 'Hide confirm new password'
                            : 'Show confirm new password'
                        }
                      >
                        {showConfirmNewPassword ? (
                          <EyeOff className="w-4 h-4" />
                        ) : (
                          <Eye className="w-4 h-4" />
                        )}
                      </button>
                    </div>
                    {confirmNewPassword.length > 0 && (
                      <p
                        className={`text-[11px] flex items-center gap-1 mt-1 ${
                          resetPasswordsMatch
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-rose-600 dark:text-rose-400'
                        }`}
                      >
                        {resetPasswordsMatch ? (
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

                  <button
                    type="submit"
                    disabled={isLoading}
                    className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-[0_4px_14px_rgba(124,58,237,0.3)] hover:shadow-[0_6px_20px_rgba(124,58,237,0.45)] transition cursor-pointer disabled:opacity-50"
                  >
                    {isLoading ? 'Updating Password...' : 'Save New Access Password'}
                  </button>

                  <div className="text-center pt-2">
                    <button
                      type="button"
                      onClick={() => {
                        cancelPasswordRecovery().catch(() => {});
                        setNewPassword('');
                        setConfirmNewPassword('');
                        setShowNewPassword(false);
                        setMode('signin');
                        setErrorMessage(null);
                        if (typeof window !== 'undefined') {
                          window.history.replaceState({ route: 'login' }, '', window.location.pathname + '#login');
                        }
                      }}
                      className="text-xs text-purple-700 dark:text-purple-400 hover:underline font-medium cursor-pointer"
                    >
                      &larr; Cancel and Return to Sign In
                    </button>
                  </div>
                </>
              )}
            </form>
          )}

          {/* VIEW E: REGISTRATION CONFIRMATION SCREEN */}
          {mode === 'confirmation' && (
            <div className="p-5 bg-slate-50 dark:bg-slate-950/80 rounded-2xl border border-purple-200 dark:border-purple-800/60 space-y-4">
              <div className="w-10 h-10 rounded-xl bg-purple-100 dark:bg-purple-950/80 border border-purple-300 dark:border-purple-700/60 flex items-center justify-center text-purple-700 dark:text-cyan-400 mx-auto shadow-sm">
                <Clock className="w-5 h-5 animate-pulse" />
              </div>

              <div className="text-center space-y-1">
                <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300 border border-amber-300 dark:border-amber-800/80">
                  PENDING SUPER ADMIN APPROVAL
                </div>
                <h4 className="text-base font-bold font-heading text-slate-900 dark:text-slate-100">
                  Registration Request Submitted
                </h4>
                <p className="text-xs text-slate-600 dark:text-slate-300 font-sans">
                  Account profile for <strong>{registeredEmail}</strong> created in pending state.
                </p>
              </div>

              <div className="space-y-2 text-xs text-slate-700 dark:text-slate-300 font-sans bg-white dark:bg-[#0c102a] p-3 rounded-xl border border-slate-200 dark:border-purple-900/40">
                {requiresEmailConfirmation && (
                  <div className="flex items-start gap-2">
                    <Mail className="w-3.5 h-3.5 text-purple-600 dark:text-purple-400 shrink-0 mt-0.5" />
                    <div>
                      <strong>Email Verification Required:</strong> Please click the confirmation link dispatched to your inbox.
                    </div>
                  </div>
                )}

                <div className="flex items-start gap-2">
                  <Shield className="w-3.5 h-3.5 text-purple-600 dark:text-purple-400 shrink-0 mt-0.5" />
                  <div>
                    <strong>Administrative Clearance:</strong> A Super Admin must review your credentials and assign an operational role.
                  </div>
                </div>

                <div className="flex items-start gap-2">
                  <Lock className="w-3.5 h-3.5 text-purple-600 dark:text-purple-400 shrink-0 mt-0.5" />
                  <div>
                    <strong>Zero-Trust Isolation:</strong> Operational dashboards remain locked until database approval.
                  </div>
                </div>
              </div>

              <button
                type="button"
                onClick={() => {
                  setMode('signin');
                  setErrorMessage(null);
                }}
                className="w-full py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 text-white shadow-sm hover:shadow transition cursor-pointer"
              >
                Return to Sign In Screen
              </button>
            </div>
          )}
        </div>

        {/* Client-Side Session Honesty Notice */}
        <div className="p-3 bg-[#F8FAFD] dark:bg-[#070a18] border border-slate-200/90 dark:border-purple-900/30 rounded-lg text-[10px] text-slate-500 dark:text-slate-400 font-mono space-y-1 mt-6">
          <div className="flex items-center gap-1.5 text-slate-700 dark:text-slate-300 font-bold">
            <Info className="w-3.5 h-3.5 text-purple-700 dark:text-cyan-400" />
            AUTHENTICATION HONESTY NOTICE
          </div>
          <p className="font-sans leading-normal">
            Demo personas operate within local/session storage. Live Supabase deployments enforce PostgreSQL Row-Level Security with cryptographic server-side JWT verification.
          </p>
        </div>
      </div>
    </div>
  );
};
