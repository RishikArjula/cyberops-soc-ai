import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert';
import {
  DEMO_PERSONAS,
  MIN_PASSWORD_LENGTH,
  validatePasswordStrength,
  validateChangePasswordInput,
  validateResetPasswordInput,
} from '../types/auth';
import {
  executePasswordChange,
  sanitizePasswordChangeError,
  PasswordChangeAuthClient,
  isRecoverySession,
  isVerifiedRecoverySession,
  isBootRecoveryCallbackContext,
  executeRecoveryOtpVerification,
  executeRecoveryCodeExchange,
  bindSupabaseAuthLifecycle,
  getPasswordResetRedirectUrl,
} from '../context/AuthContext';
import http from 'node:http';
import express from 'express';
import {
  getStorageMode,
  setStorageMode,
  STORAGE_MODE_KEY,
  AUTH_STORAGE_KEY,
  extractInitialAuthCallbackSnapshot,
} from '../lib/supabaseClient';
import { createAccountActivityRouter } from '../server/activity/accountActivityRouter';
import {
  AccountActivityService,
  AccountActivityServiceDeps,
  extractVerifiedJwtClaims,
  hasVerifiedRecoveryProvenance,
} from '../server/activity/accountActivityService';

console.log('=== KRYPTRION: PHASE 3 ACCOUNT SECURITY & CHANGE PASSWORD TEST SUITE ===\n');

async function runAccountSecurityTests() {
  let passed = 0;
  let failed = 0;

  function check(condition: boolean, message: string) {
    if (condition) {
      console.log(`  [PASS] Test ${passed + failed + 1}: ${message}`);
      passed++;
    } else {
      console.error(`  [FAIL] Test ${passed + failed + 1}: ${message}`);
      failed++;
    }
  }

  // ---------------------------------------------------------------------------
  // Group 1: Password Complexity, Edge Whitespace & Strength Validation
  // ---------------------------------------------------------------------------
  console.log('-- Group 1: Password Complexity, Edge Whitespace & Strength Validation --');

  check(MIN_PASSWORD_LENGTH === 8, 'Minimum password length policy is strictly 8 characters');

  const shortPass = validatePasswordStrength('Ab1!xyz'); // 7 chars
  check(
    !shortPass.valid &&
      shortPass.unmetRequirements.some((r) => r.includes('8 characters')),
    'Rejects 7-character password (shorter than 8 characters)'
  );

  const exact8Valid = validatePasswordStrength('Abcd12!9'); // exact 8 chars
  check(
    exact8Valid.valid &&
      exact8Valid.unmetRequirements.length === 0 &&
      (exact8Valid.strength === 'good' || exact8Valid.strength === 'strong'),
    'Accepts exact 8-character password satisfying all complexity rules'
  );

  const valid12Pass = validatePasswordStrength('Abcd1234!xyz'); // 12 chars (> 8)
  check(
    valid12Pass.valid &&
      valid12Pass.unmetRequirements.length === 0 &&
      (valid12Pass.strength === 'good' || valid12Pass.strength === 'strong'),
    'Accepts 12-character (> 8) password satisfying all complexity rules'
  );

  const strong16Valid = validatePasswordStrength('Kryptrion!2026Sec'); // 17 chars
  check(
    strong16Valid.valid && strong16Valid.strength === 'strong' && strong16Valid.score === 5,
    'Evaluates 16+ char fully compliant password as "strong" with score 5'
  );

  const resetShort = validateResetPasswordInput({
    newPassword: 'Ab1!xyz',
    confirmNewPassword: 'Ab1!xyz',
  });
  check(
    !resetShort.valid && Boolean(resetShort.error?.includes('8 characters')),
    'validateResetPasswordInput rejects 7-character matching password'
  );

  const resetExact8 = validateResetPasswordInput({
    newPassword: 'Abcd12!9',
    confirmNewPassword: 'Abcd12!9',
  });
  check(
    resetExact8.valid === true,
    'validateResetPasswordInput accepts exact 8-character compliant matching passwords'
  );

  const resetMismatch = validateResetPasswordInput({
    newPassword: 'Abcd12!9',
    confirmNewPassword: 'Abcd12!0',
  });
  check(
    !resetMismatch.valid && Boolean(resetMismatch.error?.includes('do not match')),
    'validateResetPasswordInput rejects mismatched confirmation password'
  );

  const noUppercase = validatePasswordStrength('lowercase1234!');
  check(
    !noUppercase.valid &&
      noUppercase.unmetRequirements.some((r) => r.includes('uppercase')),
    'Rejects password missing uppercase letter'
  );

  const noLowercase = validatePasswordStrength('UPPERCASE1234!');
  check(
    !noLowercase.valid &&
      noLowercase.unmetRequirements.some((r) => r.includes('lowercase')),
    'Rejects password missing lowercase letter'
  );

  const noNumber = validatePasswordStrength('NoNumberHere!!');
  check(
    !noNumber.valid &&
      noNumber.unmetRequirements.some((r) => r.includes('number')),
    'Rejects password missing numeric digit'
  );

  const noSpecial = validatePasswordStrength('NoSpecialChar12');
  check(
    !noSpecial.valid &&
      noSpecial.unmetRequirements.some((r) => r.includes('special character')),
    'Rejects password missing special character'
  );

  const leadingSpace = validatePasswordStrength(' ValidPass123!A');
  check(
    !leadingSpace.valid &&
      leadingSpace.unmetRequirements.some((r) => r.includes('whitespace')),
    'Rejects password with leading whitespace'
  );

  const trailingSpace = validatePasswordStrength('ValidPass123!A ');
  check(
    !trailingSpace.valid &&
      trailingSpace.unmetRequirements.some((r) => r.includes('whitespace')),
    'Rejects password with trailing whitespace'
  );

  const sameAsCurrent = validatePasswordStrength('CurrentPass!123', 'CurrentPass!123');
  check(
    !sameAsCurrent.valid &&
      sameAsCurrent.unmetRequirements.some((r) => r.includes('differ from current')),
    'Rejects new password identical to current password'
  );

  const mismatchForm = validateChangePasswordInput({
    currentPassword: 'CurrentPass!123',
    newPassword: 'NewSecurePass!456',
    confirmNewPassword: 'DifferentPass!456',
  });
  check(
    !mismatchForm.valid && Boolean(mismatchForm.error?.includes('do not match')),
    'Rejects mismatched new and confirmation passwords'
  );

  const missingCurrentForm = validateChangePasswordInput({
    currentPassword: '',
    newPassword: 'NewSecurePass!456',
    confirmNewPassword: 'NewSecurePass!456',
  });
  check(
    !missingCurrentForm.valid && Boolean(missingCurrentForm.error?.includes('Current password is required')),
    'Rejects missing current password'
  );

  // ---------------------------------------------------------------------------
  // Group 2: Reauthentication, User ID Matching & Sequencing Execution
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 2: Reauthentication, User ID Matching & Sequencing Execution --');

  const testUser = {
    ...DEMO_PERSONAS.soc_analyst,
    id: '550e8400-e29b-41d4-a716-446655440000',
    email: 'operator@kryptrion.soc',
  };

  // 2.1 Incorrect current password prevents updateUser
  {
    const calls: string[] = [];
    const stubClient: PasswordChangeAuthClient = {
      getSession: async () => {
        calls.push('getSession');
        return { data: { session: { user: { id: testUser.id, email: testUser.email } } }, error: null };
      },
      signInWithPassword: async () => {
        calls.push('signInWithPassword');
        return {
          data: { user: null, session: null },
          error: { message: 'Invalid login credentials', status: 400 },
        };
      },
      updateUser: async () => {
        calls.push('updateUser');
        return { data: { user: { id: testUser.id } }, error: null };
      },
    };

    const res = await executePasswordChange({
      currentUser: testUser,
      currentPassword: 'WrongCurrentPassword!1',
      newPassword: 'NewValidPassword!2026',
      authClient: stubClient,
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    check(
      !res.success &&
        res.error === 'Current password is incorrect.' &&
        !calls.includes('updateUser'),
      'Incorrect current password returns sanitized error and prevents updateUser()'
    );
  }

  // 2.2 Reauthenticated user ID mismatch prevents updateUser
  {
    const calls: string[] = [];
    const stubClient: PasswordChangeAuthClient = {
      getSession: async () => {
        calls.push('getSession');
        return { data: { session: { user: { id: testUser.id, email: testUser.email } } }, error: null };
      },
      signInWithPassword: async () => {
        calls.push('signInWithPassword');
        return {
          data: { user: { id: 'attacker-different-uuid-9999' }, session: {} },
          error: null,
        };
      },
      updateUser: async () => {
        calls.push('updateUser');
        return { data: { user: { id: testUser.id } }, error: null };
      },
    };

    const res = await executePasswordChange({
      currentUser: testUser,
      currentPassword: 'OldValidPassword!1',
      newPassword: 'NewValidPassword!2026',
      authClient: stubClient,
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    check(
      !res.success &&
        Boolean(res.error?.includes('Account verification mismatch')) &&
        !calls.includes('updateUser'),
      'User ID mismatch during reauthentication aborts and prevents updateUser()'
    );
  }

  // 2.3 Active session user ID mismatch prevents signInWithPassword and updateUser
  {
    const calls: string[] = [];
    const stubClient: PasswordChangeAuthClient = {
      getSession: async () => {
        calls.push('getSession');
        return { data: { session: { user: { id: 'stale-other-user-id' } } }, error: null };
      },
      signInWithPassword: async () => {
        calls.push('signInWithPassword');
        return { data: { user: { id: testUser.id } }, error: null };
      },
      updateUser: async () => {
        calls.push('updateUser');
        return { data: { user: { id: testUser.id } }, error: null };
      },
    };

    const res = await executePasswordChange({
      currentUser: testUser,
      currentPassword: 'OldValidPassword!1',
      newPassword: 'NewValidPassword!2026',
      authClient: stubClient,
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    check(
      !res.success &&
        Boolean(res.error?.includes('Active session mismatch')) &&
        !calls.includes('signInWithPassword') &&
        !calls.includes('updateUser'),
      'Active session user ID mismatch prevents both reauthentication and updateUser()'
    );
  }

  // 2.4 Successful reauthentication strictly precedes updateUser
  {
    const calls: string[] = [];
    let reauthEmailUsed = '';
    const stubClient: PasswordChangeAuthClient = {
      getSession: async () => {
        calls.push('getSession');
        return { data: { session: { user: { id: testUser.id, email: testUser.email } } }, error: null };
      },
      signInWithPassword: async (creds) => {
        calls.push('signInWithPassword');
        reauthEmailUsed = creds.email;
        return { data: { user: { id: testUser.id }, session: {} }, error: null };
      },
      updateUser: async () => {
        calls.push('updateUser');
        return { data: { user: { id: testUser.id } }, error: null };
      },
    };

    const res = await executePasswordChange({
      currentUser: testUser,
      currentPassword: 'OldValidPassword!1',
      newPassword: 'NewValidPassword!2026',
      authClient: stubClient,
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    check(
      res.success === true &&
        reauthEmailUsed === testUser.email &&
        calls.join('>') === 'getSession>signInWithPassword>updateUser',
      'Successful verification executes getSession -> signInWithPassword -> updateUser in strict sequence'
    );
  }

  // ---------------------------------------------------------------------------
  // Group 3: Session & Remember Me Storage Preservation + Zero Credential Storage
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3: Session/Storage Preservation & Zero Credential Persistence --');

  class MockStorage implements Storage {
    private store = new Map<string, string>();
    get length(): number {
      return this.store.size;
    }
    clear(): void {
      this.store.clear();
    }
    getItem(key: string): string | null {
      return this.store.get(key) ?? null;
    }
    key(index: number): string | null {
      return Array.from(this.store.keys())[index] ?? null;
    }
    removeItem(key: string): void {
      this.store.delete(key);
    }
    setItem(key: string, value: string): void {
      this.store.set(key, String(value));
    }
    dumpValues(): string[] {
      return Array.from(this.store.values());
    }
  }

  const mockLocal = new MockStorage();
  const mockSession = new MockStorage();
  (globalThis as any).window = {
    localStorage: mockLocal,
    sessionStorage: mockSession,
  };

  const secretCurrent = 'SecretCurrent!Pass99';
  const secretNext = 'BrandNew!SecurePass2026';

  const successStubClient: PasswordChangeAuthClient = {
    getSession: async () => ({
      data: { session: { user: { id: testUser.id, email: testUser.email } } },
      error: null,
    }),
    signInWithPassword: async () => ({
      data: { user: { id: testUser.id }, session: {} },
      error: null,
    }),
    updateUser: async () => ({
      data: { user: { id: testUser.id } },
      error: null,
    }),
  };

  // Preserve Remember Me = local mode
  setStorageMode('local');
  mockLocal.setItem('sb-kryptrion-auth-token', 'active-local-jwt');
  mockLocal.setItem(AUTH_STORAGE_KEY, JSON.stringify({ id: testUser.id }));
  await executePasswordChange({
    currentUser: testUser,
    currentPassword: secretCurrent,
    newPassword: secretNext,
    authClient: successStubClient,
    isConfigured: true,
    isOfflineDemoMode: false,
  });

  check(
    getStorageMode() === 'local' &&
      mockLocal.getItem(STORAGE_MODE_KEY) === 'local' &&
      mockLocal.getItem('sb-kryptrion-auth-token') === 'active-local-jwt',
    'Preserves Remember Me "local" storage tier and active auth token after password change'
  );

  // Preserve Remember Me = session mode
  setStorageMode('session');
  mockSession.setItem('sb-kryptrion-auth-token', 'active-session-jwt');
  await executePasswordChange({
    currentUser: testUser,
    currentPassword: secretCurrent,
    newPassword: secretNext,
    authClient: successStubClient,
    isConfigured: true,
    isOfflineDemoMode: false,
  });

  check(
    getStorageMode() === 'session' &&
      mockSession.getItem(STORAGE_MODE_KEY) === 'session' &&
      mockSession.getItem('sb-kryptrion-auth-token') === 'active-session-jwt',
    'Preserves Remember Me "session" storage tier and active session token after password change'
  );

  // Verify neither password was written into web storage
  const allStoredValues = [...mockLocal.dumpValues(), ...mockSession.dumpValues()].join(' ');
  check(
    !allStoredValues.includes(secretCurrent) && !allStoredValues.includes(secretNext),
    'Neither current nor new password is ever written to localStorage or sessionStorage'
  );

  // Verify neither password is logged to console during success or failure
  const loggedLines: string[] = [];
  const origLog = console.log;
  const origWarn = console.warn;
  const origError = console.error;
  console.log = (...args: any[]) => loggedLines.push(args.map(String).join(' '));
  console.warn = (...args: any[]) => loggedLines.push(args.map(String).join(' '));
  console.error = (...args: any[]) => loggedLines.push(args.map(String).join(' '));

  try {
    await executePasswordChange({
      currentUser: testUser,
      currentPassword: secretCurrent,
      newPassword: secretNext,
      authClient: {
        ...successStubClient,
        signInWithPassword: async () => {
          throw new Error(`Unexpected raw failure involving ${secretCurrent}`);
        },
      },
      isConfigured: true,
      isOfflineDemoMode: false,
    });
  } finally {
    console.log = origLog;
    console.warn = origWarn;
    console.error = origError;
  }

  const capturedLogs = loggedLines.join(' ');
  check(
    !capturedLogs.includes(secretCurrent) && !capturedLogs.includes(secretNext),
    'Neither current nor new password is ever exposed in console output'
  );

  // ---------------------------------------------------------------------------
  // Group 4: Error Sanitization & Honest Demo Mode Behavior
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 4: Error Sanitization & Honest Demo Mode Behavior --');

  const rateLimitMsg = sanitizePasswordChangeError(
    { message: 'AuthApiError: over_email_send_rate_limit internal bucket X', status: 429 },
    'update'
  );
  check(
    rateLimitMsg.includes('Too many') && !rateLimitMsg.includes('bucket'),
    'Rate limit errors are sanitized without leaking backend details'
  );

  const weakMsg = sanitizePasswordChangeError(
    { message: 'Password should be at least 6 characters (got internal policy v2)', status: 422 },
    'update'
  );
  check(
    weakMsg.includes('security complexity requirements') && !weakMsg.includes('internal policy'),
    'Weak password errors are sanitized'
  );

  const networkMsg = sanitizePasswordChangeError(
    new Error('TypeError: Failed to fetch https://secret-project.supabase.co/auth/v1/user'),
    'reauth'
  );
  check(
    networkMsg.includes('connection') && !networkMsg.includes('supabase.co'),
    'Network errors redact backend URLs and raw stack strings'
  );

  const expiredMsg = sanitizePasswordChangeError(
    { message: 'JWT expired at 1794500000 sub=uuid', status: 401 },
    'update'
  );
  check(
    expiredMsg.includes('session has expired') && !expiredMsg.includes('sub=uuid'),
    'Expired session errors redact token metadata'
  );

  const demoRes = await executePasswordChange({
    currentUser: testUser,
    currentPassword: secretCurrent,
    newPassword: secretNext,
    authClient: null,
    isConfigured: false,
    isOfflineDemoMode: true,
  });
  check(
    demoRes.success === false &&
      demoRes.isDemo === true &&
      Boolean(demoRes.error?.toLowerCase().includes('demo mode')),
    'Offline demo mode honestly rejects live password change instead of faking success'
  );

  // ---------------------------------------------------------------------------
  // Group 5: Source Invariants (AuthContext Isolation, UI Controls & Schema)
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 5: Source Invariants (AuthContext Isolation, UI Controls & Schema) --');

  const authContextCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/context/AuthContext.tsx'),
    'utf8'
  );
  const userProfileCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/common/UserProfilePage.tsx'),
    'utf8'
  );
  const schemaCode = fs.readFileSync(
    path.resolve(process.cwd(), 'supabase/migrations/20261015000000_initial_cyberops_soc_schema.sql'),
    'utf8'
  );

  const changePasswordBody =
    authContextCode.split('export async function executePasswordChange')[1]?.split('export const AuthContext')[0] || '';
  check(
    !changePasswordBody.includes('signOut') &&
      !changePasswordBody.includes('clearAllAuthStorage') &&
      !changePasswordBody.includes('updatePassword('),
    'executePasswordChange never calls signOut, clearAllAuthStorage, or recovery updatePassword()'
  );

  const recoveryUpdateBody =
    authContextCode.split('const updatePassword = async')[1]?.split('const changePassword = async')[0] || '';
  check(
    recoveryUpdateBody.includes('client.auth.updateUser') &&
      recoveryUpdateBody.includes('setIsPasswordRecovery(false)'),
    'Existing recovery updatePassword() flow remains intact and unmodified'
  );

  check(
    userProfileCode.includes('Account Security') &&
      userProfileCode.includes('handleChangePassword') &&
      userProfileCode.includes('autoComplete="current-password"') &&
      userProfileCode.includes('autoComplete="new-password"') &&
      !userProfileCode.includes('Minimum 12 characters'),
    'UserProfilePage renders Account Security form with proper autocomplete attributes and dynamic 8-char minimum'
  );

  check(
    userProfileCode.includes('showCurrentPassword') &&
      userProfileCode.includes('showNewPassword') &&
      userProfileCode.includes('showConfirmPassword'),
    'UserProfilePage provides independent show/hide password controls for all three fields'
  );

  check(
    userProfileCode.includes('passwordSubmitInFlightRef.current') &&
      userProfileCode.includes('isChangingPassword') &&
      userProfileCode.includes("setCurrentPassword('')") &&
      userProfileCode.includes("setNewPassword('')") &&
      userProfileCode.includes("setConfirmNewPassword('')"),
    'UserProfilePage enforces duplicate-submission locking and clears password state after success'
  );

  check(
    !schemaCode.includes('password_hash') && !schemaCode.includes('encrypted_password'),
    'user_profiles database schema stores zero password columns'
  );

  // ---------------------------------------------------------------------------
  // Group 6: Dedicated Reset Password Page, Rate Limiting & Change Password Modal
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 6: Dedicated Reset Password Page, Rate Limiting & Change Password Modal --');

  // 6.1 Snapshot parsing for /reset-password pathname & PKCE code
  const pathResetSnapshot = extractInitialAuthCallbackSnapshot(
    '?code=pkce-recovery-code-123',
    '',
    '/reset-password'
  );
  check(
    pathResetSnapshot.hasRecoveryRoute === true &&
      pathResetSnapshot.code === 'pkce-recovery-code-123' &&
      pathResetSnapshot.hasAuthError === false,
    'extractInitialAuthCallbackSnapshot recognizes /reset-password pathname and PKCE ?code= parameter'
  );

  const expiredPathResetSnapshot = extractInitialAuthCallbackSnapshot(
    '?error=access_denied&error_code=otp_expired',
    '',
    '/reset-password'
  );
  check(
    expiredPathResetSnapshot.hasAuthError === true &&
      expiredPathResetSnapshot.errorCode === 'otp_expired' &&
      expiredPathResetSnapshot.hasRecoveryRoute === false,
    'extractInitialAuthCallbackSnapshot flags expired /reset-password link as auth error'
  );

  // 6.2 Express server-side confirmNewPassword validation & rate limiting
  const buildJwt = (payload: Record<string, unknown>) => {
    const enc = (obj: Record<string, unknown>) =>
      Buffer.from(JSON.stringify(obj)).toString('base64url');
    return `${enc({ alg: 'HS256', typ: 'JWT' })}.${enc(payload)}.test-sig`;
  };

  const validUserJwt = buildJwt({
    sub: testUser.id,
    session_id: 'sess-sec-test-1',
    amr: [{ method: 'password' }],
  });
  const validRecoveryJwt = buildJwt({
    sub: testUser.id,
    session_id: 'sess-sec-rec-1',
    amr: [{ method: 'recovery' }],
  });

  const routerDeps: AccountActivityServiceDeps = {
    isServiceRoleConfigured: () => true,
    verifyToken: async (token) => {
      if (token === validUserJwt) {
        return {
          userId: testUser.id,
          email: testUser.email,
          accountStatus: 'approved',
          role: 'soc_analyst',
          claims: extractVerifiedJwtClaims(token),
        };
      }
      if (token === validRecoveryJwt) {
        return {
          userId: testUser.id,
          email: testUser.email,
          accountStatus: 'approved',
          role: 'soc_analyst',
          claims: extractVerifiedJwtClaims(token),
        };
      }
      return null;
    },
    reauthWithPassword: async (_email, pwd) =>
      pwd === secretCurrent ? { userId: testUser.id } : { error: 'Invalid login credentials', status: 400 },
    updatePasswordById: async () => ({ success: true }),
    updatePasswordWithRecoveryJwt: async () => ({ success: true }),
    signOutJwt: async () => ({ success: true }),
    insertActivityRow: async () => ({ inserted: true, duplicate: false }),
  };

  const app = express();
  app.use(express.json());
  app.use(
    '/api/account-activity',
    createAccountActivityRouter({
      deps: routerDeps,
      securityRateLimit: { maxAttempts: 2, windowMs: 60_000 },
    })
  );

  const server = await new Promise<http.Server>((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });

  try {
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const postJson = async (endpoint: string, token: string, body: Record<string, unknown>) => {
      const res = await fetch(`http://127.0.0.1:${port}${endpoint}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(body),
      });
      const data = (await res.json()) as Record<string, unknown>;
      return { status: res.status, data };
    };

    const mismatchChange = await postJson('/api/account-activity/security/change-password', validUserJwt, {
      currentPassword: secretCurrent,
      newPassword: secretNext,
      confirmNewPassword: 'DifferentPass!2026#',
    });
    check(
      mismatchChange.status === 400 && mismatchChange.data.code === 'PASSWORD_MISMATCH',
      'POST /security/change-password rejects mismatched confirmNewPassword with HTTP 400 PASSWORD_MISMATCH'
    );

    const okChange = await postJson('/api/account-activity/security/change-password', validUserJwt, {
      currentPassword: secretCurrent,
      newPassword: secretNext,
      confirmNewPassword: secretNext,
    });
    check(
      okChange.status === 200 && okChange.data.success === true,
      'POST /security/change-password succeeds when current password and confirmation match'
    );

    const rateLimitedChange = await postJson(
      '/api/account-activity/security/change-password',
      validUserJwt,
      {
        currentPassword: secretCurrent,
        newPassword: secretNext,
        confirmNewPassword: secretNext,
      }
    );
    check(
      rateLimitedChange.status === 429 && rateLimitedChange.data.code === 'RATE_LIMITED',
      'POST /security/change-password enforces sliding-window rate limiting with HTTP 429 RATE_LIMITED'
    );

    const mismatchRecovery = await postJson(
      '/api/account-activity/security/complete-recovery',
      validRecoveryJwt,
      {
        newPassword: secretNext,
        confirmNewPassword: 'DifferentPass!2026#',
      }
    );
    check(
      mismatchRecovery.status === 400 && mismatchRecovery.data.code === 'PASSWORD_MISMATCH',
      'POST /security/complete-recovery rejects mismatched confirmNewPassword with HTTP 400 PASSWORD_MISMATCH'
    );

    const okRecovery = await postJson(
      '/api/account-activity/security/complete-recovery',
      validRecoveryJwt,
      {
        newPassword: secretNext,
        confirmNewPassword: secretNext,
      }
    );
    check(
      okRecovery.status === 200 && okRecovery.data.success === true,
      'POST /security/complete-recovery succeeds when recovery token and confirmation match'
    );

    const rateLimitedRecovery = await postJson(
      '/api/account-activity/security/complete-recovery',
      validRecoveryJwt,
      {
        newPassword: secretNext,
        confirmNewPassword: secretNext,
      }
    );
    check(
      rateLimitedRecovery.status === 429 && rateLimitedRecovery.data.code === 'RATE_LIMITED',
      'POST /security/complete-recovery enforces sliding-window rate limiting with HTTP 429 RATE_LIMITED'
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  // 6.3 Dedicated UI & Routing Source Invariants
  const resetPageCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/public/ResetPasswordPage.tsx'),
    'utf8'
  );
  const changeModalCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/common/ChangePasswordModal.tsx'),
    'utf8'
  );
  const appHeaderCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/layout/AppHeader.tsx'),
    'utf8'
  );
  const workspaceLayoutCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/layouts/WorkspaceLayout.tsx'),
    'utf8'
  );
  const appCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/App.tsx'),
    'utf8'
  );

  check(
    resetPageCode.includes('showNewPassword') &&
      resetPageCode.includes('showConfirmPassword') &&
      resetPageCode.includes('verifyRecoveryOtp') &&
      resetPageCode.includes('exchangeRecoveryCode') &&
      resetPageCode.includes('client.auth.getUser(') &&
      resetPageCode.includes('isRecoverySession(session)') &&
      resetPageCode.includes('validateResetPasswordInput'),
    'ResetPasswordPage verifies recovery tokens (OTP/PKCE/server getUser) and provides independent show/hide password controls'
  );

  check(
    changeModalCode.includes('showCurrentPassword') &&
      changeModalCode.includes('showNewPassword') &&
      changeModalCode.includes('showConfirmPassword') &&
      changeModalCode.includes('validateChangePasswordInput') &&
      changeModalCode.includes('autoComplete="current-password"') &&
      changeModalCode.includes('autoComplete="new-password"') &&
      !changeModalCode.includes('localStorage.setItem'),
    'ChangePasswordModal validates current password, provides independent show/hide controls, and never stores plaintext passwords'
  );

  check(
    appHeaderCode.includes('Change Password') &&
      appHeaderCode.includes('onOpenChangePassword') &&
      workspaceLayoutCode.includes('ChangePasswordModal') &&
      workspaceLayoutCode.includes('setIsChangePasswordOpen(true)'),
    'AppHeader and WorkspaceLayout provide a dedicated Change Password option for all logged-in roles'
  );

  check(
    appCode.includes("publicRoute === 'reset-password'") &&
      appCode.includes('<ResetPasswordPage') &&
      appCode.includes("'/reset-password'") &&
      appCode.includes("'forgot-password'"),
    'App.tsx routes /reset-password and recovery callbacks directly to ResetPasswordPage and supports #forgot-password'
  );

  // ---------------------------------------------------------------------------
  // Group 7: Supabase Password Recovery End-to-End Verification (All 7 Scenarios)
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 7: Supabase Password Recovery End-to-End Verification --');

  const encodeRecoveryTestJwt = (payload: Record<string, unknown>): string => {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${header}.${body}.sig-test`;
  };

  const nowSec = Math.floor(Date.now() / 1000);
  const goTrueOtpRecoveryJwt = encodeRecoveryTestJwt({
    sub: 'usr-recovery-01',
    session_id: 'sess-rec-otp-01',
    iat: nowSec,
    amr: [{ method: 'otp', timestamp: nowSec }],
  });
  const explicitRecoveryJwt = encodeRecoveryTestJwt({
    sub: 'usr-recovery-01',
    session_id: 'sess-rec-exp-01',
    iat: nowSec,
    amr: [{ method: 'recovery', timestamp: nowSec }],
  });
  const normalPasswordJwt = encodeRecoveryTestJwt({
    sub: 'usr-recovery-01',
    session_id: 'sess-pwd-01',
    iat: nowSec,
    amr: [{ method: 'password', timestamp: nowSec }],
  });
  const magicLinkLoginJwt = encodeRecoveryTestJwt({
    sub: 'usr-recovery-01',
    session_id: 'sess-magic-01',
    iat: nowSec,
    amr: [{ method: 'magiclink', timestamp: nowSec }],
  });

  // 7.1 Fresh valid recovery link: Real GoTrue amr:otp + explicit amr:recovery accepted, normal password/magiclink rejected
  check(
    isVerifiedRecoverySession(
      { access_token: goTrueOtpRecoveryJwt, expires_at: nowSec + 3600, user: { id: 'usr-recovery-01' } },
      { confirmedRecoveryContext: true }
    ) === true &&
      isVerifiedRecoverySession(
        { access_token: explicitRecoveryJwt, expires_at: nowSec + 3600, user: { id: 'usr-recovery-01' } },
        { confirmedRecoveryContext: false }
      ) === true &&
      isRecoverySession({ access_token: explicitRecoveryJwt }) === true &&
      isVerifiedRecoverySession(
        { access_token: normalPasswordJwt, expires_at: nowSec + 3600, user: { id: 'usr-recovery-01' } },
        { confirmedRecoveryContext: true }
      ) === false &&
      isVerifiedRecoverySession(
        { access_token: magicLinkLoginJwt, expires_at: nowSec + 3600, user: { id: 'usr-recovery-01' } },
        { confirmedRecoveryContext: true }
      ) === false &&
      isVerifiedRecoverySession(
        { access_token: goTrueOtpRecoveryJwt, expires_at: nowSec + 3600, user: { id: 'usr-recovery-01' } },
        { confirmedRecoveryContext: false }
      ) === false,
    'isVerifiedRecoverySession accepts fresh GoTrue OTP-AMR recovery sessions (with provenance) and explicit recovery-AMR, while strictly rejecting password, magiclink, and unconfirmed OTP sessions'
  );

  // 7.2 bindSupabaseAuthLifecycle isolates fresh GoTrue OTP-AMR recovery session on boot (never logs into workspace or signs out pending account!)
  {
    const lifecycleState = {
      user: 'UNSET' as any,
      recovery: false,
      ready: false,
      profileQueries: 0,
      signOutInvocations: 0,
    };
    let authListener: ((event: string, session: any) => void) | null = null;
    const goTrueSession = {
      access_token: goTrueOtpRecoveryJwt,
      expires_at: nowSec + 3600,
      user: { id: 'usr-recovery-01', email: 'pending.operator@kryptrion.io' },
    };

    const unsub = bindSupabaseAuthLifecycle({
      client: {
        from: () => ({
          select: () => ({
            eq: () => ({
              single: async () => {
                lifecycleState.profileQueries += 1;
                return {
                  data: {
                    id: 'usr-recovery-01',
                    email: 'pending.operator@kryptrion.io',
                    account_status: 'pending',
                    role: null,
                  },
                  error: null,
                };
              },
            }),
          }),
        }),
        auth: {
          getSession: async () => ({ data: { session: goTrueSession } }),
          signOut: async () => {
            lifecycleState.signOutInvocations += 1;
            return { error: null };
          },
          onAuthStateChange: (cb: any) => {
            authListener = cb;
            return { data: { subscription: { unsubscribe: () => {} } } };
          },
        },
      },
      sessionGenerationRef: { current: 0 },
      setCurrentUser: (u) => {
        lifecycleState.user = u;
      },
      setSessionExpiresAt: () => {},
      setIsAuthReady: (ready) => {
        lifecycleState.ready = ready;
      },
      setIsPasswordRecovery: (rec) => {
        lifecycleState.recovery = rec;
      },
      confirmedRecoveryContext: true,
      clearStoredDemo: () => {},
    });

    await new Promise((r) => setTimeout(r, 25));
    // Also simulate GoTrue firing delayed PASSWORD_RECOVERY event
    if (authListener) {
      (authListener as (event: string, session: any) => void)('PASSWORD_RECOVERY', goTrueSession);
    }
    await new Promise((r) => setTimeout(r, 25));
    unsub();

    check(
      lifecycleState.recovery === true &&
        lifecycleState.user === null &&
        lifecycleState.ready === true &&
        lifecycleState.profileQueries === 0 &&
        lifecycleState.signOutInvocations === 0,
      'bindSupabaseAuthLifecycle isolates fresh GoTrue OTP-AMR recovery session without syncing workspace or signing out pending users'
    );
  }

  // 7.3 Expired recovery link (URL error params + expired JWT + stale recoverySentAt)
  const expiredDoubleHash = extractInitialAuthCallbackSnapshot(
    '',
    '#reset-password#error=access_denied&error_code=otp_expired&error_description=Email+link+is+invalid+or+has+expired',
    '/'
  );
  const prefixedQueryHash = extractInitialAuthCallbackSnapshot(
    '',
    '#reset-password?access_token=abc&type=recovery',
    '/'
  );
  const prefixedAmpHash = extractInitialAuthCallbackSnapshot(
    '',
    '#reset-password&access_token=abc&type=recovery',
    '/'
  );
  check(
    expiredDoubleHash.hasAuthError === true &&
      expiredDoubleHash.errorCode === 'otp_expired' &&
      isBootRecoveryCallbackContext(expiredDoubleHash) === false &&
      prefixedQueryHash.hasRecoveryType === true &&
      prefixedQueryHash.hasAccessToken === true &&
      isBootRecoveryCallbackContext(prefixedQueryHash) === true &&
      prefixedAmpHash.hasRecoveryType === true &&
      prefixedAmpHash.hasAccessToken === true &&
      isBootRecoveryCallbackContext(prefixedAmpHash) === true &&
      isVerifiedRecoverySession(
        { access_token: explicitRecoveryJwt, expires_at: nowSec - 60, user: { id: 'usr-recovery-01' } },
        { confirmedRecoveryContext: true }
      ) === false &&
      isVerifiedRecoverySession(
        { access_token: goTrueOtpRecoveryJwt, expires_at: nowSec - 60, user: { id: 'usr-recovery-01' } },
        { confirmedRecoveryContext: true }
      ) === false,
    'Expired recovery links (error_code=otp_expired and expired expires_at JWT) are strictly rejected while prefixed callback hashes parse cleanly'
  );

  // 7.4 Already-used recovery link & invalid token: single-use failure returns clear error and NEVER signs out unrelated session
  {
    let otpCalls = 0;
    let otpSignOutCalls = 0;
    const usedOtpRes = await executeRecoveryOtpVerification({
      tokenHash: 'already-used-hash-001',
      authClient: {
        verifyOtp: async () => {
          otpCalls += 1;
          return {
            data: { session: null },
            error: { message: 'Token has expired or is invalid', status: 403 },
          };
        },
        signOut: async () => {
          otpSignOutCalls += 1;
          return { error: null };
        },
      },
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    const emptyOtpRes = await executeRecoveryOtpVerification({
      tokenHash: '   ',
      authClient: {
        verifyOtp: async () => {
          otpCalls += 1;
          return { data: { session: null }, error: null };
        },
        signOut: async () => {
          otpSignOutCalls += 1;
          return { error: null };
        },
      },
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    check(
      !usedOtpRes.success &&
        Boolean(usedOtpRes.error?.toLowerCase().includes('invalid or has expired')) &&
        !emptyOtpRes.success &&
        otpCalls === 1 &&
        otpSignOutCalls === 0,
      'Already-used and empty recovery token_hash links fail safely with user-facing error without signing out unrelated sessions'
    );
  }

  // 7.5 Token-hash callback (?token_hash=...&type=recovery): exact single verification with GoTrue OTP-AMR recovery session
  {
    let verifyOtpCalls = 0;
    let verifiedSessionCaptured: any = null;
    const validOtpRes = await executeRecoveryOtpVerification({
      tokenHash: 'fresh-recovery-token-hash-999',
      authClient: {
        verifyOtp: async ({ token_hash, type }) => {
          verifyOtpCalls += 1;
          assert.strictEqual(token_hash, 'fresh-recovery-token-hash-999');
          assert.strictEqual(type, 'recovery');
          return {
            data: {
              session: {
                access_token: goTrueOtpRecoveryJwt,
                expires_at: nowSec + 3600,
                user: { id: 'usr-recovery-01' },
              },
            },
            error: null,
          };
        },
        signOut: async () => ({ error: null }),
      },
      isConfigured: true,
      isOfflineDemoMode: false,
      onSessionVerified: (s) => {
        verifiedSessionCaptured = s;
      },
    });

    check(
      validOtpRes.success === true &&
        verifyOtpCalls === 1 &&
        verifiedSessionCaptured?.access_token === goTrueOtpRecoveryJwt,
      'Token-hash recovery callback verifies single-use token_hash exactly once and accepts GoTrue OTP-AMR recovery session'
    );
  }

  // 7.6 PKCE callback (?code=...): fresh exchange (once), detectSessionInUrl pre-exchanged reuse (0 exchanges), race recovery, revoked-token rejection, and password-AMR rejection
  {
    // (a) Fresh PKCE exchange with GoTrue OTP-AMR session
    let freshExchangeCalls = 0;
    const freshPkceRes = await executeRecoveryCodeExchange({
      code: 'pkce-code-fresh-01',
      authClient: {
        getSession: async () => ({ data: { session: null }, error: null }),
        getUser: async () => ({ data: { user: null }, error: { message: 'no session' } }),
        exchangeCodeForSession: async () => {
          freshExchangeCalls += 1;
          return {
            data: {
              session: {
                access_token: goTrueOtpRecoveryJwt,
                expires_at: nowSec + 3600,
                user: { id: 'usr-recovery-01' },
              },
            },
            error: null,
          };
        },
        signOut: async () => ({ error: null }),
      },
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    // (b) Already exchanged on boot by detectSessionInUrl: verified via getUser, 0 duplicate exchangeCodeForSession calls
    let preExchangedCalls = 0;
    let preGetUserCalls = 0;
    const preExchangedRes = await executeRecoveryCodeExchange({
      code: 'pkce-code-already-booted-02',
      authClient: {
        getSession: async () => ({
          data: {
            session: {
              access_token: goTrueOtpRecoveryJwt,
              expires_at: nowSec + 3600,
              user: { id: 'usr-recovery-01' },
            },
          },
          error: null,
        }),
        getUser: async () => {
          preGetUserCalls += 1;
          return { data: { user: { id: 'usr-recovery-01' } }, error: null };
        },
        exchangeCodeForSession: async () => {
          preExchangedCalls += 1;
          return { data: { session: null }, error: { message: 'code already used' } };
        },
        signOut: async () => ({ error: null }),
      },
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    // (c) Race condition: first getSession is null, exchangeCodeForSession fails because detectSessionInUrl finished concurrently, second getSession+getUser succeeds
    let raceGetSessionCount = 0;
    const racePkceRes = await executeRecoveryCodeExchange({
      code: 'pkce-code-race-03',
      authClient: {
        getSession: async () => {
          raceGetSessionCount += 1;
          if (raceGetSessionCount === 1) {
            return { data: { session: null }, error: null };
          }
          return {
            data: {
              session: {
                access_token: goTrueOtpRecoveryJwt,
                expires_at: nowSec + 3600,
                user: { id: 'usr-recovery-01' },
              },
            },
            error: null,
          };
        },
        getUser: async () => ({ data: { user: { id: 'usr-recovery-01' } }, error: null }),
        exchangeCodeForSession: async () => ({
          data: { session: null },
          error: { message: 'both auth code and code verifier should be non-empty' },
        }),
        signOut: async () => ({ error: null }),
      },
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    // (d) Invalid/revoked token + normal password-AMR exchange rejected
    let passwordAmrSignOuts = 0;
    const passwordAmrPkceRes = await executeRecoveryCodeExchange({
      code: 'pkce-code-normal-pwd-04',
      authClient: {
        getSession: async () => ({ data: { session: null }, error: null }),
        getUser: async () => ({ data: { user: null }, error: { message: 'invalid token' } }),
        exchangeCodeForSession: async () => ({
          data: {
            session: {
              access_token: normalPasswordJwt,
              expires_at: nowSec + 3600,
              user: { id: 'usr-recovery-01' },
            },
          },
          error: null,
        }),
        signOut: async () => {
          passwordAmrSignOuts += 1;
          return { error: null };
        },
      },
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    check(
      freshPkceRes.success === true &&
        freshExchangeCalls === 1 &&
        preExchangedRes.success === true &&
        preExchangedCalls === 0 &&
        preGetUserCalls === 1 &&
        racePkceRes.success === true &&
        passwordAmrPkceRes.success === false &&
        passwordAmrSignOuts === 1,
      'PKCE recovery handles fresh single-exchange, detectSessionInUrl pre-exchanged reuse, concurrent race recovery, and rejects password-AMR exchanges'
    );
  }

  // 7.7 Server-side recovery provenance & end-to-end password update with real GoTrue OTP-AMR recovery JWT
  {
    const freshSentIso = new Date(Date.now() - 30_000).toISOString();
    const staleSentIso = new Date(Date.now() - 26 * 60 * 60 * 1000).toISOString();
    const afterTokenSentIso = new Date((nowSec + 600) * 1000).toISOString();

    const goTrueClaims = extractVerifiedJwtClaims(goTrueOtpRecoveryJwt);
    const pwdClaims = extractVerifiedJwtClaims(normalPasswordJwt);

    check(
      hasVerifiedRecoveryProvenance({ claims: goTrueClaims, recoverySentAt: freshSentIso }) === true &&
        hasVerifiedRecoveryProvenance({ claims: goTrueClaims, recoverySentAt: null }) === false &&
        hasVerifiedRecoveryProvenance({ claims: goTrueClaims, recoverySentAt: staleSentIso }) === false &&
        hasVerifiedRecoveryProvenance({ claims: goTrueClaims, recoverySentAt: afterTokenSentIso }) === false &&
        hasVerifiedRecoveryProvenance({ claims: pwdClaims, recoverySentAt: freshSentIso }) === false,
      'hasVerifiedRecoveryProvenance accepts GoTrue OTP-AMR with fresh prior recovery_sent_at and rejects missing/stale/post-session recovery_sent_at and password-AMR tokens'
    );

    const serverEffects = {
      updatedViaRecoveryJwt: false,
      revokedGlobally: false,
      recordedRecoveryRow: false,
    };
    const recoveryService = new AccountActivityService({
      isServiceRoleConfigured: () => true,
      verifyToken: async (tok) => {
        if (tok === goTrueOtpRecoveryJwt) {
          return {
            userId: 'usr-recovery-01',
            email: 'analyst@kryptrion.io',
            accountStatus: 'approved',
            role: 'soc_analyst',
            recoverySentAt: freshSentIso,
            claims: goTrueClaims,
          };
        }
        return null;
      },
      reauthWithPassword: async () => ({ error: 'not used', status: 400 }),
      updatePasswordById: async () => {
        throw new Error('Admin updatePasswordById must never be called for password recovery');
      },
      updatePasswordWithRecoveryJwt: async (tok, expectedUserId) => {
        if (tok === goTrueOtpRecoveryJwt && expectedUserId === 'usr-recovery-01') {
          serverEffects.updatedViaRecoveryJwt = true;
          return { success: true };
        }
        return { success: false, status: 401, error: 'Invalid recovery token' };
      },
      signOutJwt: async (_tok, scope) => {
        if (scope === 'global') serverEffects.revokedGlobally = true;
        return { success: true };
      },
      insertActivityRow: async (row) => {
        if (row.eventType === 'password_recovery_completed' && row.eventStatus === 'success') {
          serverEffects.recordedRecoveryRow = true;
        }
        return { inserted: true };
      },
    });

    const invalidTokenRes = await recoveryService.executeVerifiedPasswordRecovery(
      'malformed.invalid.token',
      { newPassword: 'NewStrongPassword!99', confirmNewPassword: 'NewStrongPassword!99' }
    );
    const successRecoveryRes = await recoveryService.executeVerifiedPasswordRecovery(
      goTrueOtpRecoveryJwt,
      { newPassword: 'NewStrongPassword!99', confirmNewPassword: 'NewStrongPassword!99' }
    );

    check(
      invalidTokenRes.ok === false &&
        invalidTokenRes.status === 401 &&
        successRecoveryRes.ok === true &&
        successRecoveryRes.status === 200 &&
        successRecoveryRes.accountStatus === 'approved' &&
        serverEffects.updatedViaRecoveryJwt === true &&
        serverEffects.revokedGlobally === true &&
        serverEffects.recordedRecoveryRow === true,
      'End-to-end server password recovery rejects invalid tokens (401) and completes password update with real GoTrue OTP-AMR recovery JWT, global sign-out, and audit logging'
    );
  }

  // 7.8 Single-execution & clean redirectTo source invariants
  const recoveryAuthContextCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/context/AuthContext.tsx'),
    'utf8'
  );
  const recoverySupabaseClientCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/lib/supabaseClient.ts'),
    'utf8'
  );
  check(
    resetPageCode.includes('if (verifiedCallbackRef.current) return;') &&
      resetPageCode.includes('isVerifiedRecoverySession(') &&
      recoveryAuthContextCode.includes('getPasswordResetRedirectUrl()') &&
      typeof getPasswordResetRedirectUrl === 'function' &&
      recoverySupabaseClientCode.includes('!initialAuthCallbackSnapshot?.hasAuthError') &&
      appCode.includes('cancelPasswordRecovery'),
    'Source invariants confirm single-execution recovery callback guard, clean /reset-password redirectTo, error-safe boot hash normalization, and navigation recovery cleanup'
  );

  console.log(`\n======================================================`);
  console.log(`ACCOUNT SECURITY & CHANGE PASSWORD: ${passed} passed, ${failed} failed`);
  console.log(`======================================================`);

  if (failed > 0) {
    process.exit(1);
  }
}

runAccountSecurityTests().catch((err) => {
  console.error('Account security test execution failed:', err);
  process.exit(1);
});
