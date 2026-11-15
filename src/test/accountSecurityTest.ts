import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert';
import {
  DEMO_PERSONAS,
  MIN_PASSWORD_LENGTH,
  validatePasswordStrength,
  validateChangePasswordInput,
} from '../types/auth';
import {
  executePasswordChange,
  sanitizePasswordChangeError,
  PasswordChangeAuthClient,
} from '../context/AuthContext';
import {
  getStorageMode,
  setStorageMode,
  STORAGE_MODE_KEY,
  AUTH_STORAGE_KEY,
} from '../lib/supabaseClient';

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

  check(MIN_PASSWORD_LENGTH === 12, 'Minimum password length policy is strictly 12 characters');

  const shortPass = validatePasswordStrength('Abc123!xyz'); // 10 chars
  check(
    !shortPass.valid &&
      shortPass.unmetRequirements.some((r) => r.includes('12 characters')),
    'Rejects password shorter than 12 characters'
  );

  const exact12Valid = validatePasswordStrength('Abcd1234!xyz'); // 12 chars
  check(
    exact12Valid.valid &&
      exact12Valid.unmetRequirements.length === 0 &&
      (exact12Valid.strength === 'good' || exact12Valid.strength === 'strong'),
    'Accepts exact 12-character password satisfying all complexity rules'
  );

  const strong16Valid = validatePasswordStrength('Kryptrion!2026Sec'); // 17 chars
  check(
    strong16Valid.valid && strong16Valid.strength === 'strong' && strong16Valid.score === 5,
    'Evaluates 16+ char fully compliant password as "strong" with score 5'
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
      userProfileCode.includes('autoComplete="new-password"'),
    'UserProfilePage renders Account Security form with proper autocomplete attributes'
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
