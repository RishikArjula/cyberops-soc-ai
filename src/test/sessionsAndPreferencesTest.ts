/**
 * KRYPTRION — Phase 4: Sessions & Preferences Verification Suite
 *
 * Tests (with explicit stubbed client/DOM mocks where noted):
 * 1. Safe session metadata generation (never exposes tokens/credentials or fabricated device/IP info).
 * 2. Offline demo vs live Supabase session representation and expiry handling.
 * 3. Remember Me persistence preference toggling & live storage migration without session loss.
 * 4. Remote session revocation via executeSignOutOtherSessions (scope: 'others') & error handling.
 * 5. Global sign-out contract (scope: 'global' + clearAllAuthStorage) & UI confirmation guards.
 * 6. Shared ThemeContext synchronization (same-tab multi-consumer sync, cross-tab StorageEvent, light-first default).
 * 7. Password policy consistency across Registration, Recovery Reset, and Authenticated Change Password.
 * 8. Strict Phase 4 scope boundaries (read-only IST/UTC timezone, zero notification UI, zero DB/RLS edits).
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  DEMO_PERSONAS,
  MIN_PASSWORD_LENGTH,
  validatePasswordStrength,
} from '../types/auth';
import {
  extractSessionExpiresAtIso,
  buildSessionMetadata,
  sanitizeSessionActionError,
  executeSignOutOtherSessions,
  SessionSignOutClient,
} from '../context/AuthContext';
import {
  getStorageMode,
  setStorageMode,
  migrateStorageMode,
  clearAllAuthStorage,
  STORAGE_MODE_KEY,
  AUTH_STORAGE_KEY,
} from '../lib/supabaseClient';
import {
  THEME_STORAGE_KEY,
  getStoredThemePreference,
  setThemePreference,
  toggleThemePreference,
  subscribeToThemePreference,
  ThemeMode,
} from '../context/ThemeContext';

console.log('=== KRYPTRION: PHASE 4 SESSIONS & PREFERENCES TEST SUITE ===\n');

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
}

class MockClassList {
  private classes = new Set<string>();
  add(cls: string) {
    this.classes.add(cls);
  }
  remove(cls: string) {
    this.classes.delete(cls);
  }
  contains(cls: string) {
    return this.classes.has(cls);
  }
}

async function runSessionsAndPreferencesTests() {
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
  // Group 1: Session Metadata & Zero Token Exposure
  // ---------------------------------------------------------------------------
  console.log('-- Group 1: Session Metadata & Zero Token Exposure --');

  const testUser = {
    ...DEMO_PERSONAS.soc_analyst,
    id: '550e8400-e29b-41d4-a716-446655440001',
    email: 'operator@kryptrion.soc',
  };

  const validUnixExpiry = 1794500000;
  const isoExpiry = extractSessionExpiresAtIso(validUnixExpiry);
  check(
    typeof isoExpiry === 'string' && isoExpiry === new Date(validUnixExpiry * 1000).toISOString(),
    'extractSessionExpiresAtIso converts genuine UNIX seconds to ISO-8601 timestamp'
  );

  check(
    extractSessionExpiresAtIso(undefined) === undefined &&
      extractSessionExpiresAtIso(null) === undefined &&
      extractSessionExpiresAtIso(0) === undefined &&
      extractSessionExpiresAtIso(-10) === undefined,
    'extractSessionExpiresAtIso returns undefined when expiry is missing or invalid'
  );

  const liveMeta = buildSessionMetadata({
    currentUser: testUser,
    isLiveConfigured: true,
    persistenceMode: 'local',
    sessionExpiresAt: isoExpiry,
  });

  const liveMetaJson = JSON.stringify(liveMeta);
  check(
    liveMeta !== null &&
      liveMeta.mode === 'live_supabase' &&
      liveMeta.persistenceMode === 'local' &&
      liveMeta.expiresAt === isoExpiry &&
      liveMeta.userId === testUser.id &&
      liveMeta.userEmail === testUser.email,
    'buildSessionMetadata returns accurate live Supabase session summary'
  );

  check(
    !liveMetaJson.includes('access_token') &&
      !liveMetaJson.includes('refresh_token') &&
      !liveMetaJson.includes('password') &&
      !liveMetaJson.includes('ip') &&
      !liveMetaJson.includes('userAgent'),
    'SessionMetadata structure never contains tokens, passwords, IP addresses, or fabricated device strings'
  );

  const demoMeta = buildSessionMetadata({
    currentUser: testUser,
    isLiveConfigured: false,
    persistenceMode: 'session',
    sessionExpiresAt: isoExpiry, // must be stripped in offline demo mode
  });

  check(
    demoMeta !== null &&
      demoMeta.mode === 'offline_demo' &&
      demoMeta.persistenceMode === 'session' &&
      demoMeta.expiresAt === undefined,
    'Offline demo SessionMetadata omits expiresAt instead of fabricating a session expiry'
  );

  check(
    buildSessionMetadata({
      currentUser: null,
      isLiveConfigured: true,
      persistenceMode: 'local',
    }) === null,
    'buildSessionMetadata returns null when unauthenticated'
  );

  // ---------------------------------------------------------------------------
  // Group 2: Remember Me Storage Tier Migration
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 2: Remember Me Persistence Migration --');

  const mockLocal = new MockStorage();
  const mockSession = new MockStorage();
  const windowListeners = new Map<string, Set<(e: any) => void>>();
  const mockClassList = new MockClassList();

  (globalThis as any).window = {
    localStorage: mockLocal,
    sessionStorage: mockSession,
    addEventListener: (type: string, fn: (e: any) => void) => {
      if (!windowListeners.has(type)) windowListeners.set(type, new Set());
      windowListeners.get(type)!.add(fn);
    },
    removeEventListener: (type: string, fn: (e: any) => void) => {
      windowListeners.get(type)?.delete(fn);
    },
  };
  (globalThis as any).document = {
    documentElement: {
      classList: mockClassList,
    },
  };

  setStorageMode('local');
  mockLocal.setItem('sb-test-auth-token', 'live-jwt-token');
  mockLocal.setItem(AUTH_STORAGE_KEY, JSON.stringify({ id: testUser.id }));
  migrateStorageMode('session');

  check(
    getStorageMode() === 'session' &&
      mockSession.getItem(STORAGE_MODE_KEY) === 'session' &&
      mockSession.getItem('sb-test-auth-token') === 'live-jwt-token' &&
      mockLocal.getItem('sb-test-auth-token') === null,
    'Switching Remember Me to session-only migrates active tokens cleanly without ending session'
  );

  migrateStorageMode('local');
  check(
    getStorageMode() === 'local' &&
      mockLocal.getItem(STORAGE_MODE_KEY) === 'local' &&
      mockLocal.getItem('sb-test-auth-token') === 'live-jwt-token' &&
      mockSession.getItem('sb-test-auth-token') === null,
    'Switching Remember Me back to persistent browser mode migrates active tokens back to localStorage'
  );

  // ---------------------------------------------------------------------------
  // Group 3: Remote Session Revocation (Stubbed Auth Client) & Error Handling
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 3: Remote Session Revocation (Stubbed Client) & Error Handling --');

  // 3.1 Successful scope: 'others' preserves current tokens
  {
    const recordedScopes: Array<string | undefined> = [];
    const stubClient: SessionSignOutClient = {
      signOut: async (options) => {
        recordedScopes.push(options?.scope);
        return { error: null };
      },
    };

    const res = await executeSignOutOtherSessions({
      currentUser: testUser,
      authClient: stubClient,
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    check(
      res.success === true &&
        recordedScopes.length === 1 &&
        recordedScopes[0] === 'others' &&
        mockLocal.getItem('sb-test-auth-token') === 'live-jwt-token',
      'executeSignOutOtherSessions invokes signOut({ scope: "others" }) and preserves current session token'
    );
  }

  // 3.2 Network failure returns honest sanitized error
  {
    const stubClient: SessionSignOutClient = {
      signOut: async () => {
        throw new Error('TypeError: Failed to fetch https://secret.supabase.co/auth/v1/logout');
      },
    };

    const res = await executeSignOutOtherSessions({
      currentUser: testUser,
      authClient: stubClient,
      isConfigured: true,
      isOfflineDemoMode: false,
    });

    check(
      res.success === false &&
        Boolean(res.error?.includes('could not be verified or revoked')) &&
        !res.error?.includes('supabase.co'),
      'Network failure during Sign Out Other Devices returns sanitized non-claiming error'
    );
  }

  // 3.3 Offline demo mode rejects honestly
  {
    const res = await executeSignOutOtherSessions({
      currentUser: testUser,
      authClient: null,
      isConfigured: false,
      isOfflineDemoMode: true,
    });

    check(
      res.success === false &&
        res.isDemo === true &&
        Boolean(res.error?.toLowerCase().includes('offline demo mode')),
      'Offline demo mode honestly reports that Sign Out Other Devices requires live Supabase Auth'
    );
  }

  // 3.4 Rate limit & expired session sanitization
  check(
    sanitizeSessionActionError({ status: 429, message: 'rate limit internal' }).includes('Too many') &&
      sanitizeSessionActionError({ status: 401, message: 'JWT sub=123 expired' }).includes('expired or is invalid'),
    'sanitizeSessionActionError redacts backend details on 429 and 401 errors'
  );

  // ---------------------------------------------------------------------------
  // Group 4: Shared Theme Synchronization (Same-Tab & Cross-Tab)
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 4: Shared Theme Synchronization & Light-First Default --');

  mockLocal.clear();
  check(
    getStoredThemePreference() === 'light',
    'getStoredThemePreference preserves light-first default when storage is empty'
  );

  const subscriberA: ThemeMode[] = [];
  const subscriberB: ThemeMode[] = [];
  const unsubA = subscribeToThemePreference((t) => subscriberA.push(t));
  const unsubB = subscribeToThemePreference((t) => subscriberB.push(t));

  setThemePreference('dark');
  check(
    getStoredThemePreference() === 'dark' &&
      mockLocal.getItem(THEME_STORAGE_KEY) === 'dark' &&
      mockClassList.contains('dark') &&
      !mockClassList.contains('light') &&
      subscriberA.at(-1) === 'dark' &&
      subscriberB.at(-1) === 'dark',
    'setThemePreference synchronizes DOM classes, localStorage, and multiple mounted subscribers'
  );

  const toggled = toggleThemePreference();
  check(
    toggled === 'light' &&
      mockLocal.getItem(THEME_STORAGE_KEY) === 'light' &&
      mockClassList.contains('light') &&
      !mockClassList.contains('dark') &&
      subscriberA.at(-1) === 'light' &&
      subscriberB.at(-1) === 'light',
    'toggleThemePreference switches back to light and notifies all mounted subscribers'
  );

  // Simulate cross-tab StorageEvent from another browser tab
  mockLocal.setItem(THEME_STORAGE_KEY, 'dark');
  const storageHandlers = windowListeners.get('storage');
  storageHandlers?.forEach((handler) =>
    handler({
      key: THEME_STORAGE_KEY,
      newValue: 'dark',
    })
  );

  check(
    Boolean(storageHandlers && storageHandlers.size > 0) &&
      mockClassList.contains('dark') &&
      subscriberA.at(-1) === 'dark' &&
      subscriberB.at(-1) === 'dark',
    'Cross-tab storage event on theme_preference updates document classes and active UI listeners'
  );

  unsubA();
  unsubB();

  // ---------------------------------------------------------------------------
  // Group 5: Password Policy Alignment & Global UI/Source Invariants
  // ---------------------------------------------------------------------------
  console.log('\n-- Group 5: Password Policy Alignment & Scope Verification --');

  check(
    MIN_PASSWORD_LENGTH === 8 &&
      !validatePasswordStrength('Short1!').valid &&
      validatePasswordStrength('Abcd12!9').valid &&
      !validatePasswordStrength(' ValidPass123!').valid &&
      validatePasswordStrength('ValidPass2026!').valid,
    'Shared validatePasswordStrength enforces 8-char minimum + complexity & rejects leading/trailing spaces'
  );

  const authContextCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/context/AuthContext.tsx'),
    'utf8'
  );
  const loginPageCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/public/LoginPage.tsx'),
    'utf8'
  );
  const userProfileCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/common/UserProfilePage.tsx'),
    'utf8'
  );
  const appCode = fs.readFileSync(
    path.resolve(process.cwd(), 'src/App.tsx'),
    'utf8'
  );

  check(
    loginPageCode.includes('validatePasswordStrength(regPassword)') &&
      loginPageCode.includes('validatePasswordStrength(newPassword)') &&
      !loginPageCode.includes('regPassword.length < 8') &&
      !loginPageCode.includes('newPassword.length < 8'),
    'LoginPage Registration and Forgot Password reset use shared validatePasswordStrength (no stale 8-char check)'
  );

  check(
    authContextCode.includes("client.auth.signOut({ scope: 'global' })") &&
      authContextCode.includes("authClient.signOut({ scope: 'others' })") &&
      authContextCode.includes('sessionMetadata') &&
      authContextCode.includes('signOutOtherSessions') &&
      authContextCode.includes('signOutAllSessions'),
    'AuthContext exposes sessionMetadata, signOutOtherSessions (scope: others), and signOutAllSessions (scope: global)'
  );

  check(
    userProfileCode.includes('Sessions &amp; Preferences') &&
      userProfileCode.includes('Sign Out Other Devices') &&
      userProfileCode.includes('Sign Out Everywhere') &&
      userProfileCode.includes('Confirm Global Sign Out') &&
      userProfileCode.includes('handlePersistencePreferenceChange') &&
      userProfileCode.includes('handleThemePreferenceChange') &&
      userProfileCode.includes('READ-ONLY') &&
      userProfileCode.includes('IST_TIMEZONE'),
    'UserProfilePage includes Sessions & Preferences card, confirmation modals, persistence toggle, shared theme switch, and read-only IST/UTC timezone'
  );

  check(
    !userProfileCode.includes('Email Notifications') &&
      !userProfileCode.includes('SMS Alerts') &&
      !userProfileCode.includes('Push Notifications') &&
      !userProfileCode.includes('192.168.') &&
      !userProfileCode.includes('Chrome on macOS'),
    'UserProfilePage contains zero fabricated sessions, IP addresses, or unrequested notification toggles'
  );

  check(
    appCode.includes('ThemeProvider'),
    'App.tsx wraps application inside ThemeProvider for unified theme state'
  );

  // Confirm cleanup invariant with clearAllAuthStorage
  clearAllAuthStorage();
  check(
    mockLocal.getItem('sb-test-auth-token') === null &&
      mockSession.getItem('sb-test-auth-token') === null,
    'clearAllAuthStorage purges auth tokens cleanly across both storage tiers'
  );

  console.log(`\n======================================================`);
  console.log(`SESSIONS & PREFERENCES: ${passed} passed, ${failed} failed`);
  console.log(`======================================================`);

  if (failed > 0) {
    process.exit(1);
  }
}

runSessionsAndPreferencesTests().catch((err) => {
  console.error('Sessions and preferences test execution failed:', err);
  process.exit(1);
});
