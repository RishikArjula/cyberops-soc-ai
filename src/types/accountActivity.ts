/**
 * KRYPTRION — Dedicated Personal Account Activity Types & Sanitization Helpers
 */

export type AccountActivityEventType =
  | 'account_registered'
  | 'account_approved'
  | 'account_rejected'
  | 'account_suspended'
  | 'account_reactivated'
  | 'account_deleted'
  | 'role_changed'
  | 'profile_updated'
  | 'avatar_uploaded'
  | 'avatar_replaced'
  | 'avatar_removed'
  | 'password_changed'
  | 'password_recovery_completed'
  | 'login_succeeded'
  | 'logout_succeeded'
  | 'other_sessions_revoked'
  | 'all_sessions_signed_out';

export type AccountActivityCategory =
  | 'account_lifecycle'
  | 'profile'
  | 'security'
  | 'session';

export type AccountActivityStatus = 'success' | 'failure';

export interface AccountActivityEntry {
  id: string;
  userId: string;
  eventType: AccountActivityEventType;
  eventCategory: AccountActivityCategory;
  eventDescription: string;
  eventStatus: AccountActivityStatus;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface AccountActivityPageResult {
  items: AccountActivityEntry[];
  totalCount: number;
  page: number;
  pageSize: number;
  hasMore: boolean;
  sourceMode: 'live_supabase' | 'offline_demo';
}

export const ACCOUNT_ACTIVITY_CATEGORY_LABELS: Record<AccountActivityCategory, string> = {
  account_lifecycle: 'Account Lifecycle',
  profile: 'Profile & Photo',
  security: 'Account Security',
  session: 'Sessions',
};

const SENSITIVE_METADATA_KEYS = new Set([
  'password',
  'currentpassword',
  'current_password',
  'newpassword',
  'new_password',
  'passwordhash',
  'encrypted_password',
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token',
  'token',
  'recoveryurl',
  'recovery_url',
  'actionlink',
  'action_link',
  'signedurl',
  'signed_url',
  'secret',
  'servicerolekey',
  'service_role_key',
  'avatarurl',
  'avatar_url',
  'avatarpath',
  'avatar_path',
]);

/**
 * Strips any potentially sensitive keys and normalizes metadata into a safe JSON object.
 */
export function sanitizeActivityMetadata(raw: unknown): Record<string, unknown> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }

  const sanitized: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (SENSITIVE_METADATA_KEYS.has(key.toLowerCase())) {
      continue;
    }
    if (
      typeof value === 'string' &&
      (value.includes('eyJ') || value.includes('token=') || value.includes('://'))
    ) {
      continue;
    }
    if (value !== undefined) {
      sanitized[key] = value;
    }
  }
  return sanitized;
}
