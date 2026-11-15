/**
 * KRYPTRION — Personal Account Activity Repository
 *
 * Strictly queries the dedicated `public.account_activity` table for the
 * currently authenticated operator's OWN records (`user_id = currentUser.id`).
 *
 * Security Invariants:
 * 1. Never queries operational SOC `audit_logs`, `alerts`, `alert_notes`, or `incident_tasks`.
 * 2. Always scopes reads to `user.id` regardless of role (including `super_admin`).
 * 3. Defense-in-depth check rejects any cross-user row returned by an anomalous backend.
 * 4. Sanitizes all metadata before returning rows to UI state.
 * 5. Propagates real errors honestly rather than swallowing failures into empty arrays.
 */

import { SupabaseClient } from '@supabase/supabase-js';
import { isSupabaseConfigured, supabase } from '../lib/supabaseClient';
import { UserProfile } from '../types/auth';
import {
  AccountActivityCategory,
  AccountActivityEntry,
  AccountActivityPageResult,
  sanitizeActivityMetadata,
} from '../types/accountActivity';

export const DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE = 5;
export const MAX_ACCOUNT_ACTIVITY_PAGE_SIZE = 50;

export interface FetchAccountActivityParams {
  user: UserProfile | null;
  page?: number;
  pageSize?: number;
  category?: AccountActivityCategory | 'all';
  client?: SupabaseClient | null;
  isConfigured?: boolean;
  isProd?: boolean;
}

export interface AccountActivityRowRecord {
  id: string;
  user_id: string;
  event_type: AccountActivityEntry['eventType'];
  event_category: AccountActivityEntry['eventCategory'];
  event_description: string;
  event_status: AccountActivityEntry['eventStatus'];
  metadata?: unknown;
  created_at: string;
}

export function mapAccountActivityRow(
  row: AccountActivityRowRecord,
  expectedUserId: string
): AccountActivityEntry {
  if (!row || row.user_id !== expectedUserId) {
    throw new Error(
      'Account activity security boundary violation: cross-user record rejected.'
    );
  }

  return {
    id: String(row.id),
    userId: String(row.user_id),
    eventType: row.event_type,
    eventCategory: row.event_category,
    eventDescription: String(row.event_description || ''),
    eventStatus: row.event_status === 'failure' ? 'failure' : 'success',
    metadata: sanitizeActivityMetadata(row.metadata),
    createdAt: String(row.created_at),
  };
}

function sanitizeActivityQueryError(error: unknown): string {
  const msg =
    typeof error === 'object' && error !== null && 'message' in error
      ? String((error as { message?: unknown }).message ?? '')
      : String(error ?? '');
  const lower = msg.toLowerCase();

  if (lower.includes('jwt') || lower.includes('not authenticated') || lower.includes('permission denied')) {
    return 'Your authentication session could not be verified to read account activity. Please refresh or sign in again.';
  }
  if (lower.includes('relation') && lower.includes('does not exist')) {
    return 'Account activity history table is not provisioned in the connected database yet.';
  }
  if (lower.includes('network') || lower.includes('failed to fetch') || lower.includes('timeout')) {
    return 'Unable to reach the database to load account activity. Please try again.';
  }
  return 'Unable to load account activity history right now. Please try again.';
}

export async function fetchAccountActivityPage(
  params: FetchAccountActivityParams
): Promise<AccountActivityPageResult> {
  const {
    user,
    page = 1,
    pageSize = DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE,
    category = 'all',
    client = supabase,
    isConfigured = isSupabaseConfigured(),
    isProd = Boolean(typeof import.meta !== 'undefined' && import.meta.env?.PROD),
  } = params;

  if (!user || !user.id) {
    throw new Error('Authenticated operator identity is required to view account activity.');
  }

  const safePage = Number.isFinite(page) && page >= 1 ? Math.floor(page) : 1;
  const safePageSize =
    Number.isFinite(pageSize) && pageSize >= 1
      ? Math.min(Math.floor(pageSize), MAX_ACCOUNT_ACTIVITY_PAGE_SIZE)
      : DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE;

  if (!isConfigured || !client) {
    if (isProd) {
      throw new Error(
        'Account activity service is unavailable because Supabase configuration is missing.'
      );
    }
    return {
      items: [],
      totalCount: 0,
      page: safePage,
      pageSize: safePageSize,
      hasMore: false,
      sourceMode: 'offline_demo',
    };
  }

  const from = (safePage - 1) * safePageSize;
  const to = from + safePageSize - 1;

  let query = client
    .from('account_activity')
    .select(
      'id, user_id, event_type, event_category, event_description, event_status, metadata, created_at',
      { count: 'exact' }
    )
    .eq('user_id', user.id);

  if (category && category !== 'all') {
    query = query.eq('event_category', category);
  }

  const { data, error, count } = await query
    .order('created_at', { ascending: false })
    .order('id', { ascending: false })
    .range(from, to);

  if (error) {
    throw new Error(sanitizeActivityQueryError(error));
  }

  const rows = Array.isArray(data) ? (data as AccountActivityRowRecord[]) : [];
  const items = rows.map((row) => mapAccountActivityRow(row, user.id));
  const totalCount = typeof count === 'number' && Number.isFinite(count) ? count : items.length;
  const hasMore = from + items.length < totalCount;

  return {
    items,
    totalCount,
    page: safePage,
    pageSize: safePageSize,
    hasMore,
    sourceMode: 'live_supabase',
  };
}
