/**
 * Authentication and authorization types for the SOC platform.
 * Defines operational roles, platform administration role, granular capabilities, and test personas.
 */

export type UserRole = 'soc_analyst' | 'security_engineer' | 'it_operations' | 'super_admin';

export type AccountStatus = 'pending' | 'approved' | 'disabled' | 'rejected';

export interface UserProfile {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  callsign: string;
  avatarUrl?: string;
  avatarPath?: string;
  title: string;
  accountStatus?: AccountStatus;
  approvedBy?: string;
  approvedAt?: string;
  createdAt?: string;
  lastAuditId?: string;
  platformUserId?: string | null;
  lastLoginAt?: string | null;
}

export type RoleUserIdPrefix = 'SOC' | 'SE' | 'IT' | 'SA';

/**
 * Authoritative prefix mapping for database-assigned role-based platform user IDs.
 * Independent PostgreSQL sequences generate SOC001+, SE001+, IT001+, and SA001+.
 */
export const ROLE_USER_ID_PREFIX: Record<UserRole, RoleUserIdPrefix> = {
  soc_analyst: 'SOC',
  security_engineer: 'SE',
  it_operations: 'IT',
  super_admin: 'SA',
};

/**
 * Matches valid database-generated role-based platform user IDs (e.g. SOC001, SE001, IT001, SA001, SOC1000).
 */
export const PLATFORM_USER_ID_REGEX = /^(SA|SOC|IT|SE)[0-9]{3,}$/;

export function isValidPlatformUserId(value: unknown): value is string {
  return typeof value === 'string' && PLATFORM_USER_ID_REGEX.test(value.trim());
}

/**
 * Formats a user's database-assigned role-based ID for display without ever fabricating an ID.
 */
export function formatDisplayPlatformUserId(
  platformUserId?: string | null,
  accountStatus?: AccountStatus
): string {
  if (isValidPlatformUserId(platformUserId)) {
    return platformUserId.trim();
  }
  if (accountStatus === 'pending') {
    return 'Pending Approval';
  }
  return 'Unassigned';
}

export interface UpdateProfileInput {
  name: string;
  callsign: string;
  title: string;
}

export interface UpdateProfileResult {
  success: boolean;
  error?: string;
  profile?: UserProfile;
}

export interface AvatarUploadResult {
  success: boolean;
  error?: string;
  avatarUrl?: string;
  avatarPath?: string;
  isDemo?: boolean;
}

export interface AvatarRemoveResult {
  success: boolean;
  error?: string;
  warning?: string;
}

export interface ChangePasswordInput {
  currentPassword: string;
  newPassword: string;
  confirmNewPassword: string;
}

export interface ChangePasswordResult {
  success: boolean;
  error?: string;
  isDemo?: boolean;
}

export interface SessionMetadata {
  mode: 'live_supabase' | 'offline_demo';
  persistenceMode: 'local' | 'session';
  expiresAt?: string;
  userId: string;
  userEmail: string;
}

export interface SessionActionResult {
  success: boolean;
  error?: string;
  isDemo?: boolean;
}

export type PasswordStrengthLevel = 'weak' | 'fair' | 'good' | 'strong';

export interface PasswordRequirementCheck {
  id:
    | 'min_length'
    | 'uppercase'
    | 'lowercase'
    | 'number'
    | 'special'
    | 'no_edge_whitespace'
    | 'different_from_current';
  label: string;
  met: boolean;
}

export interface PasswordValidationResult {
  valid: boolean;
  error?: string;
  strength: PasswordStrengthLevel;
  score: number;
  unmetRequirements: string[];
  requirements: PasswordRequirementCheck[];
}

export const MIN_PASSWORD_LENGTH = 8;

/**
 * Validates new password complexity against KRYPTRION account security policy:
 * - Minimum 8 characters
 * - At least one uppercase letter (A-Z)
 * - At least one lowercase letter (a-z)
 * - At least one number (0-9)
 * - At least one special character
 * - No leading or trailing whitespace
 * - Must differ from currentPassword (when provided)
 */
export function validatePasswordStrength(
  password: string,
  currentPassword?: string
): PasswordValidationResult {
  const safePassword = typeof password === 'string' ? password : '';
  const hasMinLength = safePassword.length >= MIN_PASSWORD_LENGTH;
  const hasUppercase = /[A-Z]/.test(safePassword);
  const hasLowercase = /[a-z]/.test(safePassword);
  const hasNumber = /[0-9]/.test(safePassword);
  const hasSpecial = /[^A-Za-z0-9\s]/.test(safePassword);
  const hasNoEdgeWhitespace =
    safePassword.length > 0 && safePassword === safePassword.trim();

  const requirements: PasswordRequirementCheck[] = [
    {
      id: 'min_length',
      label: `At least ${MIN_PASSWORD_LENGTH} characters`,
      met: hasMinLength,
    },
    {
      id: 'uppercase',
      label: 'At least one uppercase letter (A–Z)',
      met: hasUppercase,
    },
    {
      id: 'lowercase',
      label: 'At least one lowercase letter (a–z)',
      met: hasLowercase,
    },
    {
      id: 'number',
      label: 'At least one number (0–9)',
      met: hasNumber,
    },
    {
      id: 'special',
      label: 'At least one special character (e.g. !@#$%^&*)',
      met: hasSpecial,
    },
    {
      id: 'no_edge_whitespace',
      label: 'No leading or trailing whitespace',
      met: hasNoEdgeWhitespace,
    },
  ];

  const hasCurrent = typeof currentPassword === 'string' && currentPassword.length > 0;
  const differsFromCurrent = hasCurrent
    ? safePassword.length > 0 && safePassword !== currentPassword
    : true;

  if (hasCurrent) {
    requirements.push({
      id: 'different_from_current',
      label: 'Must differ from current password',
      met: differsFromCurrent,
    });
  }

  const coreCount = [
    hasMinLength,
    hasUppercase,
    hasLowercase,
    hasNumber,
    hasSpecial,
  ].filter(Boolean).length;

  const score = safePassword.length === 0 ? 0 : coreCount;

  let strength: PasswordStrengthLevel = 'weak';
  if (safePassword.length > 0 && coreCount >= 3) {
    if (coreCount === 5 && hasNoEdgeWhitespace) {
      strength = safePassword.length >= 16 ? 'strong' : 'good';
    } else {
      strength = 'fair';
    }
  }

  const unmetRequirements = requirements
    .filter((req) => !req.met)
    .map((req) => req.label);

  const valid = requirements.every((req) => req.met);

  let error: string | undefined;
  if (!valid) {
    if (!safePassword) {
      error = 'New password is required.';
    } else if (!hasNoEdgeWhitespace) {
      error = 'New password must not contain leading or trailing whitespace.';
    } else if (hasCurrent && !differsFromCurrent) {
      error = 'New password must differ from your current password.';
    } else {
      error = `Password does not meet security requirements: ${unmetRequirements.join(', ')}.`;
    }
  }

  return {
    valid,
    error,
    strength,
    score,
    unmetRequirements,
    requirements,
  };
}

/**
 * Validates Reset Password / Registration password + confirmation inputs.
 */
export function validateResetPasswordInput(input: {
  newPassword: string;
  confirmNewPassword: string;
}): {
  valid: boolean;
  error?: string;
  passwordValidation: PasswordValidationResult;
} {
  const newPassword = typeof input.newPassword === 'string' ? input.newPassword : '';
  const confirmNewPassword =
    typeof input.confirmNewPassword === 'string' ? input.confirmNewPassword : '';

  const passwordValidation = validatePasswordStrength(newPassword);

  if (!passwordValidation.valid) {
    return {
      valid: false,
      error: passwordValidation.error || 'Password does not meet security requirements.',
      passwordValidation,
    };
  }

  if (newPassword !== confirmNewPassword) {
    return {
      valid: false,
      error: 'Passwords do not match. Please re-enter your confirmation password.',
      passwordValidation,
    };
  }

  return {
    valid: true,
    passwordValidation,
  };
}

/**
 * Validates the complete authenticated Change Password form input.
 */
export function validateChangePasswordInput(input: ChangePasswordInput): {
  valid: boolean;
  error?: string;
  passwordValidation: PasswordValidationResult;
} {
  const currentPassword = typeof input.currentPassword === 'string' ? input.currentPassword : '';
  const newPassword = typeof input.newPassword === 'string' ? input.newPassword : '';
  const confirmNewPassword =
    typeof input.confirmNewPassword === 'string' ? input.confirmNewPassword : '';

  const passwordValidation = validatePasswordStrength(newPassword, currentPassword);

  if (!currentPassword) {
    return {
      valid: false,
      error: 'Current password is required.',
      passwordValidation,
    };
  }

  if (!passwordValidation.valid) {
    return {
      valid: false,
      error: passwordValidation.error || 'New password does not meet security requirements.',
      passwordValidation,
    };
  }

  if (newPassword !== confirmNewPassword) {
    return {
      valid: false,
      error: 'New password and confirmation password do not match.',
      passwordValidation,
    };
  }

  return {
    valid: true,
    passwordValidation,
  };
}

/**
 * Validates operator profile input:
 * - name: 2-60 characters
 * - callsign: 2-12 uppercase alphanumeric characters, hyphens or underscores
 * - title: 2-60 characters
 */
export function validateProfileInput(input: UpdateProfileInput): {
  valid: boolean;
  error?: string;
  sanitized?: UpdateProfileInput;
} {
  const name = (input.name || '').trim();
  const callsign = (input.callsign || '').trim().toUpperCase();
  const title = (input.title || '').trim();

  if (!name || name.length < 2 || name.length > 60) {
    return { valid: false, error: 'Full name must be between 2 and 60 characters.' };
  }

  const callsignRegex = /^[A-Z0-9_-]{2,12}$/;
  if (!callsign || !callsignRegex.test(callsign)) {
    return {
      valid: false,
      error: 'Callsign must be 2–12 uppercase alphanumeric characters, hyphens, or underscores (e.g. SPECTER-1, SENTINEL_4).',
    };
  }

  if (!title || title.length < 2 || title.length > 60) {
    return { valid: false, error: 'Professional title must be between 2 and 60 characters.' };
  }

  return {
    valid: true,
    sanitized: { name, callsign, title },
  };
}

/**
 * Returns effective job title for presentation:
 * If an approved account still has the placeholder 'Pending Operator',
 * dynamically returns the corresponding role label from ROLE_METADATA.
 * Preserves all genuine custom titles.
 */
export function getEffectiveTitle(profile: {
  title?: string;
  role?: UserRole;
  accountStatus?: AccountStatus;
}): string {
  if (
    profile.accountStatus === 'approved' &&
    profile.title === 'Pending Operator' &&
    profile.role &&
    ROLE_METADATA[profile.role]
  ) {
    return ROLE_METADATA[profile.role].label;
  }
  return profile.title || 'Security Operator';
}

export type Permission =
  | 'alert:read'
  | 'alert:triage'
  | 'alert:escalate'
  | 'alert:add_note'
  | 'alert:read_scoped_only'
  | 'notes:read_private'
  | 'mitre:read'
  | 'mitre:analyze_coverage'
  | 'incident:read'
  | 'incident:update'
  | 'action:propose'
  | 'action:authorize_simulated'
  | 'audit:read'
  | 'audit:export'
  | 'platform:admin'
  | 'platform:health_read'
  | 'recommendation:create'
  | 'recommendation:read'
  | 'recommendation:review'
  | 'recommendation:update'
  | 'recommendation:validate';

export const ROLE_PERMISSIONS: Record<UserRole, Permission[]> = {
  soc_analyst: [
    'alert:read',
    'alert:triage',
    'alert:escalate',
    'alert:add_note',
    'notes:read_private',
    'mitre:read',
    'incident:read',
    'incident:update',
    'action:propose',
    'audit:read',
    'recommendation:read',
    'recommendation:review',
    'recommendation:validate',
  ],
  security_engineer: [
    'alert:read',
    'mitre:read',
    'mitre:analyze_coverage',
    'incident:read',
    'audit:read',
    'recommendation:create',
    'recommendation:read',
    'recommendation:update',
  ],
  it_operations: [
    'alert:read_scoped_only',
    'incident:read',
    'incident:update',
    'action:authorize_simulated',
    'audit:read',
  ],
  // Super Admin: Platform administration ONLY. Explicitly isolated from private SOC alerts and investigation notes!
  super_admin: [
    'platform:admin',
    'platform:health_read',
    'audit:read',
    'audit:export',
  ],
};

export const ROLE_METADATA: Record<UserRole, { label: string; badge: string; description: string }> = {
  soc_analyst: {
    label: 'SOC Analyst',
    badge: 'Tier 1/2 Triage',
    description: 'Investigate alerts, correlate telemetry with MITRE ATT&CK, record findings, and recommend escalation.',
  },
  security_engineer: {
    label: 'Security Engineer',
    badge: 'Detection Engineering',
    description: 'Analyze threat tactics, evaluate defensive coverage, and inspect detection strategies and mitigations.',
  },
  it_operations: {
    label: 'IT Operations',
    badge: 'Remediation & Recovery',
    description: 'Execute authorized containment tasks, restore affected assets, and track operational recovery.',
  },
  super_admin: {
    label: 'Platform Administrator',
    badge: 'Super Admin Domain',
    description: 'System health, tenant isolation policies, and platform settings. Explicitly isolated from private SOC alerts.',
  },
};

export const DEMO_PERSONAS: Record<UserRole, UserProfile> = {
  soc_analyst: {
    id: 'usr-analyst-01',
    platformUserId: 'SOC001',
    name: 'Alex Mercer',
    email: 'alex.mercer@soc.internal',
    role: 'soc_analyst',
    callsign: 'SPECTER-1',
    title: 'Senior Incident Analyst',
    accountStatus: 'approved',
  },
  security_engineer: {
    id: 'usr-engineer-01',
    platformUserId: 'SE001',
    name: 'Elena Rostova',
    email: 'elena.rostova@soc.internal',
    role: 'security_engineer',
    callsign: 'SENTINEL-4',
    title: 'Detection Engineer',
    accountStatus: 'approved',
  },
  it_operations: {
    id: 'usr-itops-01',
    platformUserId: 'IT001',
    name: 'Marcus Vance',
    email: 'marcus.vance@soc.internal',
    role: 'it_operations',
    callsign: 'RECOVERY-9',
    title: 'Lead Systems Administrator',
    accountStatus: 'approved',
  },
  super_admin: {
    id: 'usr-admin-01',
    platformUserId: 'SA001',
    name: 'Sarah Lin',
    email: 'sarah.lin@platform.internal',
    role: 'super_admin',
    callsign: 'SYSADMIN-0',
    title: 'Platform Security Administrator',
    accountStatus: 'approved',
  },
};

export class AccessDeniedError extends Error {
  public readonly requiredPermission: Permission;
  public readonly userRole: UserRole;

  constructor(message: string, requiredPermission: Permission, userRole: UserRole) {
    super(message);
    this.name = 'AccessDeniedError';
    this.requiredPermission = requiredPermission;
    this.userRole = userRole;
  }
}
