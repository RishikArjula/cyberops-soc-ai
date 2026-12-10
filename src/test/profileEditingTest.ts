import fs from 'fs';
import path from 'path';
import assert from 'assert';
import {
  ROLE_METADATA,
  UserRole,
  UserProfile,
  validateProfileInput,
  getEffectiveTitle,
  UpdateProfileInput,
} from '../types/auth';

console.log('=== KRYPTRION: PROFILE EDITING & OPERATOR DESIGNATION TEST SUITE ===\n');

// --- Group 1: Profile Input Validation ---
console.log('-- Group 1: Profile Input Validation --');

// 1. Full name validation
const validNameResult = validateProfileInput({
  name: 'Alex Mercer',
  callsign: 'SPECTER-1',
  title: 'Senior Incident Analyst',
});
assert(validNameResult.valid, 'Valid profile input is accepted');
assert(validNameResult.sanitized?.name === 'Alex Mercer', 'Sanitized name matches trimmed input');
console.log('  [PASS] Test 1: Valid profile input is accepted and sanitized');

const shortNameResult = validateProfileInput({
  name: 'A',
  callsign: 'SPECTER-1',
  title: 'Senior Incident Analyst',
});
assert(!shortNameResult.valid && shortNameResult.error?.includes('Full name'), 'Name under 2 chars rejected');
console.log('  [PASS] Test 2: Name under 2 characters is rejected');

const longNameResult = validateProfileInput({
  name: 'A'.repeat(61),
  callsign: 'SPECTER-1',
  title: 'Senior Incident Analyst',
});
assert(!longNameResult.valid && longNameResult.error?.includes('Full name'), 'Name over 60 chars rejected');
console.log('  [PASS] Test 3: Name over 60 characters is rejected');

// 2. Callsign validation
const validCallsigns = ['OP-1', 'SENTINEL_4', 'SOC99', 'RECOVERY-9', 'SYS_0'];
for (const cs of validCallsigns) {
  const res = validateProfileInput({
    name: 'Valid Name',
    callsign: cs,
    title: 'Valid Title',
  });
  assert(res.valid, `Callsign "${cs}" is valid`);
}
console.log('  [PASS] Test 4: Alphanumeric callsigns with hyphens and underscores accepted');

const invalidCallsigns = [
  'X', // too short (<2)
  'TOOLONGCALLSIGN123', // too long (>12)
  'INVALID CALL', // spaces
  'USER@SOC', // special symbols
  'TEST#1',
];
for (const cs of invalidCallsigns) {
  const res = validateProfileInput({
    name: 'Valid Name',
    callsign: cs,
    title: 'Valid Title',
  });
  assert(!res.valid && res.error?.includes('Callsign'), `Invalid callsign "${cs}" rejected`);
}
console.log('  [PASS] Test 5: Invalid callsigns (spaces, symbols, out-of-range lengths) rejected');

// Automatic uppercase sanitization of callsign
const lowercaseCallsignResult = validateProfileInput({
  name: 'Alex Mercer',
  callsign: 'specter_1',
  title: 'Senior Incident Analyst',
});
assert(lowercaseCallsignResult.valid, 'Lowercase valid callsign characters accepted and normalized');
assert(lowercaseCallsignResult.sanitized?.callsign === 'SPECTER_1', 'Callsign automatically converted to uppercase');
console.log('  [PASS] Test 6: Callsigns automatically normalized to uppercase');

// 3. Title validation
const shortTitleResult = validateProfileInput({
  name: 'Alex Mercer',
  callsign: 'SPECTER-1',
  title: 'A',
});
assert(!shortTitleResult.valid && shortTitleResult.error?.includes('Professional title'), 'Title under 2 chars rejected');
console.log('  [PASS] Test 7: Title under 2 characters is rejected');

const longTitleResult = validateProfileInput({
  name: 'Alex Mercer',
  callsign: 'SPECTER-1',
  title: 'T'.repeat(61),
});
assert(!longTitleResult.valid && longTitleResult.error?.includes('Professional title'), 'Title over 60 chars rejected');
console.log('  [PASS] Test 8: Title over 60 characters is rejected');

// --- Group 2: Role-Label Fallback for "Pending Operator" ---
console.log('\n-- Group 2: Role-Label Fallback for "Pending Operator" --');

const roles: UserRole[] = ['soc_analyst', 'security_engineer', 'it_operations', 'super_admin'];

for (const role of roles) {
  const profile: UserProfile = {
    id: `usr-${role}-test`,
    name: 'Test Operator',
    email: `test@${role}.internal`,
    role,
    callsign: 'OP-1',
    title: 'Pending Operator',
    accountStatus: 'approved',
  };

  const effectiveTitle = getEffectiveTitle(profile);
  const expectedLabel = ROLE_METADATA[role].label;
  assert(
    effectiveTitle === expectedLabel,
    `Approved user with role "${role}" and title "Pending Operator" resolves to "${expectedLabel}"`
  );
}
console.log('  [PASS] Test 9: Approved accounts with "Pending Operator" fallback to ROLE_METADATA label across all 4 roles');

// Custom titles must NEVER be overwritten
const customProfile: UserProfile = {
  id: 'usr-custom-01',
  name: 'Alex Mercer',
  email: 'alex@soc.internal',
  role: 'soc_analyst',
  callsign: 'SPECTER-1',
  title: 'Lead Forensic Specialist',
  accountStatus: 'approved',
};
assert(
  getEffectiveTitle(customProfile) === 'Lead Forensic Specialist',
  'Approved user with genuine custom title strictly preserves custom title'
);
console.log('  [PASS] Test 10: Genuine custom titles are strictly preserved and never overwritten by fallback');

// Unapproved / pending accounts still show 'Pending Operator'
const pendingProfile: UserProfile = {
  id: 'usr-pending-01',
  name: 'Pending Applicant',
  email: 'pending@soc.internal',
  role: 'soc_analyst',
  callsign: 'PENDING-1',
  title: 'Pending Operator',
  accountStatus: 'pending',
};
assert(
  getEffectiveTitle(pendingProfile) === 'Pending Operator',
  'Unapproved pending accounts retain "Pending Operator" title'
);
console.log('  [PASS] Test 11: Unapproved accounts preserve "Pending Operator" title');

// --- Group 3: Admin Approval Title Transition Invariants ---
console.log('\n-- Group 3: Admin Approval Title Logic --');

const adminDashboardPath = path.resolve(process.cwd(), 'src/components/admin/PlatformAdminDashboard.tsx');
const adminDashboardCode = fs.readFileSync(adminDashboardPath, 'utf8');

assert(
  adminDashboardCode.includes("p.title === 'Pending Operator'"),
  'PlatformAdminDashboard inspects if existing title is "Pending Operator"'
);
assert(
  adminDashboardCode.includes("p.title === 'Pending Operator' ? ROLE_METADATA[assignedRole].label : p.title"),
  'PlatformAdminDashboard replaces title only when it equals "Pending Operator"'
);
console.log('  [PASS] Test 12: Admin approval updates title to role label if existing title is "Pending Operator"');

assert(
  !adminDashboardCode.includes('title: targetUser.title') &&
    !adminDashboardCode.includes('updatePayload.title = targetUser.title'),
  'PlatformAdminDashboard does not overwrite genuine custom titles'
);
console.log('  [PASS] Test 13: Admin approval preserves existing custom titles without unconditional overwrite');

// --- Group 4: AuthContext Update Invariants & Security Boundary ---
console.log('\n-- Group 4: AuthContext Update Invariants & Security Boundary --');

const authContextPath = path.resolve(process.cwd(), 'src/context/AuthContext.tsx');
const authContextCode = fs.readFileSync(authContextPath, 'utf8');

assert(
  authContextCode.includes('updateProfile: (input: UpdateProfileInput) => Promise<UpdateProfileResult>'),
  'AuthContextType defines updateProfile method signature'
);
console.log('  [PASS] Test 14: AuthContextType defines updateProfile method');

assert(
  authContextCode.includes("const { data, error } = await client\n          .from('user_profiles')\n          .update({\n            name,\n            callsign,\n            title,\n            updated_at: new Date().toISOString(),\n          })"),
  'updateProfile updates ONLY permitted columns (name, callsign, title, updated_at)'
);
console.log('  [PASS] Test 15: updateProfile strictly updates permitted columns only');

const prohibitedInUpdate = ['role:', 'email:', 'account_status:', 'approved_by:', 'approved_at:', 'last_audit_id:'];
const updateProfileMethodBody = authContextCode.split('const updateProfile = async')[1]?.split('const logout = async')[0] || '';

for (const col of prohibitedInUpdate) {
  assert(
    !updateProfileMethodBody.includes(col),
    `updateProfile must not contain prohibited column "${col}" in its update payload`
  );
}
console.log('  [PASS] Test 16: updateProfile strictly excludes role, email, account_status, and governance fields');

assert(
  updateProfileMethodBody.includes('validateProfileInput(input)'),
  'updateProfile runs validation before issuing database query'
);
console.log('  [PASS] Test 17: updateProfile validates input prior to database persistence');

assert(
  updateProfileMethodBody.includes('setCurrentUser(updatedProfile)'),
  'updateProfile updates currentUser in-memory state on success'
);
console.log('  [PASS] Test 18: updateProfile updates currentUser state to trigger reactive UI refreshes');

// --- Group 5: UserProfilePage UI & Component Invariants ---
console.log('\n-- Group 5: UserProfilePage UI & Component Invariants --');

const userProfilePagePath = path.resolve(process.cwd(), 'src/components/common/UserProfilePage.tsx');
const userProfilePageCode = fs.readFileSync(userProfilePagePath, 'utf8');

assert(
  userProfilePageCode.includes('Edit Profile'),
  'UserProfilePage renders "Edit Profile" button'
);
console.log('  [PASS] Test 19: UserProfilePage includes "Edit Profile" action trigger');

assert(
  userProfilePageCode.includes('handleCancelEdit') && userProfilePageCode.includes('handleSaveProfile'),
  'UserProfilePage provides Cancel and Save action handlers'
);
console.log('  [PASS] Test 20: UserProfilePage provides both Cancel and Save handlers');

assert(
  userProfilePageCode.includes('handleCancelEdit') &&
  userProfilePageCode.includes('name: currentUser.name || \'\'') &&
  userProfilePageCode.includes('callsign: currentUser.callsign || \'\''),
  'Cancel action cleanly restores original values from currentUser'
);
console.log('  [PASS] Test 21: Cancel action restores original values from currentUser');

assert(
  userProfilePageCode.includes('maxLength={60}') && userProfilePageCode.includes('maxLength={12}'),
  'Input controls specify HTML maxLength boundaries matching backend constraints'
);
console.log('  [PASS] Test 22: Form inputs enforce length constraints matching validation rules');

assert(
  userProfilePageCode.includes('getEffectiveTitle(currentUser)'),
  'UserProfilePage renders getEffectiveTitle(currentUser)'
);
console.log('  [PASS] Test 23: UserProfilePage displays getEffectiveTitle to eliminate "Pending Operator" display');

// --- Group 6: AppHeader Reactive Title Invariant ---
console.log('\n-- Group 6: AppHeader Reactive Title Invariant --');

const appHeaderPath = path.resolve(process.cwd(), 'src/components/layout/AppHeader.tsx');
const appHeaderCode = fs.readFileSync(appHeaderPath, 'utf8');

assert(
  appHeaderCode.includes('getEffectiveTitle(currentUser)'),
  'AppHeader renders getEffectiveTitle(currentUser) in profile dropdown menu'
);
console.log('  [PASS] Test 24: AppHeader renders getEffectiveTitle(currentUser) in dropdown menu');

console.log('\n======================================================');
console.log('PROFILE EDITING & OPERATOR DESIGNATION: 24 passed, 0 failed');
console.log('======================================================');
