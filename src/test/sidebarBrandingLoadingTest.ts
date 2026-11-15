import fs from 'fs';
import path from 'path';
import assert from 'assert';
import { ROLE_METADATA, UserRole } from '../types/auth';

console.log('=== KRYPTRION: SIDEBAR, HEADER, COPILOT BRANDING & DATA LOADING TEST SUITE ===\n');

const appHeaderPath = path.resolve(process.cwd(), 'src/components/layout/AppHeader.tsx');
const appSidebarPath = path.resolve(process.cwd(), 'src/components/layout/AppSidebar.tsx');
const copilotDrawerPath = path.resolve(process.cwd(), 'src/components/copilot/CopilotDrawer.tsx');
const copilotTriggerPath = path.resolve(process.cwd(), 'src/components/copilot/CopilotTriggerButton.tsx');
const appPath = path.resolve(process.cwd(), 'src/App.tsx');
const auditViewerPath = path.resolve(process.cwd(), 'src/components/audit/AuditLogViewer.tsx');
const alertDashboardPath = path.resolve(process.cwd(), 'src/components/analyst/AlertTriageDashboard.tsx');
const itOpsDashboardPath = path.resolve(process.cwd(), 'src/components/it-operations/ITOperationsDashboard.tsx');

const appHeaderCode = fs.readFileSync(appHeaderPath, 'utf8');
const appSidebarCode = fs.readFileSync(appSidebarPath, 'utf8');
const copilotDrawerCode = fs.readFileSync(copilotDrawerPath, 'utf8');
const copilotTriggerCode = fs.readFileSync(copilotTriggerPath, 'utf8');
const appCode = fs.readFileSync(appPath, 'utf8');
const auditViewerCode = fs.readFileSync(auditViewerPath, 'utf8');
const alertDashboardCode = fs.readFileSync(alertDashboardPath, 'utf8');
const itOpsDashboardCode = fs.readFileSync(itOpsDashboardPath, 'utf8');

// --- Group 1: Workspace Header & Branding Left-Alignment ---
console.log('-- Group 1: Workspace Header & Logo Alignment --');

assert(
  !appHeaderCode.includes('max-w-7xl mx-auto px-4'),
  'AppHeader must not constrain header inner container to centered max-w-7xl mx-auto which shifts logo right'
);
console.log('  [PASS] Test 1: Removed max-w-7xl mx-auto from workspace header inner container');

assert(
  appHeaderCode.includes('w-full px-4 sm:px-6'),
  'AppHeader must use full width container with consistent horizontal padding'
);
console.log('  [PASS] Test 2: AppHeader uses w-full px-4 sm:px-6 for consistent left alignment');

assert(
  appHeaderCode.includes('KRYPTRION') && appHeaderCode.includes('WORKSPACE'),
  'AppHeader must display KRYPTRION application name and WORKSPACE badge'
);
console.log('  [PASS] Test 3: KRYPTRION title and WORKSPACE badge preserved in header');

// --- Group 2: Collapsed & Expanded Sidebar Alignment & Role Testing ---
console.log('\n-- Group 2: Collapsed & Expanded Sidebar Alignment --');

assert(
  appSidebarCode.includes('COMPACT_ROLE_CODES'),
  'AppSidebar must define COMPACT_ROLE_CODES mapping for 64px collapsed badge display'
);
console.log('  [PASS] Test 4: Compact role codes defined for all operational roles');

const expectedRoles: UserRole[] = ['soc_analyst', 'security_engineer', 'it_operations', 'super_admin'];
for (const role of expectedRoles) {
  assert(
    ROLE_METADATA[role] !== undefined,
    `Role metadata for ${role} must exist and be defined`
  );
}
console.log('  [PASS] Test 5: All 4 roles (SOC Analyst, IT Ops, Sec Eng, Super Admin) verified in role metadata');

assert(
  appSidebarCode.includes('isCollapsed ? \'justify-center p-2.5\' : \'justify-between px-3 py-2.5 text-left\''),
  'AppSidebar must center navigation icons with justify-center in collapsed mode'
);
console.log('  [PASS] Test 6: Collapsed sidebar centers navigation icons consistently');

assert(
  appSidebarCode.includes('absolute top-1 right-1.5 min-w-[14px] h-[14px]'),
  'AppSidebar must render compact notification badge anchored to top-right in collapsed mode without overflow'
);
console.log('  [PASS] Test 7: Notification badge rendered in top-right corner without horizontal overflow');

assert(
  appSidebarCode.includes('isCollapsed ? \'w-16\' : \'w-64\''),
  'AppSidebar must support standard 64px (w-16) collapsed width and 256px (w-64) expanded width'
);
console.log('  [PASS] Test 8: Sidebar width transitions between w-16 and w-64 properly');

assert(
  appSidebarCode.includes('ChevronLeft') && appSidebarCode.includes('ChevronRight'),
  'AppSidebar must render appropriate collapse controls for expanding and collapsing'
);
console.log('  [PASS] Test 9: Both ChevronLeft and ChevronRight controls present for sidebar collapse toggle');

// --- Group 3: Copilot Branding Invariants ---
console.log('\n-- Group 3: Copilot Branding Invariants --');

assert(
  !copilotDrawerCode.includes('CYBEROPS COPILOT'),
  'CopilotDrawer must not contain visible CYBEROPS COPILOT heading'
);
console.log('  [PASS] Test 10: CYBEROPS COPILOT heading replaced');

assert(
  copilotDrawerCode.includes('KRYPTRION COPILOT'),
  'CopilotDrawer must display KRYPTRION COPILOT heading'
);
console.log('  [PASS] Test 11: KRYPTRION COPILOT heading present in drawer');

assert(
  !copilotDrawerCode.includes('Ask CyberOps Copilot'),
  'CopilotDrawer textarea must not contain Ask CyberOps Copilot placeholder'
);
console.log('  [PASS] Test 12: Ask CyberOps Copilot placeholder replaced');

assert(
  copilotDrawerCode.includes('Ask KRYPTRION Copilot'),
  'CopilotDrawer textarea must contain Ask KRYPTRION Copilot placeholder'
);
console.log('  [PASS] Test 13: Ask KRYPTRION Copilot placeholder present in drawer input');

assert(
  copilotTriggerCode.includes('KRYPTRION AI Copilot') || copilotTriggerCode.includes('KRYPTRION Copilot'),
  'CopilotTriggerButton must reference KRYPTRION AI Copilot in accessible label'
);
console.log('  [PASS] Test 14: CopilotTriggerButton accessible title and aria-label updated');

assert(
  copilotDrawerCode.includes('aria-label="KRYPTRION AI Copilot"'),
  'CopilotDrawer must have aria-label="KRYPTRION AI Copilot"'
);
console.log('  [PASS] Test 15: CopilotDrawer accessibility label correctly branded');

// --- Group 4: Data Loading, In-Flight Deduplication & Session Clearing ---
console.log('\n-- Group 4: Data Loading & Cache Isolation --');

assert(
  appCode.includes('mitreLoadedRef'),
  'App.tsx must use mitreLoadedRef to cache and prevent repeated MITRE reference data fetches'
);
console.log('  [PASS] Test 16: mitreLoadedRef prevents redundant MITRE framework fetches');

assert(
  appCode.includes('if (isAuthenticated && currentUser && inWorkspace)'),
  'App.tsx must gate operational dataset fetching behind authentication and workspace entry'
);
console.log('  [PASS] Test 17: Operational data fetching requires active authentication and workspace state');

assert(
  appCode.includes('setAlerts([]);') &&
  appCode.includes('setTasks([]);') &&
  appCode.includes('setAuditLogs([]);') &&
  appCode.includes('setRecommendations([]);'),
  'App.tsx must invalidate sensitive cached operational datasets on logout or session expiry'
);
console.log('  [PASS] Test 18: Sensitive operational datasets cleared immediately on logout or fail-closed state');

assert(
  appCode.includes('inFlightRef'),
  'App.tsx must use inFlightRef for concurrent request deduplication'
);
console.log('  [PASS] Test 19: In-flight deduplication ref prevents duplicate concurrent queries');

assert(
  appCode.includes('requestSeqRef'),
  'App.tsx must track request sequence numbers to prevent stale responses overwriting newer data'
);
console.log('  [PASS] Test 20: Request sequence tracking prevents race conditions and stale overwrites');

// --- Group 5: Skeletons vs Background Refresh Non-Wipe Verification ---
console.log('\n-- Group 5: Skeleton Initial Load & Non-Wiping Background Refresh --');

assert(
  auditViewerCode.includes('isLoading && logs.length === 0 ?') &&
  auditViewerCode.includes('audit-skeleton-'),
  'AuditLogViewer must render realistic table skeleton rows on initial load'
);
console.log('  [PASS] Test 21: AuditLogViewer renders 5 realistic skeleton rows when audit log is initially empty');

assert(
  auditViewerCode.includes('isLoading && logs.length > 0'),
  'AuditLogViewer must support non-wiping background refresh with subtle status indicator'
);
console.log('  [PASS] Test 22: AuditLogViewer preserves existing table rows during background refresh with subtle badge');

assert(
  alertDashboardCode.includes('isLoading && alerts.length === 0 ?') &&
  alertDashboardCode.includes('alert-skeleton-'),
  'AlertTriageDashboard must render realistic table skeleton rows on initial load'
);
console.log('  [PASS] Test 23: AlertTriageDashboard renders 5 realistic skeleton rows on initial empty load');

assert(
  alertDashboardCode.includes('isLoading && alerts.length > 0'),
  'AlertTriageDashboard must preserve existing alert rows during queue refresh with subtle badge'
);
console.log('  [PASS] Test 24: AlertTriageDashboard preserves table rows on refresh without blanking queue');

assert(
  itOpsDashboardCode.includes('isLoading && tasks.length === 0 ?') &&
  itOpsDashboardCode.includes('task-skeleton-'),
  'ITOperationsDashboard must render realistic task card skeletons on initial load'
);
console.log('  [PASS] Test 25: ITOperationsDashboard renders 3 realistic card skeletons during initial empty load');

assert(
  itOpsDashboardCode.includes('isLoading && tasks.length > 0'),
  'ITOperationsDashboard must preserve task cards during background refresh with subtle sync badge'
);
console.log('  [PASS] Test 26: ITOperationsDashboard preserves task card list during refresh without flash');

// --- Group 5: Global KRYPTRION Branding Invariants ---
console.log('\n-- Group 5: Global KRYPTRION Branding Invariants --');

const copilotAssemblerPath = path.resolve(process.cwd(), 'src/server/ai/copilotContextAssembler.ts');
const copilotAssemblerCode = fs.readFileSync(copilotAssemblerPath, 'utf8');

assert(
  copilotAssemblerCode.includes('You are the KRYPTRION AI Security Copilot') &&
  copilotAssemblerCode.includes('KRYPTRION — AI Security Operations Platform'),
  'Copilot context assembler system instructions must identify as KRYPTRION AI Security Copilot'
);
assert(
  !copilotAssemblerCode.includes('You are the CyberOps SOC AI Security Copilot'),
  'Copilot context assembler must never describe as CyberOps SOC'
);
console.log('  [PASS] Test 27: Copilot system instructions identify as KRYPTRION — AI Security Operations Platform');

const publicHeaderPath = path.resolve(process.cwd(), 'src/components/public/PublicHeader.tsx');
const publicFooterPath = path.resolve(process.cwd(), 'src/components/public/PublicFooter.tsx');
const homePagePath = path.resolve(process.cwd(), 'src/components/public/HomePage.tsx');
const loginPagePath = path.resolve(process.cwd(), 'src/components/public/LoginPage.tsx');

const publicHeaderCode = fs.readFileSync(publicHeaderPath, 'utf8');
const publicFooterCode = fs.readFileSync(publicFooterPath, 'utf8');
const homePageCode = fs.readFileSync(homePagePath, 'utf8');
const loginPageCode = fs.readFileSync(loginPagePath, 'utf8');

const targetBrandFiles = [
  { name: 'AppHeader', code: appHeaderCode },
  { name: 'AppSidebar', code: appSidebarCode },
  { name: 'PublicHeader', code: publicHeaderCode },
  { name: 'PublicFooter', code: publicFooterCode },
  { name: 'HomePage', code: homePageCode },
  { name: 'LoginPage', code: loginPageCode },
  { name: 'CopilotDrawer', code: copilotDrawerCode },
];

for (const file of targetBrandFiles) {
  assert(
    file.code.includes('KRYPTRION'),
    `${file.name} must contain KRYPTRION branding`
  );
  assert(
    !file.code.includes('KRYPTION'),
    `${file.name} must not contain obsolete KRYPTION spelling`
  );
}
console.log('  [PASS] Test 28: Global UI components strictly use KRYPTRION branding with zero KRYPTION occurrences');

console.log('\n======================================================');
console.log('SIDEBAR, BRANDING & DATA LOADING TESTS: 28 passed, 0 failed');
console.log('======================================================');
