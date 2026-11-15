/**
 * KRYPTRION — Comprehensive Scroll Isolation & Positioning Test Suite
 *
 * Verifies application-wide scroll isolation invariants:
 * 1. Public and authenticated workspace scroll independence.
 * 2. WorkspaceLayout main scroll container reset on view and role transitions.
 * 3. Absence of redundant/conflicting nested scroll roots (e.g. SocAnalystWorkspace).
 * 4. Modal and Drawer backdrop isolation, Escape key listeners, and body-scroll locking.
 * 5. Clean restoration of body overflow style ('') instead of sticky overrides.
 * 6. Responsive drawer and header positioning across mobile and desktop.
 */

import fs from 'fs';
import path from 'path';

let passed = 0;
let failed = 0;

function assert(condition: boolean, testName: string, details?: string) {
  if (condition) {
    console.log(`  [PASS] ${testName}`);
    passed++;
  } else {
    console.error(`  [FAIL] ${testName}`);
    if (details) console.error(`         Details: ${details}`);
    failed++;
  }
}

console.log('=== KRYPTRION: APPLICATION-WIDE SCROLL ISOLATION TEST SUITE ===\n');

// -------------------------------------------------------------
// Group 1: WorkspaceLayout Scroll Isolation
// -------------------------------------------------------------
console.log('-- Group 1: WorkspaceLayout Scroll Isolation Invariants --');

const workspaceLayoutPath = path.resolve(process.cwd(), 'src/layouts/WorkspaceLayout.tsx');
const workspaceLayoutContent = fs.readFileSync(workspaceLayoutPath, 'utf-8');

assert(
  workspaceLayoutContent.includes('mainScrollRef') && workspaceLayoutContent.includes('useRef<HTMLElement>'),
  'Test 1: WorkspaceLayout defines mainScrollRef for dedicated scroll control'
);

assert(
  workspaceLayoutContent.includes('ref={mainScrollRef}'),
  'Test 2: mainScrollRef is properly bound to workspace <main> container'
);

assert(
  workspaceLayoutContent.includes('mainScrollRef.current.scrollTo') &&
  workspaceLayoutContent.includes('mainScrollRef.current.scrollTop = 0'),
  'Test 3: resetMainScroll forces immediate scroll reset to top (scrollTop = 0)'
);

assert(
  workspaceLayoutContent.includes('currentView') &&
  workspaceLayoutContent.includes('currentUser?.role') &&
  workspaceLayoutContent.includes('resetMainScroll'),
  'Test 4: Scroll reset effect triggers on both view navigation AND role switching'
);

assert(
  workspaceLayoutContent.includes('handleViewChange') &&
  workspaceLayoutContent.includes('onNavigateToProfile={() => handleViewChange(\'profile\')}'),
  'Test 5: Profile navigation triggers scroll reset through handleViewChange'
);

assert(
  workspaceLayoutContent.includes('overflow-y-auto') &&
  workspaceLayoutContent.includes('overflow-x-hidden'),
  'Test 6: Workspace <main> has overflow-y-auto and overflow-x-hidden for bounded scrolling'
);

// -------------------------------------------------------------
// Group 2: PublicLayout & App Route Transitions
// -------------------------------------------------------------
console.log('\n-- Group 2: PublicLayout & Global Route Transitions --');

const publicLayoutPath = path.resolve(process.cwd(), 'src/layouts/PublicLayout.tsx');
const publicLayoutContent = fs.readFileSync(publicLayoutPath, 'utf-8');

assert(
  publicLayoutContent.includes('window.scrollTo({ top: 0, left: 0, behavior: \'instant\' })') &&
  publicLayoutContent.includes('document.documentElement.scrollTop = 0'),
  'Test 7: PublicLayout resets window and document scroll position on route changes'
);

assert(
  publicLayoutContent.includes('overflow-x-clip'),
  'Test 8: PublicLayout uses overflow-x-clip preventing horizontal jitter without trapping vertical scroll'
);

const appPath = path.resolve(process.cwd(), 'src/App.tsx');
const appContent = fs.readFileSync(appPath, 'utf-8');

assert(
  appContent.includes('window.scrollTo({ top: 0, left: 0, behavior: \'instant\' })'),
  'Test 9: App.tsx enforces instant scroll-to-top on public and workspace transitions'
);

// -------------------------------------------------------------
// Group 3: Elimination of Nested Scroll Root & Landmark Collisions
// -------------------------------------------------------------
console.log('\n-- Group 3: Nested Scroll Root & Landmark Sanitization --');

const socWorkspacePath = path.resolve(process.cwd(), 'src/components/analyst/SocAnalystWorkspace.tsx');
const socWorkspaceContent = fs.readFileSync(socWorkspacePath, 'utf-8');

assert(
  !socWorkspaceContent.includes('className="flex-1 flex flex-col min-h-0 bg-slate-950 text-slate-100 overflow-y-auto"'),
  'Test 10: Root div of SocAnalystWorkspace does NOT declare redundant overflow-y-auto'
);

assert(
  !socWorkspaceContent.includes('<main className="flex-1 p-6 space-y-6">'),
  'Test 11: SocAnalystWorkspace does NOT declare duplicate <main> landmark inside WorkspaceLayout'
);

// -------------------------------------------------------------
// Group 4: Common Modal Scroll Isolation & Cleanup
// -------------------------------------------------------------
console.log('\n-- Group 4: Common Modal Scroll Isolation & Cleanup --');

const modalPath = path.resolve(process.cwd(), 'src/components/common/Modal.tsx');
const modalContent = fs.readFileSync(modalPath, 'utf-8');

assert(
  modalContent.includes("document.body.style.overflow = ''") &&
  !modalContent.includes("document.body.style.overflow = 'unset'"),
  "Test 12: Modal unmount cleanly restores body overflow using '' instead of 'unset'"
);

assert(
  modalContent.includes('onClick={onClose}') &&
  modalContent.includes('e.stopPropagation()'),
  'Test 13: Modal includes backdrop outside-click dismissal and event stopPropagation'
);

assert(
  modalContent.includes("e.key === 'Escape'"),
  'Test 14: Modal listens for Escape key to close dialog'
);

// -------------------------------------------------------------
// Group 5: AlertDetailDrawer & CopilotDrawer Backdrop Isolation
// -------------------------------------------------------------
console.log('\n-- Group 5: Drawers Backdrop & Scroll Isolation --');

const alertDrawerPath = path.resolve(process.cwd(), 'src/components/analyst/AlertDetailDrawer.tsx');
const alertDrawerContent = fs.readFileSync(alertDrawerPath, 'utf-8');

assert(
  alertDrawerContent.includes('fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex justify-end') &&
  alertDrawerContent.includes('onClick={onClose}'),
  'Test 15: AlertDetailDrawer is wrapped in full-screen backdrop with outside-click dismissal'
);

assert(
  alertDrawerContent.includes('e.stopPropagation()'),
  'Test 16: AlertDetailDrawer content stops click propagation preventing backdrop close'
);

assert(
  alertDrawerContent.includes("e.key === 'Escape'") &&
  alertDrawerContent.includes("document.body.style.overflow = 'hidden'") &&
  alertDrawerContent.includes("document.body.style.overflow = ''"),
  'Test 17: AlertDetailDrawer manages Escape key listener and body scroll lock lifecycle'
);

const copilotDrawerPath = path.resolve(process.cwd(), 'src/components/copilot/CopilotDrawer.tsx');
const copilotDrawerContent = fs.readFileSync(copilotDrawerPath, 'utf-8');

assert(
  copilotDrawerContent.includes('fixed inset-0 z-50 overflow-hidden bg-black/60 backdrop-blur-xs flex justify-end') &&
  copilotDrawerContent.includes('onClick={onClose}'),
  'Test 18: CopilotDrawer includes fixed backdrop overlay with outside-click dismissal'
);

assert(
  copilotDrawerContent.includes("e.key === 'Escape'") &&
  copilotDrawerContent.includes("document.body.style.overflow = 'hidden'") &&
  copilotDrawerContent.includes("document.body.style.overflow = ''"),
  'Test 19: CopilotDrawer manages Escape key listener and body scroll lock lifecycle'
);

// -------------------------------------------------------------
// Group 6: Domain Modals Backdrop & Scroll Isolation
// -------------------------------------------------------------
console.log('\n-- Group 6: Domain Modals Backdrop & Scroll Isolation --');

const reworkModalPath = path.resolve(process.cwd(), 'src/components/analyst/RequestReworkModal.tsx');
const reworkModalContent = fs.readFileSync(reworkModalPath, 'utf-8');

assert(
  reworkModalContent.includes("e.key === 'Escape'") &&
  reworkModalContent.includes("document.body.style.overflow = 'hidden'") &&
  reworkModalContent.includes("document.body.style.overflow = ''") &&
  reworkModalContent.includes('onClick={onClose}') &&
  reworkModalContent.includes('e.stopPropagation()'),
  'Test 20: RequestReworkModal has Escape handler, body scroll lock, and backdrop dismissal'
);

const approveModalPath = path.resolve(process.cwd(), 'src/components/analyst/ApproveRemediationModal.tsx');
const approveModalContent = fs.readFileSync(approveModalPath, 'utf-8');

assert(
  approveModalContent.includes("e.key === 'Escape'") &&
  approveModalContent.includes("document.body.style.overflow = 'hidden'") &&
  approveModalContent.includes("document.body.style.overflow = ''") &&
  approveModalContent.includes('onClick={onClose}') &&
  approveModalContent.includes('e.stopPropagation()'),
  'Test 21: ApproveRemediationModal has Escape handler, body scroll lock, and backdrop dismissal'
);

const remediationVerifPath = path.resolve(process.cwd(), 'src/components/it-operations/RemediationVerificationModal.tsx');
const remediationVerifContent = fs.readFileSync(remediationVerifPath, 'utf-8');

assert(
  remediationVerifContent.includes("e.key === 'Escape'") &&
  remediationVerifContent.includes("document.body.style.overflow = 'hidden'") &&
  remediationVerifContent.includes("document.body.style.overflow = ''") &&
  remediationVerifContent.includes('onClick={onClose}') &&
  remediationVerifContent.includes('e.stopPropagation()'),
  'Test 22: RemediationVerificationModal has Escape handler, body scroll lock, and backdrop dismissal'
);

const itOpsTechModalPath = path.resolve(process.cwd(), 'src/components/it-operations/knowledge/modals/ItOpsTechniqueDetailModal.tsx');
const itOpsTechModalContent = fs.readFileSync(itOpsTechModalPath, 'utf-8');

assert(
  itOpsTechModalContent.includes("e.key === 'Escape'") &&
  itOpsTechModalContent.includes("document.body.style.overflow = 'hidden'") &&
  itOpsTechModalContent.includes("document.body.style.overflow = ''") &&
  itOpsTechModalContent.includes('onClick={onClose}') &&
  itOpsTechModalContent.includes('e.stopPropagation()'),
  'Test 23: ItOpsTechniqueDetailModal has Escape handler, body scroll lock, and backdrop dismissal'
);

const itOpsMitModalPath = path.resolve(process.cwd(), 'src/components/it-operations/knowledge/modals/ItOpsMitigationDetailModal.tsx');
const itOpsMitModalContent = fs.readFileSync(itOpsMitModalPath, 'utf-8');

assert(
  itOpsMitModalContent.includes("e.key === 'Escape'") &&
  itOpsMitModalContent.includes("document.body.style.overflow = 'hidden'") &&
  itOpsMitModalContent.includes("document.body.style.overflow = ''") &&
  itOpsMitModalContent.includes('onClick={onClose}') &&
  itOpsMitModalContent.includes('e.stopPropagation()'),
  'Test 24: ItOpsMitigationDetailModal has Escape handler, body scroll lock, and backdrop dismissal'
);

const secEngRecViewPath = path.resolve(process.cwd(), 'src/components/security-engineer/ImprovementRecommendationsView.tsx');
const secEngRecViewContent = fs.readFileSync(secEngRecViewPath, 'utf-8');

assert(
  secEngRecViewContent.includes("e.key === 'Escape'") &&
  secEngRecViewContent.includes("document.body.style.overflow = 'hidden'") &&
  secEngRecViewContent.includes("document.body.style.overflow = ''") &&
  secEngRecViewContent.includes('onClick={() => !isSubmitting && setIsSubmitModalOpen(false)}') &&
  secEngRecViewContent.includes('onClick={() => !isUpdatingImpl && setImplementModal({ rec: null, targetStatus: null })}'),
  'Test 25: ImprovementRecommendationsView modals have Escape handlers, body scroll lock, and backdrop dismissal'
);

const analystRecViewPath = path.resolve(process.cwd(), 'src/components/analyst/DetectionRecommendationsTriageView.tsx');
const analystRecViewContent = fs.readFileSync(analystRecViewPath, 'utf-8');

assert(
  analystRecViewContent.includes("e.key === 'Escape'") &&
  analystRecViewContent.includes("document.body.style.overflow = 'hidden'") &&
  analystRecViewContent.includes("document.body.style.overflow = ''") &&
  analystRecViewContent.includes('onClick={() => {') &&
  analystRecViewContent.includes('e.stopPropagation()'),
  'Test 26: DetectionRecommendationsTriageView confirmation modal has Escape handler, body scroll lock, and backdrop dismissal'
);

// -------------------------------------------------------------
// Group 7: Mobile Sidebar Drawer Scroll Lock
// -------------------------------------------------------------
console.log('\n-- Group 7: Mobile Sidebar Drawer Scroll Lock --');

const appSidebarPath = path.resolve(process.cwd(), 'src/components/layout/AppSidebar.tsx');
const appSidebarContent = fs.readFileSync(appSidebarPath, 'utf-8');

assert(
  appSidebarContent.includes("document.body.style.overflow = 'hidden'") &&
  appSidebarContent.includes("document.body.style.overflow = ''") &&
  appSidebarContent.includes("e.key === 'Escape'") &&
  appSidebarContent.includes('isMobileOpen'),
  'Test 27: AppSidebar locks body scroll and handles Escape when mobile sidebar drawer is open'
);

// -------------------------------------------------------------
// Group 8: Stylesheet Invariants
// -------------------------------------------------------------
console.log('\n-- Group 8: Stylesheet & Global Layout Invariants --');

const indexCssPath = path.resolve(process.cwd(), 'src/index.css');
const indexCssContent = fs.readFileSync(indexCssPath, 'utf-8');

assert(
  indexCssContent.includes('overflow-x: clip;'),
  'Test 28: Global CSS body uses overflow-x: clip preventing horizontal overflow without disabling vertical scrolling'
);

assert(
  !indexCssContent.includes('overflow: hidden') &&
  !indexCssContent.includes('overflow-y: hidden'),
  'Test 29: Global CSS does not globally disable vertical page scrolling'
);

// -------------------------------------------------------------
// Summary
// -------------------------------------------------------------
console.log('\n======================================================');
console.log(`SCROLL ISOLATION TEST RESULTS: ${passed} passed, ${failed} failed`);
console.log('======================================================');

if (failed > 0) {
  process.exit(1);
} else {
  console.log('ALL SCROLL ISOLATION INVARIANTS VERIFIED SUCCESSFULLY.');
}
