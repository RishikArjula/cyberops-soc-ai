import React, { useState, useMemo } from 'react';
import { UserProfile } from '../types/auth';
import { AppHeader } from '../components/layout/AppHeader';
import { AppSidebar, WorkspaceView } from '../components/layout/AppSidebar';
import { StorageNoticeBanner } from '../components/common/StorageNoticeBanner';
import { DevRoleSimulator } from '../components/layout/DevRoleSimulator';
import { CopilotTriggerButton } from '../components/copilot/CopilotTriggerButton';
import { CopilotDrawer } from '../components/copilot/CopilotDrawer';
import { ChangePasswordModal } from '../components/common/ChangePasswordModal';
import { CopilotContextType } from '../server/ai/types';

interface WorkspaceLayoutProps {
  currentUser: UserProfile;
  currentView: WorkspaceView;
  onViewChange: (view: WorkspaceView) => void;
  alertCount: number;
  criticalCount: number;
  taskCount: number;
  onExitToPublic: () => void;
  selectedAlertId?: string;
  children: React.ReactNode;
}

export const WorkspaceLayout: React.FC<WorkspaceLayoutProps> = ({
  currentUser,
  currentView,
  onViewChange,
  alertCount,
  criticalCount,
  taskCount,
  onExitToPublic,
  selectedAlertId,
  children,
}) => {
  const [isCopilotOpen, setIsCopilotOpen] = useState(false);
  const [isChangePasswordOpen, setIsChangePasswordOpen] = useState(false);
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(false);
  const [isMobileSidebarOpen, setIsMobileSidebarOpen] = useState(false);

  // Derive default context type from the active workspace view
  const defaultContextType = useMemo((): CopilotContextType => {
    switch (currentView) {
      case 'alerts':
      case 'investigations':
        return 'alert_triage';
      case 'mitre':
        return 'mitre_analysis';
      case 'tasks':
        return 'remediation_task';
      case 'admin':
      case 'platform_intelligence':
        return 'platform_health';
      default:
        return 'general_soc';
    }
  }, [currentView]);

  // Reference to the main workspace scroll container for scroll isolation
  const mainScrollRef = React.useRef<HTMLElement>(null);

  // Helper to force scroll position reset
  const resetMainScroll = React.useCallback(() => {
    if (mainScrollRef.current) {
      mainScrollRef.current.scrollTo({ top: 0, left: 0, behavior: 'instant' });
      mainScrollRef.current.scrollTop = 0;
    }
  }, []);

  // Isolate page scroll: reset workspace view scroll position to top on every view navigation or role change
  React.useEffect(() => {
    resetMainScroll();
  }, [currentView, currentUser?.role, resetMainScroll]);

  const handleViewChange = React.useCallback(
    (view: WorkspaceView) => {
      resetMainScroll();
      onViewChange(view);
    },
    [onViewChange, resetMainScroll]
  );

  return (
    <div className="h-screen bg-[#F4F6FB] dark:bg-[#070914] text-slate-900 dark:text-slate-100 flex flex-col font-sans transition-colors duration-150 overflow-hidden">
      {/* Storage Architecture Error Alert Banner (Only displayed on actual connection failure) */}
      <StorageNoticeBanner showErrorOnly={true} />

      {/* Operational SOC Header */}
      <AppHeader
        alertCount={alertCount}
        criticalCount={criticalCount}
        onExitToPublic={onExitToPublic}
        onNavigateToProfile={() => handleViewChange('profile')}
        onOpenChangePassword={() => setIsChangePasswordOpen(true)}
        onToggleMobileSidebar={() => setIsMobileSidebarOpen((prev) => !prev)}
      />

      <div className="flex-1 flex overflow-hidden relative">
        {/* Role-Scoped Sidebar */}
        <AppSidebar
          currentView={currentView}
          onViewChange={handleViewChange}
          currentUser={currentUser}
          alertCount={alertCount}
          taskCount={taskCount}
          isCollapsed={isSidebarCollapsed}
          onToggleCollapse={() => setIsSidebarCollapsed((prev) => !prev)}
          isMobileOpen={isMobileSidebarOpen}
          onCloseMobile={() => setIsMobileSidebarOpen(false)}
        />

        {/* Main Workspace Body */}
        <main
          ref={mainScrollRef}
          className="flex-1 overflow-y-auto overflow-x-hidden p-4 sm:p-6 bg-slate-50/60 dark:bg-[#070914]/80"
        >
          <div className="max-w-7xl mx-auto space-y-6">{children}</div>
        </main>
      </div>

      {/* Floating Developer/Evaluation Role Simulator (Bottom-Left) */}
      <DevRoleSimulator />

      {/* Floating AI Security Copilot Trigger Button (Bottom-Right) */}
      <CopilotTriggerButton
        isOpen={isCopilotOpen}
        onClick={() => setIsCopilotOpen(!isCopilotOpen)}
      />

      {/* Responsive AI Security Copilot Chat Drawer */}
      <CopilotDrawer
        isOpen={isCopilotOpen}
        onClose={() => setIsCopilotOpen(false)}
        defaultContextType={defaultContextType}
        defaultEntityId={selectedAlertId}
      />

      {/* Dedicated Logged-In Change Password Modal */}
      <ChangePasswordModal
        isOpen={isChangePasswordOpen}
        onClose={() => setIsChangePasswordOpen(false)}
        onNavigateToProfile={() => handleViewChange('profile')}
      />
    </div>
  );
};
