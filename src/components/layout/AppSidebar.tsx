import React from 'react';
import {
  AlertOctagon,
  Layers,
  ClipboardList,
  FileText,
  Activity,
  Shield,
  Server,
  LayoutDashboard,
  Search,
  BookOpen,
  FileCode,
  TrendingUp,
  Database,
  ShieldCheck,
  ChevronLeft,
  ChevronRight,
  X,
  BarChart3,
} from 'lucide-react';
import { UserRole, ROLE_METADATA, UserProfile } from '../../types/auth';
import { getRepositories } from '../../repositories';
import { BrandLogo } from '../common/BrandLogo';

export type WorkspaceView =
  | 'overview'
  | 'strategies'
  | 'analytics'
  | 'log_sources'
  | 'data_components'
  | 'mitre_explorer'
  | 'itops_overview'
  | 'itops_techniques'
  | 'itops_mitigations'
  | 'seceng_overview'
  | 'alerts'
  | 'investigations'
  | 'playbooks'
  | 'mitre'
  | 'tasks'
  | 'audit'
  | 'profile'
  | 'admin'
  | 'platform_intelligence';

interface AppSidebarProps {
  currentView: WorkspaceView;
  onViewChange: (view: WorkspaceView) => void;
  currentUser: UserProfile;
  alertCount: number;
  taskCount: number;
  isCollapsed?: boolean;
  onToggleCollapse?: () => void;
  isMobileOpen?: boolean;
  onCloseMobile?: () => void;
}

export const AppSidebar: React.FC<AppSidebarProps> = ({
  currentView,
  onViewChange,
  currentUser,
  alertCount,
  taskCount,
  isCollapsed = false,
  onToggleCollapse,
  isMobileOpen = false,
  onCloseMobile,
}) => {
  const roleMeta = ROLE_METADATA[currentUser.role];

  // Lock body scroll and listen for Escape key on mobile sidebar drawer
  React.useEffect(() => {
    if (!isMobileOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && onCloseMobile) {
        onCloseMobile();
      }
    };
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      document.body.style.overflow = '';
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isMobileOpen, onCloseMobile]);

  // Role-specific view configurations and permissions (ALL 19 VIEWS PRESERVED)
  const allNavItems: Array<{
    id: WorkspaceView;
    label: string;
    description: string;
    icon: React.ReactNode;
    badgeCount?: number;
    authorizedRoles: UserRole[];
    primaryRole?: UserRole;
  }> = [
    {
      id: 'admin',
      label: 'Platform Administration',
      description: 'Domain C governance & isolation policies',
      icon: <Server className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0" />,
      authorizedRoles: ['super_admin'],
      primaryRole: 'super_admin',
    },
    {
      id: 'platform_intelligence',
      label: 'Platform Intelligence',
      description: 'Cross-dataset reference summary analytics',
      icon: <BarChart3 className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />,
      authorizedRoles: ['super_admin'],
    },
    // SOC Analyst Six Independent Knowledge Modules
    {
      id: 'overview',
      label: 'SOC Analytics Overview',
      description: 'Cross-dimensional telemetry & knowledge posture',
      icon: <LayoutDashboard className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0" />,
      authorizedRoles: ['soc_analyst'],
      primaryRole: 'soc_analyst',
    },
    {
      id: 'strategies',
      label: 'Detection Strategy Analytics',
      description: 'Technique coverage & strategy blueprints',
      icon: <FileCode className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />,
      authorizedRoles: ['soc_analyst'],
      primaryRole: 'soc_analyst',
    },
    {
      id: 'analytics',
      label: 'Analytic Analytics',
      description: 'SIEM & EDR detection rules and coverage',
      icon: <TrendingUp className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />,
      authorizedRoles: ['soc_analyst'],
      primaryRole: 'soc_analyst',
    },
    {
      id: 'log_sources',
      label: 'Log Source Analytics',
      description: 'Telemetry data feeds & technique mappings',
      icon: <Server className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />,
      authorizedRoles: ['soc_analyst'],
      primaryRole: 'soc_analyst',
    },
    {
      id: 'data_components',
      label: 'Data Component Analytics',
      description: 'Observable telemetry elements & data context',
      icon: <Database className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0" />,
      authorizedRoles: ['soc_analyst'],
      primaryRole: 'soc_analyst',
    },
    {
      id: 'mitre_explorer',
      label: 'MITRE ATT&CK Explorer',
      description: 'Enterprise tactics, techniques & defenses',
      icon: <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-cyan-400 shrink-0" />,
      authorizedRoles: ['soc_analyst'],
      primaryRole: 'soc_analyst',
    },
    // IT Operations Three Dedicated Knowledge Modules
    {
      id: 'itops_overview',
      label: 'IT Operations Overview',
      description: 'Computing platform coverage & defensive posture',
      icon: <LayoutDashboard className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />,
      authorizedRoles: ['it_operations'],
      primaryRole: 'it_operations',
    },
    {
      id: 'itops_techniques',
      label: 'Technique & Platform Explorer',
      description: 'Techniques categorized by computing environment',
      icon: <Server className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />,
      authorizedRoles: ['it_operations'],
      primaryRole: 'it_operations',
    },
    {
      id: 'itops_mitigations',
      label: 'Mitigation Explorer',
      description: 'Preventative mitigations & protected techniques',
      icon: <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />,
      authorizedRoles: ['it_operations'],
      primaryRole: 'it_operations',
    },
    // Security Engineer Dedicated Modules
    {
      id: 'seceng_overview',
      label: 'Overview',
      description: 'MITRE technique & mitigation reference posture',
      icon: <LayoutDashboard className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />,
      authorizedRoles: ['security_engineer'],
      primaryRole: 'security_engineer',
    },
    {
      id: 'mitre',
      label: 'Threat Intelligence (MITRE ATT&CK)',
      description: 'Enterprise tactics, techniques & defenses',
      icon: <Layers className="w-4 h-4 text-blue-600 dark:text-cyan-400 shrink-0" />,
      authorizedRoles: ['security_engineer'],
      primaryRole: 'security_engineer',
    },
    // Operational Roles Navigation Modules
    {
      id: 'tasks',
      label: 'Incident Response Tasks',
      description: 'Authorized containment & recovery tasks',
      icon: <ClipboardList className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />,
      badgeCount: taskCount,
      authorizedRoles: ['it_operations'],
      primaryRole: 'it_operations',
    },
    {
      id: 'alerts',
      label: currentUser.role === 'it_operations' ? 'Scoped Incident Alerts' : 'Alert Triage Queue',
      description: 'Incoming alerts & telemetry evidence',
      icon: <AlertOctagon className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0" />,
      badgeCount: alertCount,
      authorizedRoles: ['soc_analyst', 'security_engineer', 'it_operations'],
    },
    {
      id: 'investigations',
      label: 'Deep Investigation',
      description: 'Forensic evidence & note correlation',
      icon: <Search className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" />,
      authorizedRoles: ['soc_analyst'],
    },
    {
      id: 'playbooks',
      label: 'Response Playbooks',
      description: 'Containment simulation SOPs',
      icon: <BookOpen className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />,
      authorizedRoles: ['soc_analyst'],
    },
    {
      id: 'audit',
      label: 'Containment Audit Trail',
      description: 'Tamper-evident log of response actions',
      icon: <FileText className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0" />,
      authorizedRoles: ['soc_analyst', 'security_engineer', 'it_operations', 'super_admin'],
    },
  ];

  // Filter items visible to current role
  const visibleNavItems = allNavItems.filter((item) =>
    item.authorizedRoles.includes(currentUser.role)
  );

  const isLive = (() => {
    try {
      const repoBundle = getRepositories();
      return Boolean(repoBundle.isLive);
    } catch {
      return false;
    }
  })();

  const COMPACT_ROLE_CODES: Record<UserRole, string> = {
    soc_analyst: 'SOC',
    security_engineer: 'ENG',
    it_operations: 'OPS',
    super_admin: 'ADM',
  };

  const handleSelectView = (view: WorkspaceView) => {
    onViewChange(view);
    if (onCloseMobile) {
      onCloseMobile();
    }
  };

  const renderSidebarContent = (isMobileDrawer: boolean) => (
    <div className="flex flex-col h-full bg-white/95 dark:bg-[#070914]/95 backdrop-blur-xl select-none">
      {/* Brand Identity Header (Option C: shown in collapsed desktop rail & mobile drawer; expanded desktop starts directly with ROLE WORKSPACE) */}
      {(isMobileDrawer || isCollapsed) && (
        <div
          className={`border-b border-slate-200/80 dark:border-purple-500/15 flex items-center ${
            isMobileDrawer
              ? 'px-3.5 py-2.5 pr-11'
              : 'py-2.5 px-2 justify-center'
          }`}
        >
          {isMobileDrawer ? (
            <BrandLogo variant="horizontal" size="sm" />
          ) : (
            <BrandLogo variant="emblem" size="sm" />
          )}
        </div>
      )}

      {/* Role Context Box */}
      <div
        className={`border-b border-slate-200/90 dark:border-purple-500/20 bg-slate-50/60 dark:bg-purple-950/20 ${
          isCollapsed ? 'p-2 flex flex-col items-center gap-1.5' : 'p-3.5'
        }`}
      >
        {isCollapsed ? (
          <>
            <span
              className="text-[9px] font-mono px-1.5 py-0.5 rounded font-bold bg-purple-50 text-purple-700 border border-purple-200 dark:bg-purple-950/80 dark:text-cyan-300 dark:border-purple-800 tracking-wider cursor-default"
              title={`${roleMeta.label} (${roleMeta.badge})`}
              aria-label={`${roleMeta.label} (${roleMeta.badge})`}
            >
              {COMPACT_ROLE_CODES[currentUser.role] || 'SOC'}
            </span>
            {onToggleCollapse && (
              <button
                onClick={onToggleCollapse}
                className="hidden md:flex p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-slate-800 transition cursor-pointer"
                title="Expand sidebar"
                aria-label="Expand sidebar"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            )}
          </>
        ) : (
          <>
            <div className="flex items-center justify-between gap-1">
              <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 dark:text-purple-300/80 font-bold truncate">
                ROLE WORKSPACE
              </span>
              <div className="flex items-center gap-1.5 shrink-0">
                <span className="text-[9px] font-mono px-2 py-0.5 rounded-full font-bold bg-purple-50 text-purple-700 border border-purple-200 dark:bg-purple-950/80 dark:text-cyan-300 dark:border-purple-800 whitespace-nowrap">
                  {roleMeta.badge}
                </span>
                {onToggleCollapse && (
                  <button
                    onClick={onToggleCollapse}
                    className="hidden md:flex p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-slate-800 transition cursor-pointer shrink-0"
                    title="Collapse sidebar"
                    aria-label="Collapse sidebar"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>

            <div className="mt-1.5 space-y-0.5">
              <p className="text-xs font-bold text-slate-900 dark:text-slate-100 font-heading tracking-tight truncate">
                {roleMeta.label}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug line-clamp-2 font-sans">
                {roleMeta.description}
              </p>
            </div>
          </>
        )}
      </div>

      {/* Navigation Items */}
      <nav className={`space-y-1.5 flex-1 overflow-y-auto ${isCollapsed ? 'p-2' : 'p-2.5'}`}>
        {!isCollapsed && (
          <div className="px-2 pt-1 pb-1.5 text-[10px] font-mono text-slate-400 dark:text-slate-500 uppercase tracking-wider font-bold truncate">
            OPERATIONAL MODULES
          </div>
        )}

        {visibleNavItems.map((item) => {
          const isActive = currentView === item.id;
          const isPrimary = item.primaryRole === currentUser.role;

          return (
            <button
              key={item.id}
              onClick={() => handleSelectView(item.id)}
              title={
                isCollapsed
                  ? `${item.label}${item.description ? ` — ${item.description}` : ''}${
                      typeof item.badgeCount === 'number' && item.badgeCount > 0 ? ` (${item.badgeCount})` : ''
                    }`
                  : undefined
              }
              aria-label={item.label}
              className={`w-full relative flex items-center rounded-xl transition-all text-xs cursor-pointer group ${
                isCollapsed ? 'justify-center p-2.5' : 'justify-between px-3 py-2.5 text-left'
              } ${
                isActive
                  ? 'bg-purple-50 dark:bg-purple-950/60 text-purple-700 dark:text-purple-200 font-semibold border border-purple-200/90 dark:border-purple-500/40 shadow-xs dark:shadow-[0_0_15px_rgba(147,51,234,0.15)]'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100/90 dark:hover:bg-purple-950/20 hover:text-slate-900 dark:hover:text-white border border-transparent'
              }`}
            >
              <div className={`flex items-center gap-2.5 min-w-0 ${isCollapsed ? 'justify-center' : ''}`}>
                <span
                  className={`shrink-0 transition-transform duration-200 ${
                    isActive ? 'scale-110' : 'group-hover:scale-105'
                  }`}
                >
                  {item.icon}
                </span>

                {!isCollapsed && (
                  <div className="truncate min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-medium">{item.label}</span>
                      {isPrimary && (
                        <span className="shrink-0 text-[8px] font-mono px-1 py-0.2 rounded-md bg-purple-100 text-purple-700 dark:bg-purple-900/60 dark:text-cyan-300 font-bold border border-purple-200 dark:border-purple-800">
                          PRIMARY
                        </span>
                      )}
                    </div>
                    <p className="text-[10px] text-slate-400 dark:text-slate-500 truncate font-normal leading-none mt-0.5">
                      {item.description}
                    </p>
                  </div>
                )}
              </div>

              {/* Notification Badge: Inline pill when expanded, top-right indicator when collapsed */}
              {typeof item.badgeCount === 'number' && item.badgeCount > 0 && (
                isCollapsed ? (
                  <span
                    className="absolute top-1 right-1.5 min-w-[14px] h-[14px] px-0.5 text-[8px] font-mono font-bold rounded-full bg-purple-600 dark:bg-cyan-400 text-white dark:text-slate-950 flex items-center justify-center shadow-xs ring-2 ring-white dark:ring-[#070914]"
                    title={`${item.badgeCount} notifications`}
                  >
                    {item.badgeCount > 99 ? '99+' : item.badgeCount}
                  </span>
                ) : (
                  <span
                    className={`text-[10px] font-mono px-2 py-0.5 rounded-full font-bold ml-2 shrink-0 ${
                      isActive
                        ? 'bg-purple-200/80 text-purple-900 dark:bg-purple-900/80 dark:text-purple-200'
                        : 'bg-slate-100 dark:bg-slate-800/80 text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {item.badgeCount}
                  </span>
                )
              )}
            </button>
          );
        })}
      </nav>

      {/* Streamlined Minimalist Provenance Indicator */}
      {(() => {
        const isThreatIntelView = [
          'mitre',
          'seceng_overview',
          'mitre_explorer',
          'strategies',
          'itops_techniques',
          'itops_mitigations',
        ].includes(currentView);

        return (
          <div
            className={`border-t border-slate-200/90 dark:border-purple-500/20 text-[10px] font-mono text-slate-500 dark:text-slate-400 ${
              isCollapsed ? 'p-2 flex items-center justify-center' : 'p-3 flex items-center justify-between'
            }`}
            title={`Repository Mode: ${isLive ? 'PostgreSQL RLS' : 'Local Demo'}`}
          >
            {!isCollapsed ? (
              <>
                <span className="text-slate-600 dark:text-slate-300 font-semibold truncate">KRYPTRION SOC</span>
                {isThreatIntelView && (
                  <span className="text-purple-600 dark:text-purple-400 shrink-0 font-medium">MITRE v14.1</span>
                )}
              </>
            ) : (
              <span className="mx-auto text-[9px] font-bold text-slate-400 truncate">
                {isThreatIntelView ? 'v14.1' : 'SOC'}
              </span>
            )}
          </div>
        );
      })()}
    </div>
  );

  return (
    <>
      {/* Desktop Persistent Sidebar */}
      <aside
        className={`hidden md:block shrink-0 transition-all duration-300 border-r border-slate-200/90 dark:border-purple-500/20 ${
          isCollapsed ? 'w-16' : 'w-64'
        }`}
      >
        {renderSidebarContent(false)}
      </aside>

      {/* Mobile Backdrop & Slide-out Drawer */}
      {isMobileOpen && (
        <div className="md:hidden fixed inset-0 z-50 flex">
          {/* Backdrop overlay */}
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-xs transition-opacity"
            onClick={onCloseMobile}
            aria-hidden="true"
          />

          {/* Drawer container */}
          <div className="relative w-72 max-w-[85vw] h-full shadow-2xl flex flex-col z-10 animate-in slide-in-from-left duration-200">
            {/* Close Button Header */}
            <div className="absolute top-3 right-3 z-20">
              <button
                onClick={onCloseMobile}
                className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white cursor-pointer"
                aria-label="Close menu"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            {renderSidebarContent(true)}
          </div>
        </div>
      )}
    </>
  );
};
