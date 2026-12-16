import React, { useState, useEffect, useRef } from 'react';
import {
  Clock,
  LogOut,
  User,
  Globe,
  ChevronDown,
  CheckCircle2,
  Menu,
  KeyRound,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ROLE_METADATA, ROLE_PERMISSIONS, getEffectiveTitle, isValidPlatformUserId } from '../../types/auth';
import { ThemeToggle } from '../common/ThemeToggle';
import { BrandLogo } from '../common/BrandLogo';
import { formatTimeIST } from '../../utils/timeUtils';
import { getRepositories } from '../../repositories';

interface AppHeaderProps {
  alertCount: number;
  criticalCount: number;
  onExitToPublic: () => void;
  onNavigateToProfile?: () => void;
  onOpenChangePassword?: () => void;
  onToggleMobileSidebar?: () => void;
}

export const AppHeader: React.FC<AppHeaderProps> = ({
  alertCount,
  criticalCount,
  onExitToPublic,
  onNavigateToProfile,
  onOpenChangePassword,
  onToggleMobileSidebar,
}) => {
  const { currentUser, logout } = useAuth();
  const [istTime, setIstTime] = useState('');
  const [utcRefTime, setUtcRefTime] = useState('');
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);

  // Check active repository persistence mode authoritatively
  const isLive = (() => {
    try {
      const bundle = getRepositories();
      return Boolean(bundle.isLive);
    } catch {
      return false;
    }
  })();

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setIstTime(formatTimeIST(now));
      setUtcRefTime(now.toUTCString().slice(17, 25) + ' UTC');
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  // Keyboard accessibility and click-outside listener
  useEffect(() => {
    if (!userMenuOpen) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setUserMenuOpen(false);
        buttonRef.current?.focus();
      }
    };

    const handleClickOutside = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false);
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    document.addEventListener('mousedown', handleClickOutside);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, [userMenuOpen]);

  const handleSignOut = () => {
    setUserMenuOpen(false);
    logout();
    onExitToPublic();
  };

  const handleOpenProfile = () => {
    setUserMenuOpen(false);
    if (onNavigateToProfile) {
      onNavigateToProfile();
    }
  };

  const handleOpenChangePassword = () => {
    setUserMenuOpen(false);
    if (onOpenChangePassword) {
      onOpenChangePassword();
    }
  };

  const roleMeta = currentUser ? ROLE_METADATA[currentUser.role] : null;
  const permissions = currentUser ? (ROLE_PERMISSIONS[currentUser.role] || []) : [];

  return (
    <header className="bg-white/90 dark:bg-[#070914]/90 backdrop-blur-xl border-b border-slate-200/90 dark:border-purple-500/20 text-slate-800 dark:text-slate-100 sticky top-0 z-40 select-none shadow-xs dark:shadow-[0_4px_30px_rgba(0,0,0,0.5)] transition-colors">
      <div className="w-full px-4 sm:px-6 h-16 flex items-center justify-between gap-3">
        {/* Left: Mobile Menu Toggle & Brand */}
        <div className="flex items-center gap-3">
          {onToggleMobileSidebar && (
            <button
              onClick={onToggleMobileSidebar}
              className="md:hidden p-2 rounded-xl text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-purple-900/40 cursor-pointer transition"
              aria-label="Toggle navigation drawer"
            >
              <Menu className="w-5 h-5 text-purple-600 dark:text-cyan-400" />
            </button>
          )}

          <button
            type="button"
            onClick={onExitToPublic}
            className="flex items-center gap-2.5 cursor-pointer group text-left min-w-0 rounded-lg focus:outline-hidden focus:ring-2 focus:ring-purple-500/50"
            title={`KRYPTRION WORKSPACE — Return to Public Overview (${isLive ? 'PostgreSQL RLS' : 'Local Demo'})`}
            aria-label="KRYPTRION WORKSPACE — Return to Public Overview"
          >
            <BrandLogo
              variant="horizontal"
              size="md"
              badge="WORKSPACE"
              subtitle="AI Security Operations Platform"
              hideBadgeOnMobile
            />
          </button>
        </div>

        {/* Center: Operational IST Clock & Queue Status */}
        <div className="hidden lg:flex items-center gap-3 text-xs font-mono">
          {/* Operational IST Clock with UTC Reference Tooltip */}
          <div
            className="flex items-center gap-1.5 px-3 py-1 bg-slate-100/80 dark:bg-[#0c102a] rounded-full border border-slate-200 dark:border-purple-900/40 text-slate-700 dark:text-slate-300 shadow-xs cursor-default"
            title={`Application Clock: Asia/Kolkata (IST)\nUTC Reference: ${utcRefTime || 'Synchronizing...'}`}
          >
            <Clock className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
            <span className="font-semibold tracking-wide">{istTime || '--:--:-- IST'}</span>
          </div>

          {/* Operational Queue Counter - Hidden for super_admin who has zero alert permissions */}
          {currentUser?.role !== 'super_admin' && (
            <div className="flex items-center gap-2 px-3 py-1 bg-slate-100/80 dark:bg-[#0c102a] rounded-full border border-slate-200 dark:border-purple-900/40 text-slate-700 dark:text-slate-300 shadow-xs">
              <span className="text-slate-500 dark:text-slate-400 font-medium">
                {currentUser?.role === 'it_operations' ? 'ASSIGNED QUEUE:' : 'QUEUE:'}
              </span>
              <span className="text-slate-900 dark:text-slate-100 font-bold">{alertCount}</span>
              {criticalCount > 0 && (
                <span className="text-rose-600 dark:text-rose-400 font-bold bg-rose-50 dark:bg-rose-950/80 px-1.5 py-0.2 rounded-full border border-rose-200 dark:border-rose-800/80 text-[10px]">
                  {criticalCount} CRIT
                </span>
              )}
            </div>
          )}
        </div>

        {/* Right Tools: Theme Toggle & Profile Dropdown */}
        <div className="flex items-center gap-2.5">
          <ThemeToggle />

          {currentUser && (
            <div className="relative" ref={menuRef}>
              <button
                ref={buttonRef}
                type="button"
                id="user-menu-button"
                aria-expanded={userMenuOpen}
                aria-haspopup="true"
                aria-label="Account and user settings menu"
                onClick={() => setUserMenuOpen((prev) => !prev)}
                className="flex items-center gap-2 p-1.5 pr-2 rounded-xl bg-white/80 dark:bg-[#0c102a] border border-slate-200/90 dark:border-purple-900/40 hover:border-purple-400 dark:hover:border-purple-500/50 transition cursor-pointer text-left shadow-xs focus:outline-hidden focus:ring-2 focus:ring-purple-500/50"
              >
                <div className="w-7 h-7 rounded-lg bg-gradient-to-tr from-purple-600 to-indigo-600 text-white flex items-center justify-center font-mono text-xs font-bold overflow-hidden shrink-0 shadow-xs">
                  {currentUser.avatarUrl ? (
                    <img
                      src={currentUser.avatarUrl}
                      alt={currentUser.name}
                      onError={(e) => {
                        e.currentTarget.style.display = 'none';
                      }}
                      className="w-full h-full object-cover"
                    />
                  ) : (
                    currentUser.callsign ? currentUser.callsign.slice(0, 2) : 'OP'
                  )}
                </div>
                <div className="hidden sm:block text-xs">
                  <div className="font-bold text-slate-900 dark:text-slate-200 leading-tight">
                    {currentUser.name}
                  </div>
                  <div className="text-[10px] font-mono text-purple-600 dark:text-cyan-400 flex items-center gap-1">
                    {isValidPlatformUserId(currentUser.platformUserId) && (
                      <>
                        <span className="font-bold text-indigo-700 dark:text-cyan-300">{currentUser.platformUserId}</span>
                        <span>&bull;</span>
                      </>
                    )}
                    <span>{currentUser.callsign}</span>
                    <span>&bull;</span>
                    <span>{roleMeta?.label}</span>
                  </div>
                </div>
                <ChevronDown className={`w-3.5 h-3.5 text-slate-400 transition-transform duration-200 ${userMenuOpen ? 'rotate-180 text-purple-500' : ''}`} />
              </button>

              {/* Profile Dropdown Menu */}
              {userMenuOpen && (
                <div
                  role="menu"
                  aria-orientation="vertical"
                  aria-labelledby="user-menu-button"
                  className="absolute right-0 mt-2 w-80 bg-white/95 dark:bg-[#090d24]/95 backdrop-blur-2xl border border-slate-200/90 dark:border-purple-500/30 rounded-2xl shadow-2xl p-3.5 z-50 text-xs font-sans space-y-3"
                >
                  {/* Account Header */}
                  <div className="flex items-center gap-3 pb-3 border-b border-slate-100 dark:border-slate-800/80">
                    <div className="w-11 h-11 rounded-xl bg-gradient-to-tr from-purple-600 to-indigo-600 text-white flex items-center justify-center font-mono text-sm font-bold overflow-hidden shrink-0 shadow-md">
                      {currentUser.avatarUrl ? (
                        <img
                          src={currentUser.avatarUrl}
                          alt={currentUser.name}
                          onError={(e) => {
                            e.currentTarget.style.display = 'none';
                          }}
                          className="w-full h-full object-cover"
                        />
                      ) : (
                        currentUser.callsign ? currentUser.callsign.slice(0, 2) : 'OP'
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="font-bold text-slate-900 dark:text-slate-100 truncate text-sm">
                          {currentUser.name}
                        </span>
                        {isValidPlatformUserId(currentUser.platformUserId) && (
                          <span className="px-1.5 py-0.5 text-[10px] font-mono font-bold rounded bg-indigo-50 text-indigo-800 border border-indigo-200 dark:bg-indigo-950 dark:text-cyan-300 dark:border-indigo-800 shrink-0">
                            {currentUser.platformUserId}
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-purple-600 dark:text-cyan-400 truncate">
                        {currentUser.callsign} &bull; {currentUser.email}
                      </div>
                      <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                        {getEffectiveTitle(currentUser)}
                      </div>
                    </div>
                  </div>

                  {/* Primary Actions: My Profile & Change Password */}
                  <div className="space-y-1.5">
                    <button
                      type="button"
                      role="menuitem"
                      onClick={handleOpenProfile}
                      className="w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl bg-purple-50/70 dark:bg-purple-950/40 hover:bg-purple-100 dark:hover:bg-purple-900/60 text-purple-700 dark:text-purple-300 transition text-xs font-medium cursor-pointer border border-purple-200/70 dark:border-purple-800/50"
                    >
                      <User className="w-4 h-4 shrink-0 text-purple-600 dark:text-cyan-400" />
                      <div className="text-left flex-1">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">My Operator Profile</div>
                        <div className="text-[10px] text-purple-600/80 dark:text-slate-400 font-normal">
                          View operational identity & credentials
                        </div>
                      </div>
                    </button>

                    {onOpenChangePassword && (
                      <button
                        type="button"
                        role="menuitem"
                        onClick={handleOpenChangePassword}
                        className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl bg-slate-50/90 dark:bg-[#0c102a] hover:bg-purple-50 dark:hover:bg-purple-950/50 text-slate-700 dark:text-slate-200 transition text-xs font-medium cursor-pointer border border-slate-200/80 dark:border-purple-900/40"
                      >
                        <KeyRound className="w-4 h-4 shrink-0 text-purple-600 dark:text-cyan-400" />
                        <div className="text-left flex-1">
                          <div className="font-semibold text-slate-900 dark:text-slate-100">Change Password</div>
                          <div className="text-[10px] text-slate-500 dark:text-slate-400 font-normal">
                            Update your current account password
                          </div>
                        </div>
                      </button>
                    )}
                  </div>

                  {/* Role & Permissions Summary */}
                  <div className="p-3 bg-slate-50/90 dark:bg-[#060814]/80 rounded-xl border border-slate-200/80 dark:border-purple-900/40 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-slate-500 dark:text-slate-400 uppercase text-[10px] font-bold tracking-wider">
                        Role & Security Tier
                      </span>
                      <span className="text-[9px] font-mono font-bold px-2 py-0.5 rounded-full bg-purple-100 text-purple-700 dark:bg-purple-950 dark:text-cyan-300 border border-purple-200 dark:border-cyan-800">
                        {roleMeta?.badge}
                      </span>
                    </div>

                    <p className="text-[11px] text-slate-700 dark:text-slate-300 font-medium leading-tight">
                      {roleMeta?.label}
                    </p>
                    <p className="text-[10px] text-slate-500 dark:text-slate-400 line-clamp-2 leading-relaxed">
                      {roleMeta?.description}
                    </p>

                    <div className="pt-1.5 flex items-center justify-between text-[10px] font-mono border-t border-slate-200/60 dark:border-slate-800/80">
                      <span className="text-emerald-600 dark:text-emerald-400 flex items-center gap-1 font-semibold">
                        <CheckCircle2 className="w-3 h-3" />
                        {permissions.length} Granted RBAC Rules
                      </span>
                      <button
                        type="button"
                        onClick={handleOpenProfile}
                        className="text-purple-600 dark:text-cyan-400 hover:underline cursor-pointer"
                      >
                        Inspect &rarr;
                      </button>
                    </div>
                  </div>

                  {/* Navigation Actions (Requirement 6: Visit Public Website above Sign Out without signing out) */}
                  <div className="pt-1.5 flex flex-col gap-1 border-t border-slate-100 dark:border-slate-800 text-xs font-sans">
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setUserMenuOpen(false);
                        onExitToPublic();
                      }}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300 transition flex items-center gap-2.5 cursor-pointer font-medium"
                    >
                      <Globe className="w-4 h-4 text-purple-600 dark:text-cyan-400 shrink-0" />
                      <span>Visit Public Website</span>
                    </button>

                    <button
                      type="button"
                      role="menuitem"
                      onClick={handleSignOut}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-rose-50 dark:hover:bg-rose-950/70 text-rose-600 dark:text-rose-400 transition flex items-center gap-2.5 cursor-pointer font-medium"
                    >
                      <LogOut className="w-4 h-4 text-rose-500 shrink-0" />
                      <span>Sign Out</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
