import React, { useState, useEffect } from 'react';
import { Menu, X, ArrowRight } from 'lucide-react';
import { ThemeToggle } from '../common/ThemeToggle';
import { BrandLogo } from '../common/BrandLogo';

export type PublicRoute =
  | 'home'
  | 'features'
  | 'about'
  | 'contact'
  | 'login'
  | 'register'
  | 'forgot-password'
  | 'reset-password';

interface PublicHeaderProps {
  currentRoute: PublicRoute;
  onNavigate: (route: PublicRoute) => void;
  onEnterApp?: () => void;
  isAuthenticated: boolean;
}

export const PublicHeader: React.FC<PublicHeaderProps> = ({
  currentRoute,
  onNavigate,
  onEnterApp,
  isAuthenticated,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [isScrolled, setIsScrolled] = useState(false);

  // Subtle scroll listener for sticky header transition
  useEffect(() => {
    const handleScroll = () => {
      const scrolled = window.scrollY > 12;
      setIsScrolled((prev) => (prev !== scrolled ? scrolled : prev));
    };

    handleScroll();
    window.addEventListener('scroll', handleScroll, { passive: true });
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  // Close mobile menu on Escape key
  useEffect(() => {
    if (!mobileMenuOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [mobileMenuOpen]);

  // Close mobile menu on route change
  useEffect(() => {
    setMobileMenuOpen(false);
  }, [currentRoute]);

  // Prevent background scrolling while mobile navigation menu is open
  useEffect(() => {
    if (mobileMenuOpen) {
      document.body.style.overflow = 'hidden';
    } else {
      document.body.style.overflow = '';
    }
    return () => {
      document.body.style.overflow = '';
    };
  }, [mobileMenuOpen]);

  const navLinks: Array<{ route: PublicRoute; label: string }> = [
    { route: 'home', label: 'Home' },
    { route: 'features', label: 'Features' },
    { route: 'about', label: 'About' },
    { route: 'contact', label: 'Contact' },
  ];

  const handleNav = (route: PublicRoute) => {
    onNavigate(route);
    setMobileMenuOpen(false);
  };

  const handleEnterAppMobile = () => {
    setMobileMenuOpen(false);
    onEnterApp?.();
  };

  return (
    <>
      <header
        className={`fixed top-0 left-0 right-0 w-full z-50 select-none transition-all duration-300 ${
          isScrolled
            ? 'bg-white/95 dark:bg-[#060814]/95 backdrop-blur-xl border-b border-slate-200/95 dark:border-purple-500/30 text-slate-800 dark:text-slate-100 shadow-md dark:shadow-[0_8px_30px_rgba(0,0,0,0.65)]'
            : 'bg-white/80 dark:bg-[#060814]/75 backdrop-blur-md border-b border-slate-200/60 dark:border-purple-500/15 text-slate-800 dark:text-slate-100 shadow-xs dark:shadow-[0_4px_20px_rgba(0,0,0,0.25)]'
        }`}
      >
      <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-2 lg:gap-4">
        {/* Brand with Cyber Aura */}
        <button
          type="button"
          className="flex items-center cursor-pointer group shrink-0 text-left focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-purple-500 rounded-lg"
          onClick={() => handleNav('home')}
          aria-label="KRYPTRION Home"
        >
          <BrandLogo variant="horizontal" size="md" />
        </button>

        {/* Desktop Navigation with Smooth Cyber Highlights */}
        <nav className="hidden md:flex items-center gap-0.5 lg:gap-1.5 text-xs font-sans font-medium">
          {navLinks.map((link) => {
            const isActive = currentRoute === link.route;
            return (
              <button
                key={link.route}
                onClick={() => handleNav(link.route)}
                className={`relative px-2.5 lg:px-3.5 py-1.5 rounded-lg whitespace-nowrap transition-all duration-200 cursor-pointer focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-purple-500 ${
                  isActive
                    ? 'text-purple-700 dark:text-purple-200 bg-purple-50/90 dark:bg-purple-950/60 font-semibold border border-purple-200/90 dark:border-purple-500/40 shadow-xs'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100/90 dark:hover:bg-slate-800/50'
                }`}
              >
                {link.label}
                {isActive && (
                  <span className="absolute bottom-0 left-2 right-2 h-0.5 bg-gradient-to-r from-purple-600 via-fuchsia-500 to-indigo-600 rounded-full shadow-[0_0_8px_rgba(147,51,234,0.4)]" />
                )}
              </button>
            );
          })}
        </nav>

        {/* Right Actions: Theme Toggle, Create Account & Sign In CTA */}
        <div className="hidden md:flex items-center gap-1.5 lg:gap-2.5 shrink-0">
          <ThemeToggle />

          {isAuthenticated ? (
            <button
              onClick={onEnterApp}
              className="inline-flex items-center gap-1.5 px-3 lg:px-4 py-2 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-[0_4px_14px_rgba(124,58,237,0.3)] hover:shadow-[0_6px_20px_rgba(124,58,237,0.45)] transition-all duration-300 cursor-pointer focus-visible:ring-2 focus-visible:ring-purple-400"
            >
              <span>Enter Workspace</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          ) : (
            <>
              <button
                onClick={() => handleNav('register')}
                className="px-2.5 lg:px-3 py-2 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 text-slate-700 dark:text-slate-200 hover:text-purple-700 dark:hover:text-purple-300 hover:bg-purple-50/80 dark:hover:bg-purple-950/40 transition-colors cursor-pointer"
              >
                Create Account
              </button>
              <button
                onClick={() => handleNav('login')}
                className="inline-flex items-center gap-1.5 px-3 lg:px-4 py-2 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white shadow-[0_4px_14px_rgba(124,58,237,0.3)] hover:shadow-[0_6px_20px_rgba(124,58,237,0.45)] transition-all duration-300 cursor-pointer focus-visible:ring-2 focus-visible:ring-purple-400"
              >
                <span>Sign In</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </>
          )}
        </div>

        {/* Mobile Hamburger Controls */}
        <div className="flex md:hidden items-center gap-2">
          <ThemeToggle />
          <button
            onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/80 border border-slate-200/90 dark:border-slate-800 transition-colors cursor-pointer focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-purple-500"
            aria-label="Toggle navigation menu"
            aria-expanded={mobileMenuOpen}
            aria-controls="public-mobile-nav"
          >
            {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {/* Mobile Backdrop Overlay for Click-Outside Dismissal */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 top-16 bg-slate-950/40 dark:bg-black/60 backdrop-blur-xs md:hidden z-40 transition-opacity duration-200"
          onClick={() => setMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Mobile Menu Dropdown with Viewport Constraint & Smooth Vertical Scroll */}
      {mobileMenuOpen && (
        <div
          id="public-mobile-nav"
          role="navigation"
          aria-label="Mobile Navigation"
          className="md:hidden absolute top-full left-0 right-0 w-full z-50 border-b border-slate-200 dark:border-purple-900/40 bg-white/98 dark:bg-[#070918]/98 backdrop-blur-2xl shadow-2xl max-h-[calc(100vh-4rem)] overflow-y-auto overscroll-contain animate-in fade-in slide-in-from-top-2 duration-200"
        >
          <div className="p-4 space-y-2 text-xs font-sans pb-8">
            <div className="px-2 pb-2 mb-2 border-b border-slate-200/80 dark:border-purple-900/30 flex items-center justify-between">
              <BrandLogo variant="horizontal" size="sm" />
              <span className="text-[10px] font-mono text-purple-600 dark:text-cyan-400 uppercase tracking-wider">
                NAVIGATION
              </span>
            </div>
            <div className="space-y-1">
              {navLinks.map((link) => {
                const isActive = currentRoute === link.route;
                return (
                  <button
                    key={link.route}
                    onClick={() => handleNav(link.route)}
                    className={`w-full min-h-[44px] flex items-center justify-between px-3.5 py-2.5 rounded-lg text-sm transition-all duration-200 cursor-pointer ${
                      isActive
                        ? 'bg-purple-50/95 dark:bg-purple-950/70 text-purple-700 dark:text-purple-200 font-bold border border-purple-200 dark:border-purple-800/80 shadow-xs'
                        : 'text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100/90 dark:hover:bg-slate-800/60 font-medium'
                    }`}
                  >
                    <span>{link.label}</span>
                    {isActive && (
                      <span className="w-1.5 h-1.5 rounded-full bg-purple-600 dark:bg-cyan-400 shadow-[0_0_6px_rgba(147,51,234,0.6)]" />
                    )}
                  </button>
                );
              })}
            </div>

            <div className="pt-3 border-t border-slate-200/90 dark:border-slate-800/80 space-y-2.5">
              {isAuthenticated ? (
                <button
                  onClick={handleEnterAppMobile}
                  className="w-full min-h-[44px] flex items-center justify-center gap-2 py-2.5 px-4 bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white rounded-lg font-bold text-xs shadow-[0_4px_14px_rgba(124,58,237,0.35)] transition-all cursor-pointer"
                >
                  <span>Enter SOC Workspace</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              ) : (
                <>
                  <button
                    onClick={() => handleNav('login')}
                    className="w-full min-h-[44px] flex items-center justify-center gap-2 py-2.5 px-4 bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white rounded-lg font-bold text-xs shadow-[0_4px_14px_rgba(124,58,237,0.35)] transition-all cursor-pointer"
                  >
                    <span>Sign In to Platform</span>
                    <ArrowRight className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => handleNav('register')}
                    className="w-full min-h-[44px] flex items-center justify-center py-2.5 px-4 bg-purple-50/90 dark:bg-purple-950/60 hover:bg-purple-100 dark:hover:bg-purple-900/40 text-purple-700 dark:text-purple-300 border border-purple-200 dark:border-purple-800/80 rounded-lg font-semibold text-xs transition-colors cursor-pointer"
                  >
                    Create Operator Account
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      )}
    </header>
    {/* Layout flow spacer matching header height (64px / h-16) to prevent content overlap and layout jumps */}
    <div className="h-16 w-full shrink-0 pointer-events-none" aria-hidden="true" />
  </>
  );
};

