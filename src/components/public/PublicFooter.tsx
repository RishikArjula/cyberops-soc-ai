import React from 'react';
import { CheckCircle2 } from 'lucide-react';
import { PublicRoute } from './PublicHeader';
import { BrandLogo } from '../common/BrandLogo';

interface PublicFooterProps {
  onNavigate: (route: PublicRoute) => void;
}

export const PublicFooter: React.FC<PublicFooterProps> = ({ onNavigate }) => {
  return (
    <footer className="bg-white/90 dark:bg-[#050713]/90 border-t border-slate-200/90 dark:border-purple-500/20 text-slate-600 dark:text-slate-400 text-xs font-sans select-none transition-colors backdrop-blur-xl">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 py-12 space-y-10">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-8 lg:gap-10">
          {/* Brand Col */}
          <div className="space-y-3 sm:col-span-2 lg:col-span-1">
            <BrandLogo variant="horizontal" size="md" />
            <p className="text-[11px] font-semibold text-purple-700 dark:text-cyan-400">
              See the Threat. Understand the Risk. Respond Smarter.
            </p>
            <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed font-sans">
              Kryptrion is an enterprise AI Security Operations platform engineered for real-time alert triage, automated threat intelligence correlation, and proactive incident response. Empower your SOC team to accelerate investigation cycles, eliminate alert fatigue, and strengthen cyber defense with zero-trust governance.
            </p>
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-purple-50/80 dark:bg-purple-950/60 border border-purple-200/90 dark:border-purple-800/60 text-[10px] font-mono text-purple-700 dark:text-cyan-300" title="Platform Release v1.4.1 (Prototype UI System v2.0)">
              <span>Platform v1.4.1 &bull; Prototype UI v2.0</span>
            </div>
          </div>

          {/* Nav Links */}
          <div className="space-y-2.5">
            <h4 className="text-[11px] font-mono font-bold uppercase text-slate-900 dark:text-slate-200 tracking-wider">
              Platform Navigation
            </h4>
            <ul className="space-y-2 text-[11px]">
              <li>
                <button
                  type="button"
                  onClick={() => onNavigate('home')}
                  className="text-slate-600 dark:text-slate-400 hover:text-purple-700 dark:hover:text-cyan-300 transition-colors cursor-pointer text-left focus-visible:outline-hidden focus-visible:ring-1 focus-visible:ring-purple-400 rounded-sm"
                >
                  Platform Home
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onNavigate('features')}
                  className="text-slate-600 dark:text-slate-400 hover:text-purple-700 dark:hover:text-cyan-300 transition-colors cursor-pointer text-left focus-visible:outline-hidden focus-visible:ring-1 focus-visible:ring-purple-400 rounded-sm"
                >
                  Capabilities &amp; Features
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onNavigate('about')}
                  className="text-slate-600 dark:text-slate-400 hover:text-purple-700 dark:hover:text-cyan-300 transition-colors cursor-pointer text-left focus-visible:outline-hidden focus-visible:ring-1 focus-visible:ring-purple-400 rounded-sm"
                >
                  About &amp; Principles
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onNavigate('contact')}
                  className="text-slate-600 dark:text-slate-400 hover:text-purple-700 dark:hover:text-cyan-300 transition-colors cursor-pointer text-left focus-visible:outline-hidden focus-visible:ring-1 focus-visible:ring-purple-400 rounded-sm"
                >
                  Contact &amp; Inquiries
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onNavigate('login')}
                  className="text-slate-600 dark:text-slate-400 hover:text-purple-700 dark:hover:text-cyan-300 transition-colors cursor-pointer text-left font-medium focus-visible:outline-hidden focus-visible:ring-1 focus-visible:ring-purple-400 rounded-sm"
                >
                  Secure Workspace Login
                </button>
              </li>
            </ul>
          </div>

          {/* Operational Domains */}
          <div className="space-y-2.5">
            <h4 className="text-[11px] font-mono font-bold uppercase text-slate-900 dark:text-slate-200 tracking-wider">
              Operational Roles
            </h4>
            <ul className="space-y-2 text-[11px] text-slate-600 dark:text-slate-400">
              <li className="flex flex-col">
                <span className="font-semibold text-slate-800 dark:text-slate-200">SOC Analyst</span>
                <span className="text-[10px] text-slate-500 dark:text-slate-400">Triage Queue &amp; Deep Investigation</span>
              </li>
              <li className="flex flex-col">
                <span className="font-semibold text-slate-800 dark:text-slate-200">Security Engineer</span>
                <span className="text-[10px] text-slate-500 dark:text-slate-400">MITRE Matrix &amp; Sigma Rule Tuning</span>
              </li>
              <li className="flex flex-col">
                <span className="font-semibold text-slate-800 dark:text-slate-200">IT Operations</span>
                <span className="text-[10px] text-slate-500 dark:text-slate-400">Remediation Tasks &amp; Host Containment</span>
              </li>
              <li className="flex flex-col">
                <span className="font-semibold text-slate-800 dark:text-slate-200">Super Admin</span>
                <span className="text-[10px] text-slate-500 dark:text-slate-400">User Governance &amp; Platform Health</span>
              </li>
            </ul>
          </div>

          {/* Architectural Guarantees */}
          <div className="space-y-2.5">
            <h4 className="text-[11px] font-mono font-bold uppercase text-slate-900 dark:text-slate-200 tracking-wider">
              Guarantees &amp; Integrity
            </h4>
            <ul className="space-y-2 text-[11px] text-slate-600 dark:text-slate-400">
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 dark:text-cyan-400 shrink-0 mt-0.5" />
                <span>Deterministic rule scoring</span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 dark:text-cyan-400 shrink-0 mt-0.5" />
                <span>Peer-approved containment</span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 dark:text-cyan-400 shrink-0 mt-0.5" />
                <span>Tamper-evident audit ledger</span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 dark:text-cyan-400 shrink-0 mt-0.5" />
                <span>Role-isolated views &amp; actions</span>
              </li>
            </ul>
          </div>
        </div>

        <div className="pt-8 border-t border-slate-200/80 dark:border-purple-900/30 flex flex-col sm:flex-row items-center justify-between gap-3 text-[11px] text-slate-500 dark:text-slate-500">
          <div>
            &copy; {new Date().getFullYear()} KRYPTRION. AI Security Operations Platform.
          </div>
          <div className="flex items-center gap-4 font-mono text-[10px] flex-wrap justify-center sm:justify-end">
            <span>MITRE ATT&amp;CK v14.1</span>
            <span>&bull;</span>
            <span>DETERMINISTIC TRIAGE</span>
            <span>&bull;</span>
            <span>ROLE-ISOLATED RBAC</span>
          </div>
        </div>
      </div>
    </footer>
  );
};
