/**
 * CyberOps SOC — AI Security Copilot Drawer
 *
 * Slide-over right drawer providing authenticated conversational AI advisory.
 * Backed authoritatively by POST /api/copilot/chat and GET /api/copilot/status.
 *
 * Security Invariants:
 * 1. Read-only advisory UI: never exposes buttons for autonomous containment or mutation.
 * 2. Mandatory human-in-the-loop verification badge on every AI response turn.
 * 3. Authoritative backend role boundaries: never fakes permissions or bypasses errors.
 * 4. Zero secret leakage: no client-side API keys or @google/genai imports.
 * 5. Automatic intent detection: no manual dropdown selection required.
 * 6. Dynamic active model display from server status.
 * 7. Safe React Markdown rendering with zero dangerouslySetInnerHTML.
 */

import React, { useState, useRef, useEffect } from 'react';
import {
  Bot,
  X,
  Send,
  AlertTriangle,
  Shield,
  Sparkles,
  RefreshCw,
  Trash2,
  Info,
  AlertCircle,
  Target,
  Layers,
  Wrench,
  Activity,
  Bookmark,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { isSupabaseConfigured } from '../../lib/supabaseClient';
import { UserRole, ROLE_METADATA } from '../../types/auth';
import { CopilotContextType } from '../../server/ai/types';
import { partitionCitationsBySource } from '../../server/ai/copilotResponseFormatter';
import { useCopilot } from '../../hooks/useCopilot';
import { CopilotApiError } from '../../services/copilotClientService';
import { CopilotMarkdown } from './CopilotMarkdown';

interface CopilotErrorPresentation {
  title: string;
  isTemporary: boolean;
}

export function getCopilotErrorPresentation(error: CopilotApiError): CopilotErrorPresentation {
  switch (error.code) {
    case 'RATE_LIMIT_EXCEEDED':
    case 'USER_CONCURRENCY_LIMIT_REACHED':
    case 'DUPLICATE_REQUEST_IN_FLIGHT':
      return { title: 'Request Temporarily Throttled', isTemporary: true };
    case 'QUOTA_EXHAUSTED':
      return { title: 'AI Service Quota Reached', isTemporary: false };
    case 'RAG_WARMING_UP':
    case 'RAG_READY_ERROR':
      return { title: 'Knowledge Service Starting Up', isTemporary: true };
    case 'CIRCUIT_OPEN':
    case 'COPILOT_UNAVAILABLE':
    case 'RAG_UNAVAILABLE':
    case 'UPSTREAM_UNAVAILABLE':
    case 'UPSTREAM_NETWORK_ERROR':
    case 'CONCURRENCY_LIMIT_REACHED':
    case 'NETWORK_FAILURE':
      return { title: 'AI Service Temporarily Unavailable', isTemporary: true };
    case 'MODEL_TIMEOUT':
    case 'RAG_TIMEOUT':
    case 'REQUEST_TIMEOUT':
      return { title: 'AI Service Timed Out', isTemporary: true };
    case 'UPSTREAM_BAD_GATEWAY':
    case 'RAG_MALFORMED_RESPONSE':
    case 'EMPTY_MODEL_RESPONSE':
    case 'EMPTY_RESPONSE':
      return { title: 'Temporary Upstream Response Error', isTemporary: true };
    case 'ACCESS_DENIED':
    case 'RAG_ACCESS_DENIED':
    case 'GEMINI_PERMISSION_DENIED':
    case 'ACCOUNT_NOT_APPROVED':
      return { title: 'Access Restricted', isTemporary: false };
    case 'UNAUTHENTICATED':
    case 'RAG_AUTH_FAILED':
    case 'GEMINI_AUTH_FAILED':
      return { title: 'Authentication Required', isTemporary: false };
    default:
      return { title: `Request Error: ${error.code}`, isTemporary: false };
  }
}

interface CopilotDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  defaultContextType?: CopilotContextType;
  defaultEntityId?: string;
}

const CONTEXT_LABELS: Record<CopilotContextType, { label: string; icon: React.FC<{ className?: string }> }> = {
  alert_triage: { label: 'Alert Triage', icon: Target },
  mitre_analysis: { label: 'MITRE Analysis', icon: Layers },
  remediation_task: { label: 'Remediation Task', icon: Wrench },
  platform_health: { label: 'Platform Health', icon: Activity },
  general_soc: { label: 'General SOC Advisory', icon: Shield },
};

/**
 * Formats model identifier string into a clean uppercase display name.
 * e.g. "gemini-3.1-flash-lite" -> "GEMINI 3.1 FLASH LITE"
 */
export function formatModelDisplayName(rawModel?: string): string {
  if (!rawModel) return 'GEMINI 3.1 FLASH LITE';
  return rawModel
    .replace(/_/g, ' ')
    .replace(/-/g, ' ')
    .toUpperCase();
}

const ROLE_PROMPT_SUGGESTIONS: Record<UserRole, { title: string; prompt: string; contextType?: CopilotContextType }[]> = {
  soc_analyst: [
    {
      title: 'Analyze command line artifacts',
      prompt: 'Analyze the process execution and command line artifacts in this alert to determine intent.',
      contextType: 'alert_triage',
    },
    {
      title: 'Recommend priority escalation',
      prompt: 'Based on the observed evidence and affected asset criticality, what priority should this alert be?',
      contextType: 'alert_triage',
    },
    {
      title: 'Triage checklist for PowerShell',
      prompt: 'Provide a structured triage checklist for investigating suspicious encoded PowerShell activity.',
      contextType: 'general_soc',
    },
  ],
  security_engineer: [
    {
      title: 'Analyze MITRE ATT&CK coverage',
      prompt: 'Analyze detection coverage and mitigation recommendations for technique T1059.001 (PowerShell).',
      contextType: 'mitre_analysis',
    },
    {
      title: 'Draft Sigma detection rule',
      prompt: 'Provide detection engineering guidance and Sigma rule logic for detecting base64 encoded command arguments.',
      contextType: 'mitre_analysis',
    },
    {
      title: 'Defense-in-depth gaps',
      prompt: 'Identify common defensive gaps across execution and persistence tactics in enterprise environments.',
      contextType: 'mitre_analysis',
    },
  ],
  it_operations: [
    {
      title: 'Host containment verification',
      prompt: 'What verification steps should IT Operations execute before re-enabling network connectivity on an isolated endpoint?',
      contextType: 'remediation_task',
    },
    {
      title: 'Remediation task checklist',
      prompt: 'What are the recommended recovery and patching steps for the assigned containment task?',
      contextType: 'remediation_task',
    },
    {
      title: 'Credential reset guidance',
      prompt: 'Best practices for securing service accounts after suspicious authentication anomalies.',
      contextType: 'general_soc',
    },
  ],
  super_admin: [
    {
      title: 'Platform governance health',
      prompt: 'Summarize system governance health, security audit integrity, and user authorization state.',
      contextType: 'platform_health',
    },
    {
      title: 'Access control compliance',
      prompt: 'Review role separation and least-privilege enforcement across operational workflows.',
      contextType: 'platform_health',
    },
    {
      title: 'Audit trail immutability',
      prompt: 'Confirm WORM audit log guarantees and compliance monitoring standards.',
      contextType: 'platform_health',
    },
  ],
};

export const CopilotDrawer: React.FC<CopilotDrawerProps> = ({
  isOpen,
  onClose,
  defaultContextType,
  defaultEntityId,
}) => {
  const { currentUser } = useAuth();
  const [inputText, setInputText] = useState('');
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const {
    messages,
    isLoading,
    loadingStatus,
    status,
    isCheckingStatus,
    statusError,
    entityId,
    sendMessage,
    clearMessages,
    refreshStatus,
  } = useCopilot({
    initialContextType: defaultContextType,
    initialEntityId: defaultEntityId,
  });

  const userRole = currentUser?.role || 'soc_analyst';
  const roleMeta = ROLE_METADATA[userRole];
  const suggestions = ROLE_PROMPT_SUGGESTIONS[userRole] || [];
  const isDemoModeActive = !isSupabaseConfigured();
  const isDemoModeAuthError = statusError?.code === 'DEMO_MODE_AUTHENTICATION_UNAVAILABLE';

  // Scroll to bottom on new messages
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isLoading]);

  // Focus input when opened
  useEffect(() => {
    if (isOpen) {
      setTimeout(() => inputRef.current?.focus(), 150);
    }
  }, [isOpen]);

  // Body scroll locking and Escape key listener when drawer is open
  useEffect(() => {
    if (!isOpen) return;
    const handleEscape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', handleEscape);
    return () => {
      document.body.style.overflow = '';
      window.removeEventListener('keydown', handleEscape);
    };
  }, [isOpen, onClose]);

  const handleSend = () => {
    if (!inputText.trim() || isLoading) return;
    sendMessage(inputText);
    setInputText('');
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 overflow-hidden bg-black/60 backdrop-blur-xs flex justify-end"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl h-full bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 flex flex-col shadow-2xl animate-in slide-in-from-right duration-200 text-slate-900 dark:text-slate-100"
        role="dialog"
        aria-label="KRYPTRION AI Copilot"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between bg-slate-50 dark:bg-slate-950/80">
          <div className="flex items-center space-x-3">
            <div className="p-2 rounded-lg bg-cyan-50 dark:bg-cyan-950 border border-cyan-200 dark:border-cyan-800/80 text-cyan-600 dark:text-cyan-400">
              <Bot className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white tracking-wide">
                  KRYPTRION COPILOT
                </h3>
                <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-cyan-100 dark:bg-cyan-900/60 text-cyan-800 dark:text-cyan-300 border border-cyan-200 dark:border-cyan-700/60">
                  {formatModelDisplayName(status?.model)}
                </span>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Operator: <span className="text-slate-800 dark:text-slate-300 font-mono">{currentUser?.callsign}</span> ({roleMeta.label})
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-1">
            <button
              onClick={refreshStatus}
              disabled={isCheckingStatus}
              title="Refresh status"
              className="p-1.5 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white rounded hover:bg-slate-200 dark:hover:bg-slate-800 transition-colors"
            >
              <RefreshCw className={`w-4 h-4 ${isCheckingStatus ? 'animate-spin text-cyan-600 dark:text-cyan-400' : ''}`} />
            </button>
            <button
              onClick={clearMessages}
              disabled={messages.length === 0}
              title="Clear conversation"
              className="p-1.5 text-slate-500 hover:text-rose-600 dark:text-slate-400 dark:hover:text-rose-400 rounded hover:bg-slate-200 dark:hover:bg-slate-800 transition-colors disabled:opacity-40"
            >
              <Trash2 className="w-4 h-4" />
            </button>
            <button
              onClick={onClose}
              title="Close Copilot"
              className="p-1.5 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white rounded hover:bg-slate-200 dark:hover:bg-slate-800 transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Operational Scope Banner (Read-Only Human Oversight Invariant) */}
        <div className="px-4 py-1.5 bg-slate-100 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800/80 flex items-center justify-between text-[11px]">
          <div className="flex items-center space-x-1.5 text-amber-700 dark:text-amber-400">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            <span className="font-medium">Read-Only Advisory</span>
            <span className="text-slate-500 dark:text-slate-400">• Human verification mandatory before action</span>
          </div>
          {entityId && (
            <div className="font-mono text-[10px] text-cyan-700 dark:text-cyan-300 bg-cyan-50 dark:bg-cyan-950/80 border border-cyan-200 dark:border-cyan-800/80 px-1.5 py-0.5 rounded">
              Active: {entityId}
            </div>
          )}
        </div>

        {/* Offline Demo Mode Guidance or Status Error Banner */}
        {(isDemoModeAuthError || (isDemoModeActive && statusError)) ? (
          <div className="px-4 py-2.5 bg-amber-50 dark:bg-amber-950/50 border-b border-amber-200 dark:border-amber-800/60 flex items-start space-x-2 text-amber-900 dark:text-amber-200 text-xs">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
            <div className="space-y-0.5">
              <p className="font-semibold">
                AI Copilot Offline (DEMO_MODE_AUTHENTICATION_UNAVAILABLE)
              </p>
              <p className="text-[11px] text-amber-800 dark:text-amber-300/90 leading-relaxed">
                Offline development demo mode does not provide server-verifiable session tokens. Live Supabase authentication with an approved operator account is required to query KRYPTRION Copilot.
              </p>
            </div>
          </div>
        ) : statusError ? (
          <div className="px-4 py-2 bg-rose-50 dark:bg-rose-950/50 border-b border-rose-200 dark:border-rose-800/60 flex items-start space-x-2 text-rose-800 dark:text-rose-300 text-xs">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <div>
              <p className="font-medium">Copilot Service Alert ({statusError.code})</p>
              <p className="text-[11px] text-rose-700 dark:text-rose-300/80">{statusError.message}</p>
            </div>
          </div>
        ) : null}

        {/* Messages Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {messages.length === 0 ? (
            <div className="h-full flex flex-col justify-center items-center text-center p-6 space-y-4">
              <div className="w-12 h-12 rounded-xl bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 flex items-center justify-center text-cyan-600 dark:text-cyan-400">
                <Sparkles className="w-6 h-6" />
              </div>
              <div className="max-w-md space-y-1">
                <h4 className="text-sm font-semibold text-slate-900 dark:text-white">How can I assist your investigation?</h4>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Ask about security alerts, MITRE ATT&CK techniques, containment tasks, or governance integrity.
                  Context and entities are detected automatically.
                </p>
              </div>

              {/* Suggestions */}
              {suggestions.length > 0 && (
                <div className="w-full max-w-md pt-3 space-y-2 text-left">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                    Recommended for {roleMeta.label}:
                  </p>
                  <div className="space-y-1.5">
                    {suggestions.map((s, idx) => (
                      <button
                        key={idx}
                        onClick={() => {
                          setInputText(s.prompt);
                          setTimeout(() => inputRef.current?.focus(), 50);
                        }}
                        className="w-full text-left p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800/60 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700/60 hover:border-cyan-500 dark:hover:border-cyan-600/60 text-xs text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-all flex items-start space-x-2 group cursor-pointer"
                      >
                        <Bot className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5 opacity-70 group-hover:opacity-100" />
                        <div>
                          <p className="font-medium text-slate-900 dark:text-slate-200 group-hover:text-cyan-600 dark:group-hover:text-cyan-300">{s.title}</p>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400 line-clamp-1">{s.prompt}</p>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            messages.map((msg) => {
              const isUser = msg.sender === 'user';
              const contextInfo = msg.contextType ? CONTEXT_LABELS[msg.contextType] : null;
              const ContextIcon = contextInfo?.icon;

              return (
                <div
                  key={msg.id}
                  className={`flex flex-col ${isUser ? 'items-end' : 'items-start'} space-y-1`}
                >
                  <div className="flex items-center space-x-2 text-[10px] text-slate-500 dark:text-slate-400 px-1">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      {isUser ? currentUser?.callsign || 'Operator' : 'KRYPTRION Copilot'}
                    </span>
                    <span>•</span>
                    <span>{new Date(msg.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>

                    {/* Detected Context & Entity Pill */}
                    {contextInfo && (
                      <span className="inline-flex items-center space-x-1 px-1.5 py-0.2 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 font-mono text-[9px] border border-slate-200 dark:border-slate-700">
                        {ContextIcon && <ContextIcon className="w-2.5 h-2.5 text-cyan-600 dark:text-cyan-400" />}
                        <span>{contextInfo.label}</span>
                        {msg.entityId && <span>: {msg.entityId}</span>}
                      </span>
                    )}

                    {/* Auto-detected intent confidence badge */}
                    {msg.detectedIntent && (
                      <span
                        className="text-[9px] font-mono text-cyan-700 dark:text-cyan-400 bg-cyan-50 dark:bg-cyan-950/70 border border-cyan-200 dark:border-cyan-800/60 px-1 py-0.2 rounded"
                        title={msg.detectedIntent.reason}
                      >
                        Auto-routed ({msg.detectedIntent.confidence})
                      </span>
                    )}
                  </div>

                  {/* Message Bubble */}
                  <div
                    className={`max-w-[90%] rounded-xl px-3.5 py-2.5 text-xs ${
                      isUser
                        ? 'bg-cyan-600 text-white rounded-tr-none'
                        : 'bg-slate-50 dark:bg-slate-800/90 text-slate-900 dark:text-slate-200 border border-slate-200 dark:border-slate-700/80 rounded-tl-none shadow-xs'
                    }`}
                  >
                    {isUser ? (
                      <p className="whitespace-pre-wrap leading-relaxed">{msg.text}</p>
                    ) : msg.error ? (() => {
                      const presentation = getCopilotErrorPresentation(msg.error);
                      const isTemp = presentation.isTemporary;
                      return (
                        <div
                          className={`space-y-1.5 ${
                            isTemp
                              ? 'text-amber-800 dark:text-amber-200'
                              : 'text-rose-700 dark:text-rose-300'
                          }`}
                        >
                          <div
                            className={`flex items-center space-x-1.5 font-semibold ${
                              isTemp
                                ? 'text-amber-700 dark:text-amber-300'
                                : 'text-rose-600 dark:text-rose-400'
                            }`}
                          >
                            {isTemp ? (
                              <AlertTriangle className="w-4 h-4 shrink-0" />
                            ) : (
                              <AlertCircle className="w-4 h-4 shrink-0" />
                            )}
                            <span>
                              {presentation.title} ({msg.error.code}
                              {msg.error.status > 0 ? ` • HTTP ${msg.error.status}` : ''})
                            </span>
                          </div>
                          <p
                            className={`text-[11px] leading-relaxed ${
                              isTemp
                                ? 'text-amber-800/90 dark:text-amber-200/90'
                                : 'text-rose-700/90 dark:text-rose-200/90'
                            }`}
                          >
                            {msg.error.code === 'DEMO_MODE_AUTHENTICATION_UNAVAILABLE'
                              ? 'Live Supabase authentication with an approved account is required. Local demo personas cannot bypass server-side verification.'
                              : msg.error.message}
                          </p>
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px]">
                            {msg.error.retryAfterSeconds && (
                              <span className="font-medium text-amber-700 dark:text-amber-300">
                                Retry after: {msg.error.retryAfterSeconds} seconds
                              </span>
                            )}
                            {msg.error.requestId && (
                              <span className="font-mono text-slate-500 dark:text-slate-400">
                                Ref: {msg.error.requestId}
                              </span>
                            )}
                          </div>
                        </div>
                      );
                    })() : (
                      <div className="space-y-2">
                        {/* Mandatory Human-in-the-Loop Verification Badge */}
                        <div className="flex items-center justify-between gap-2 pb-1.5 border-b border-slate-200 dark:border-slate-700/60">
                          <span className="inline-flex items-center gap-1 text-[9px] font-mono font-bold uppercase tracking-wider px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 border border-amber-300 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-700/70">
                            <Shield className="w-2.5 h-2.5 shrink-0" />
                            <span>AI ADVISORY — VERIFY BEFORE ACTION</span>
                          </span>
                        </div>

                        <CopilotMarkdown content={msg.text} />

                        {/* Evidence Citations Grouped by Source Type (Live Operational vs RAG Knowledge) */}
                        {msg.retrievedCitations && msg.retrievedCitations.length > 0 && (() => {
                          const { liveOperational, ragKnowledge } = partitionCitationsBySource(
                            msg.retrievedCitations
                          );
                          return (
                            <div className="pt-2 border-t border-slate-200 dark:border-slate-700/60 space-y-1.5">
                              <div className="flex items-center space-x-1 text-[10px] text-cyan-700 dark:text-cyan-400">
                                <Bookmark className="w-3 h-3" />
                                <span className="font-semibold uppercase tracking-wider">Grounding Evidence Citations:</span>
                              </div>
                              {liveOperational.length > 0 && (
                                <div className="space-y-1">
                                  <span className="block text-[9px] font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                                    Live Operational Evidence
                                  </span>
                                  <div className="flex flex-wrap gap-1.5">
                                    {liveOperational.map((citation, citIdx) => (
                                      <span
                                        key={`live-${citIdx}-${citation}`}
                                        className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/80 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800"
                                      >
                                        {citation}
                                      </span>
                                    ))}
                                  </div>
                                </div>
                              )}
                              {ragKnowledge.length > 0 && (
                                <div className="space-y-1">
                                  <span className="block text-[9px] font-semibold uppercase tracking-wider text-cyan-700 dark:text-cyan-400">
                                    Knowledge Base (RAG) Evidence
                                  </span>
                                  <div className="flex flex-wrap gap-1.5">
                                    {ragKnowledge.map((citation, citIdx) => (
                                      <span
                                        key={`rag-${citIdx}-${citation}`}
                                        className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-cyan-50 dark:bg-cyan-950/90 text-cyan-800 dark:text-cyan-300 border border-cyan-200 dark:border-cyan-800"
                                      >
                                        {citation}
                                      </span>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </div>
                          );
                        })()}

                        {/* Advisory Disclaimer */}
                        {msg.disclaimer && (
                          <div className="pt-2 border-t border-slate-200 dark:border-slate-700/60 text-[10px] text-slate-500 dark:text-slate-400 flex items-start space-x-1">
                            <Info className="w-3 h-3 shrink-0 mt-0.5 text-cyan-600 dark:text-cyan-400" />
                            <span>{msg.disclaimer}</span>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              );
            })
          )}

          {isLoading && (
            <div className="flex flex-col items-start space-y-1">
              <div className="flex items-center space-x-2 text-[10px] text-slate-400 px-1">
                <span className="font-medium text-slate-300">KRYPTRION Copilot</span>
                <span>•</span>
                <span className="font-mono text-cyan-400">
                  {loadingStatus === 'warming_up'
                    ? 'Starting knowledge service...'
                    : 'Retrieving knowledge & synthesizing advisory...'}
                </span>
              </div>
              <div className="bg-slate-800/90 border border-slate-700/80 rounded-xl rounded-tl-none px-4 py-3 text-xs text-slate-400 flex items-center space-x-2">
                <div
                  className={`w-2 h-2 rounded-full animate-ping ${
                    loadingStatus === 'warming_up' ? 'bg-amber-400' : 'bg-cyan-400'
                  }`}
                />
                <span className="text-slate-300 text-xs font-mono">
                  {loadingStatus === 'warming_up'
                    ? 'Waking up the knowledge service. This may take up to a minute.'
                    : 'Analyzing telemetry & ATT&CK knowledge base...'}
                </span>
              </div>
            </div>
          )}

          <div ref={messagesEndRef} />
        </div>

        {/* Input Bar */}
        <div className="p-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/80 space-y-2">
          <div className="relative flex items-center">
            <textarea
              ref={inputRef}
              rows={2}
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              onKeyDown={handleKeyDown}
              disabled={isLoading}
              placeholder={`Ask KRYPTRION Copilot (e.g. "Triage ALT-2026-1049" or "Mitigations for T1059.001")...`}
              className="w-full resize-none rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700/80 px-3 py-2 pr-12 text-xs text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-hidden focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 disabled:opacity-50"
            />
            <button
              onClick={handleSend}
              disabled={!inputText.trim() || isLoading}
              title="Send message (Enter)"
              className="absolute right-2 bottom-2 p-1.5 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white transition-colors disabled:opacity-40 disabled:hover:bg-cyan-600 cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="flex items-center justify-between text-[10px] text-slate-500">
            <span>Press Enter to send, Shift+Enter for newline</span>
            <span className="font-mono text-slate-500 dark:text-slate-400">Deterministic Least-Privilege RAG</span>
          </div>
        </div>
      </div>
    </div>
  );
};
