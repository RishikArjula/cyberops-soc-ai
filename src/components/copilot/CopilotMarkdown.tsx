/**
 * CyberOps SOC — Safe Copilot Markdown Renderer
 *
 * Renders structured LLM output (headings, lists, blockquotes, code blocks,
 * bold/italic emphasis, and evidence citations) using pure React elements.
 *
 * Security Invariant:
 * ZERO usage of dangerouslySetInnerHTML or innerHTML.
 * All HTML tags/entities are rendered safely as text nodes or React components.
 */

import React from 'react';
import { cleanCopilotMarkdown } from '../../server/ai/copilotResponseFormatter';

interface CopilotMarkdownProps {
  content: string;
  className?: string;
}

export const CopilotMarkdown: React.FC<CopilotMarkdownProps> = ({ content, className = '' }) => {
  if (!content) return null;

  const lines = cleanCopilotMarkdown(content).split('\n');
  const elements: React.ReactNode[] = [];
  let inCodeBlock = false;
  let codeBlockLanguage = '';
  let codeBlockLines: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    // Code block boundary
    if (line.trim().startsWith('```')) {
      if (inCodeBlock) {
        // End of code block
        elements.push(
          <div key={`code-block-${i}`} className="my-2 rounded border border-gray-700 bg-gray-950 p-2 text-xs font-mono">
            {codeBlockLanguage && (
              <div className="mb-1 text-[10px] uppercase tracking-wider text-cyan-400 opacity-75">
                {codeBlockLanguage}
              </div>
            )}
            <pre className="overflow-x-auto text-gray-200">
              <code>{codeBlockLines.join('\n')}</code>
            </pre>
          </div>
        );
        inCodeBlock = false;
        codeBlockLanguage = '';
        codeBlockLines = [];
      } else {
        inCodeBlock = true;
        codeBlockLanguage = line.trim().replace(/^```/, '').trim();
        codeBlockLines = [];
      }
      continue;
    }

    if (inCodeBlock) {
      codeBlockLines.push(line);
      continue;
    }

    // Horizontal Rule
    if (/^---{3,}$/.test(line.trim())) {
      elements.push(<hr key={`hr-${i}`} className="my-2 border-gray-700" />);
      continue;
    }

    // Headings
    if (line.startsWith('### ')) {
      elements.push(
        <h4 key={`h4-${i}`} className="mt-3 mb-1 text-sm font-semibold text-cyan-300">
          {renderFormattedSpans(line.replace(/^###\s+/, ''))}
        </h4>
      );
      continue;
    }
    if (line.startsWith('## ')) {
      elements.push(
        <h3 key={`h3-${i}`} className="mt-3 mb-1 text-base font-semibold text-cyan-200 border-b border-gray-800 pb-0.5">
          {renderFormattedSpans(line.replace(/^##\s+/, ''))}
        </h3>
      );
      continue;
    }
    if (line.startsWith('# ')) {
      elements.push(
        <h2 key={`h2-${i}`} className="mt-3 mb-1 text-lg font-bold text-cyan-100">
          {renderFormattedSpans(line.replace(/^#\s+/, ''))}
        </h2>
      );
      continue;
    }

    // Blockquote
    if (line.startsWith('> ')) {
      elements.push(
        <blockquote key={`quote-${i}`} className="my-1.5 border-l-2 border-cyan-500 bg-gray-900/60 pl-2.5 py-1 text-xs text-gray-300 italic">
          {renderFormattedSpans(line.replace(/^>\s+/, ''))}
        </blockquote>
      );
      continue;
    }

    // Bullet lists
    if (/^\s*[-*]\s+/.test(line)) {
      const indentLevel = Math.floor(line.search(/\S/) / 2);
      const text = line.replace(/^\s*[-*]\s+/, '');
      elements.push(
        <li
          key={`li-${i}`}
          style={{ marginLeft: `${indentLevel * 12 + 12}px` }}
          className="my-0.5 list-disc text-xs text-gray-300"
        >
          {renderFormattedSpans(text)}
        </li>
      );
      continue;
    }

    // Numbered lists
    if (/^\s*\d+\.\s+/.test(line)) {
      const match = line.match(/^\s*(\d+)\.\s+(.*)$/);
      if (match) {
        const num = match[1];
        const text = match[2];
        elements.push(
          <div key={`num-${i}`} className="my-0.5 flex items-start gap-1.5 text-xs text-gray-300 pl-2">
            <span className="font-mono text-cyan-400 select-none">{num}.</span>
            <span>{renderFormattedSpans(text)}</span>
          </div>
        );
        continue;
      }
    }

    // Blank line
    if (!line.trim()) {
      elements.push(<div key={`blank-${i}`} className="h-1.5" />);
      continue;
    }

    // Standard paragraph
    elements.push(
      <p key={`p-${i}`} className="my-1 text-xs leading-relaxed text-gray-200">
        {renderFormattedSpans(line)}
      </p>
    );
  }

  // Handle trailing unclosed code block
  if (inCodeBlock && codeBlockLines.length > 0) {
    elements.push(
      <div key="code-block-trailing" className="my-2 rounded border border-gray-700 bg-gray-950 p-2 text-xs font-mono">
        <pre className="overflow-x-auto text-gray-200">
          <code>{codeBlockLines.join('\n')}</code>
        </pre>
      </div>
    );
  }

  return <div className={`space-y-0.5 ${className}`}>{elements}</div>;
};

/**
 * Splits inline text by Markdown formatting (code, citations, bold, italic)
 * and returns React elements.
 */
function renderFormattedSpans(text: string): React.ReactNode[] {
  if (!text) return [];

  // Match:
  // 1. Inline code: `code`
  // 2. Single bracketed citations: [KNOW-...], [ALERT-...], [TASK-...], [AUDIT-...], or [source.pdf (p. N)] (never concatenated)
  // 3. Bold: **text**
  // 4. Italic: *text*
  const pattern =
    /(`[^`]+`|\[(?:KNOW|ALERT|TASK|AUDIT)-[A-Za-z0-9._-]+\]|\[[^\[\],;]+\.pdf(?:\s*\(p\.\s*[A-Za-z0-9-]+\))?\]|\*\*[^*]+\*\*|\*[^*]+\*)/gi;
  const parts = text.split(pattern);

  return parts.map((part, idx) => {
    if (!part) return null;

    // Inline code
    if (part.startsWith('`') && part.endsWith('`') && part.length >= 2) {
      return (
        <code
          key={idx}
          className="mx-0.5 rounded bg-gray-900 border border-gray-700 px-1 py-0.5 text-[11px] font-mono text-cyan-300"
        >
          {part.slice(1, -1)}
        </code>
      );
    }

    // Citation badge (distinct Live Operational Evidence vs Knowledge Base RAG Evidence styling)
    if (
      /^\[(?:KNOW|ALERT|TASK|AUDIT)-[A-Za-z0-9._-]+\]$/.test(part) ||
      /^\[[^\[\],;]+\.pdf(?:\s*\(p\.\s*[A-Za-z0-9-]+\))?\]$/i.test(part)
    ) {
      const isLiveRecord = /^\[(?:ALERT|TASK|AUDIT)-/.test(part);
      return (
        <span
          key={idx}
          className={
            isLiveRecord
              ? 'mx-0.5 inline-flex items-center rounded border border-emerald-700/80 bg-emerald-950/70 px-1.5 py-0.2 text-[10px] font-mono font-medium text-emerald-300'
              : 'mx-0.5 inline-flex items-center rounded border border-cyan-800 bg-cyan-950/80 px-1.5 py-0.2 text-[10px] font-mono font-medium text-cyan-300'
          }
          title={`${isLiveRecord ? 'Live Operational Evidence' : 'Knowledge Base (RAG) Evidence'}: ${part.slice(1, -1)}`}
        >
          {part}
        </span>
      );
    }

    // Bold
    if (part.startsWith('**') && part.endsWith('**') && part.length >= 4) {
      return (
        <strong key={idx} className="font-semibold text-gray-100">
          {part.slice(2, -2)}
        </strong>
      );
    }

    // Italic
    if (part.startsWith('*') && part.endsWith('*') && part.length >= 2) {
      return (
        <em key={idx} className="italic text-gray-300">
          {part.slice(1, -1)}
        </em>
      );
    }

    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}
