import type { AiFixPrompt, AiPromptTool } from '@webguard/core';
import { useEffect, useId, useRef, useState, useSyncExternalStore } from 'react';
import { BusyLabel } from '../States';
import { createPortal } from 'react-dom';
import { ApiError } from '../../api/client';

export const AI_TOOLS: Array<{ id: AiPromptTool; label: string }> = [
  { id: 'generic', label: 'Any AI agent' },
  { id: 'claude-code', label: 'Claude Code' },
  { id: 'copilot', label: 'GitHub Copilot' },
  { id: 'cursor', label: 'Cursor' },
  { id: 'chatgpt', label: 'ChatGPT' },
];

// The chosen tool is a per-viewer convenience: remembered in localStorage and shared by every
// prompt button on the page (so the pickers never disagree).
const STORAGE_KEY = 'webguard.aiPromptTool';
const listeners = new Set<() => void>();
let current: AiPromptTool = (() => {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    return AI_TOOLS.some((t) => t.id === saved) ? (saved as AiPromptTool) : 'generic';
  } catch {
    return 'generic';
  }
})();
export function setAiTool(tool: AiPromptTool) {
  current = tool;
  try {
    window.localStorage.setItem(STORAGE_KEY, tool);
  } catch {
    // storage unavailable (private mode): keep it for this page only
  }
  listeners.forEach((l) => l());
}
export function useAiTool(): [AiPromptTool, (t: AiPromptTool) => void] {
  const tool = useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => current,
  );
  return [tool, setAiTool];
}

export const AI_PROMPT_NOTE =
  'For pasting into an external AI coding agent. SAFER builds it from the scan results; it doesn’t run any AI itself, and secret values are redacted.';

type State =
  | { kind: 'idle' }
  | { kind: 'loading' }
  | { kind: 'copied'; prompt: AiFixPrompt }
  | { kind: 'ready'; prompt: AiFixPrompt; copyFailed: boolean }
  | { kind: 'error'; message: string };

/**
 * Fetches a prompt (per finding, file, or severity) for the selected tool and copies it. When
 * the clipboard isn't available, or on request, the prompt opens in a dialog to copy by hand.
 */
export function AiPromptButton({
  label,
  load,
  showPicker = true,
  showNote = true,
  className = 'btn btn-secondary',
}: {
  label: string;
  load: (tool: AiPromptTool) => Promise<AiFixPrompt>;
  showPicker?: boolean;
  showNote?: boolean;
  className?: string;
}) {
  const [tool, setToolChoice] = useAiTool();
  const [state, setState] = useState<State>({ kind: 'idle' });
  const [viewing, setViewing] = useState<AiFixPrompt | null>(null);
  const pickerId = useId();
  const noteId = useId();

  useEffect(() => {
    if (state.kind !== 'copied') return;
    const t = setTimeout(
      () =>
        setState((s) =>
          s.kind === 'copied' ? { kind: 'ready', prompt: s.prompt, copyFailed: false } : s,
        ),
      2500,
    );
    return () => clearTimeout(t);
  }, [state]);

  // A different tool means a different prompt.
  useEffect(() => setState({ kind: 'idle' }), [tool]);

  const fetchPrompt = async (): Promise<AiFixPrompt | null> => {
    setState({ kind: 'loading' });
    try {
      return await load(tool);
    } catch (err) {
      setState({
        kind: 'error',
        message: err instanceof ApiError ? err.message : 'Could not build the prompt.',
      });
      return null;
    }
  };

  const copy = async () => {
    const prompt = await fetchPrompt();
    if (!prompt) return;
    try {
      await navigator.clipboard.writeText(prompt.prompt);
      setState({ kind: 'copied', prompt });
    } catch {
      // No clipboard access (permissions, insecure context): show it to copy by hand.
      setState({ kind: 'ready', prompt, copyFailed: true });
      setViewing(prompt);
    }
  };

  const view = async () => {
    const prompt =
      state.kind === 'copied' || state.kind === 'ready' ? state.prompt : await fetchPrompt();
    if (!prompt) return;
    if (state.kind !== 'copied') setState({ kind: 'ready', prompt, copyFailed: false });
    setViewing(prompt);
  };

  const prompt = state.kind === 'copied' || state.kind === 'ready' ? state.prompt : null;

  return (
    <div className="ai-prompt">
      <div className="ai-prompt-row">
        {showPicker && (
          <label className="ai-prompt-tool" htmlFor={pickerId}>
            <span className="visually-hidden">AI tool</span>
            <select
              id={pickerId}
              value={tool}
              onChange={(e) => setToolChoice(e.target.value as AiPromptTool)}
              aria-label="AI tool the prompt is worded for"
            >
              {AI_TOOLS.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.label}
                </option>
              ))}
            </select>
          </label>
        )}
        <button
          type="button"
          className={className}
          onClick={() => void copy()}
          disabled={state.kind === 'loading'}
          aria-describedby={showNote ? noteId : undefined}
        >
          {state.kind === 'loading' ? (
            <BusyLabel>Building prompt…</BusyLabel>
          ) : state.kind === 'copied' ? (
            'Copied ✓'
          ) : (
            label
          )}
        </button>
        <button
          type="button"
          className="btn btn-small btn-ghost"
          onClick={() => void view()}
          disabled={state.kind === 'loading'}
        >
          View prompt
        </button>
      </div>
      <span className="visually-hidden" role="status" aria-live="polite">
        {state.kind === 'copied' ? 'Prompt copied to clipboard' : ''}
      </span>
      {state.kind === 'error' && (
        <p className="form-error small" role="alert">
          {state.message}
        </p>
      )}
      {prompt?.truncated && (
        <p className="muted small" data-testid="prompt-truncated">
          Includes {prompt.includedFindings} of {prompt.totalFindings} findings. Fix these, re-scan,
          then copy again for the rest.
        </p>
      )}
      {showNote && (
        <p className="muted small ai-prompt-note" id={noteId}>
          {AI_PROMPT_NOTE}
        </p>
      )}
      {viewing && (
        <PromptDialog
          prompt={viewing}
          copyFailed={state.kind === 'ready' && state.copyFailed}
          onClose={() => setViewing(null)}
        />
      )}
    </div>
  );
}

/** The prompt in a dialog, selectable, for when the clipboard isn't available. */
export function PromptDialog({
  prompt,
  copyFailed,
  onClose,
}: {
  prompt: AiFixPrompt;
  copyFailed: boolean;
  onClose: () => void;
}) {
  const titleId = useId();
  const textRef = useRef<HTMLTextAreaElement>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    textRef.current?.focus();
    textRef.current?.select();
    return () => opener?.focus?.();
  }, []);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(prompt.prompt);
      setCopied(true);
    } catch {
      textRef.current?.select();
    }
  };

  return createPortal(
    <div
      className="viewer-backdrop prompt-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="prompt-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            // Don't also close a dialog underneath (e.g. the file viewer).
            e.stopPropagation();
            onClose();
          }
        }}
      >
        <header className="prompt-dialog-head">
          <div>
            <h2 id={titleId}>{prompt.title}</h2>
            <p className="muted small">
              AI fix prompt · {AI_TOOLS.find((t) => t.id === prompt.tool)?.label ?? prompt.tool}
              {prompt.scope !== 'finding' &&
                ` · ${prompt.includedFindings} of ${prompt.totalFindings} findings`}
            </p>
          </div>
          <button type="button" className="btn btn-small btn-secondary" onClick={onClose}>
            Close <span aria-hidden="true">✕</span>
          </button>
        </header>
        {copyFailed && (
          <p className="notice small" role="note">
            Your browser didn’t allow copying automatically. The prompt is selected below: press
            Ctrl+C (⌘C on a Mac).
          </p>
        )}
        <textarea
          ref={textRef}
          className="prompt-text mono"
          readOnly
          value={prompt.prompt}
          aria-label="Prompt text"
          spellCheck={false}
        />
        <footer className="prompt-dialog-foot">
          <p className="muted small">{AI_PROMPT_NOTE}</p>
          <button type="button" className="btn btn-primary" onClick={() => void copy()}>
            {copied ? 'Copied ✓' : 'Copy prompt'}
          </button>
        </footer>
      </div>
    </div>,
    document.body,
  );
}
