import { useCallback, useEffect, useState } from 'react';
import type { QueryDraft } from './model';

/**
 * The draft of a query being edited, kept in this tab's session storage (a reload or a trip to another page does not
 * lose it). Never data from the lake, never a secret: the analyst's own SQL text and metadata. Everything is wrapped:
 * storage can be blocked.
 */
const PREFIX = 'openedr.queries.draft.';

function read(key: string): QueryDraft | null {
  try {
    const raw = window.sessionStorage.getItem(PREFIX + key);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    return parsed && typeof parsed === 'object' && typeof (parsed as QueryDraft).sql === 'string' ? (parsed as QueryDraft) : null;
  } catch {
    return null;
  }
}

function write(key: string, draft: QueryDraft | null) {
  try {
    if (draft) window.sessionStorage.setItem(PREFIX + key, JSON.stringify(draft));
    else window.sessionStorage.removeItem(PREFIX + key);
  } catch {
    // storage blocked: the draft lives only on screen
  }
}

/** What each run of this tab ran with (its SQL and limit): the result can then say when the editor moved on. */
export function rememberRun(id: string, info: { sql: string; limit: number }) {
  try {
    window.sessionStorage.setItem(`openedr.queries.run.${id}`, JSON.stringify(info));
  } catch {
    // not remembered
  }
}

export function recallRun(id: string): { sql: string; limit: number } | null {
  try {
    const parsed: unknown = JSON.parse(window.sessionStorage.getItem(`openedr.queries.run.${id}`) ?? 'null');
    const p = parsed as { sql?: unknown; limit?: unknown } | null;
    return p && typeof p.sql === 'string' && typeof p.limit === 'number' ? { sql: p.sql, limit: p.limit } : null;
  } catch {
    return null;
  }
}

/**
 * `baseline`: the saved query as JSON (what "not dirty" is). Returns the draft to start from (a stored one when it
 * differs from the baseline), whether it was restored, and the writers.
 */
export function useDraftStore(key: string, baseline: string, initial: QueryDraft) {
  const [restoredDraft] = useState(() => {
    const stored = read(key);
    return stored && JSON.stringify(stored) !== baseline ? stored : null;
  });
  const [restored, setRestored] = useState(restoredDraft !== null);

  const save = useCallback((draft: QueryDraft) => write(key, draft), [key]);
  const clear = useCallback(() => {
    write(key, null);
    setRestored(false);
  }, [key]);

  // A baseline that moved (just saved) leaves nothing to restore.
  useEffect(() => {
    if (restored && restoredDraft && JSON.stringify(restoredDraft) === baseline) setRestored(false);
  }, [restored, restoredDraft, baseline]);

  return { start: restoredDraft ?? initial, restored, save, clear };
}
