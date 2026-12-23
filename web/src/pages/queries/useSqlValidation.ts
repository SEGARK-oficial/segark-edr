import { useCallback, useEffect, useRef, useState } from 'react';
import { huntApi, sqlIssueFrom, type HuntRunVariable, type HuntSqlIssue } from '../../api/hunt';
import type { SqlIssueMark } from './SqlEditor';

export interface Validation {
  state: 'idle' | 'checking' | 'ok' | 'error';
  issue?: HuntSqlIssue;
  /** The views the SQL reads and the variables the server found (the truth over the local scan). */
  views?: string[];
  found?: string[];
}

/**
 * Asks the server whether the SQL is valid (500 ms after the last keystroke). A 422 `sql_invalid` becomes an issue with
 * its line and column; any other failure is silent (the run will say it). `variables` is read when the call is made.
 * `reportIssue` shows what the run itself refused and drops the pending check of the same SQL: its late "valid" would
 * erase the error.
 */
export function useSqlValidation(sql: string, enabled: boolean, variables: () => HuntRunVariable[]) {
  const [validation, setValidation] = useState<Validation>({ state: 'idle' });
  const variablesRef = useRef(variables);
  variablesRef.current = variables;
  const cancelRef = useRef<() => void>(() => undefined);

  useEffect(() => {
    if (!enabled || !sql.trim()) {
      setValidation({ state: 'idle' });
      return;
    }
    const ctrl = new AbortController();
    setValidation((v) => ({ ...v, state: 'checking' }));
    const timer = window.setTimeout(() => {
      huntApi.validate({ sql, variables: variablesRef.current() }, ctrl.signal).then(
        (ok) => !ctrl.signal.aborted && setValidation({ state: 'ok', views: ok.views, found: ok.variables_found }),
        (err: unknown) => {
          if (ctrl.signal.aborted) return;
          const issue = sqlIssueFrom(err);
          setValidation(issue ? { state: 'error', issue } : { state: 'idle' });
        },
      );
    }, 500);
    const cancel = () => {
      window.clearTimeout(timer);
      ctrl.abort();
    };
    cancelRef.current = cancel;
    return cancel;
  }, [sql, enabled]);

  const reportIssue = useCallback((issue: HuntSqlIssue) => {
    cancelRef.current();
    setValidation({ state: 'error', issue });
  }, []);

  const issues: SqlIssueMark[] =
    validation.state === 'error' && validation.issue?.line
      ? [{ message: validation.issue.message, line: validation.issue.line, column: validation.issue.column ?? 1, length: validation.issue.token?.length }]
      : [];
  return { validation, reportIssue, issues };
}
