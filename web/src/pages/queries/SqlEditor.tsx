import { type CompletionContext, type CompletionResult } from '@codemirror/autocomplete';
import { HighlightStyle, syntaxHighlighting } from '@codemirror/language';
import { SQLDialect, SQLite, StandardSQL, sql, type SQLNamespace } from '@codemirror/lang-sql';
import { setDiagnostics, type Diagnostic } from '@codemirror/lint';
import { Compartment, EditorState, Prec } from '@codemirror/state';
import { EditorView, keymap } from '@codemirror/view';
import { tags } from '@lezer/highlight';
import { basicSetup } from 'codemirror';
import { forwardRef, useEffect, useImperativeHandle, useRef } from 'react';

/**
 * The SQL editor: CodeMirror 6 bundled with the console (no CDN, CSP `script-src 'self'`). Line numbers, SQL
 * highlighting, matching brackets, autocomplete from the schema (views and columns), `$$variables$$` and the functions
 * the server hints, and the server's diagnostics underlined where they are (the text is never touched).
 * Loaded lazily by the page: the editor is not part of the console's first download.
 */

/** A place in the text the validator complained about (1-based line and column). */
export interface SqlIssueMark {
  message: string;
  line: number;
  column: number;
  /** Length to underline; the token's when known, else the word under the position. */
  length?: number;
}

export interface SqlHints {
  /** Table (view) name → columns, for the autocomplete. */
  schema: Record<string, { name: string; detail?: string }[]>;
  functions: string[];
  /** `$$Name$$` of the query's variables, offered after `$$`. */
  variables: string[];
  dialect: 'clickhouse' | 'sqlite';
}

export interface SqlEditorHandle {
  /** Inserts at the cursor (replacing the selection) and keeps the focus in the editor. */
  insert: (text: string) => void;
  focus: () => void;
}

// ClickHouse is not one of CodeMirror's dialects: standard SQL plus what hunting queries use.
const CLICKHOUSE = SQLDialect.define({
  ...StandardSQL.spec,
  keywords: `${StandardSQL.spec.keywords ?? ''} prewhere final sample array limit by with totals rollup cube qualify`,
  backslashEscapes: true,
});

function dialectOf(name: SqlHints['dialect']): SQLDialect {
  return name === 'sqlite' ? SQLite : CLICKHOUSE;
}

// Colours come from the design tokens (both themes follow).
const highlight = HighlightStyle.define([
  { tag: tags.keyword, color: 'var(--primary)', fontWeight: '600' },
  { tag: [tags.string, tags.special(tags.string)], color: 'var(--success-fg)' },
  { tag: [tags.number, tags.bool, tags.null], color: 'var(--warning-fg)' },
  { tag: tags.comment, color: 'var(--text-muted)', fontStyle: 'italic' },
  { tag: [tags.function(tags.variableName), tags.standard(tags.name), tags.typeName], color: 'var(--info-fg)' },
  { tag: tags.operator, color: 'var(--text)' },
]);

const theme = EditorView.theme({
  '&': { backgroundColor: 'var(--surface)', color: 'var(--text)', fontSize: 'var(--fs-sm)' },
  '.cm-content': { fontFamily: 'var(--mono)', caretColor: 'var(--text)', padding: 'var(--space-2) 0' },
  '.cm-gutters': { backgroundColor: 'var(--surface-2)', color: 'var(--text-muted)', border: 'none', borderRight: '1px solid var(--border)' },
  // Translucent, so the selection under it stays visible (the focus ring is on the wrapper, queries.css).
  '.cm-activeLine': { backgroundColor: 'var(--hover-tint)' },
  '.cm-activeLineGutter': { backgroundColor: 'var(--hover-tint)' },
  '.cm-selectionBackground, &.cm-focused .cm-selectionBackground': { backgroundColor: 'var(--primary-soft)', outline: '1px solid var(--primary)' },
  '.cm-matchingBracket': { backgroundColor: 'var(--info-soft)', outline: '1px solid var(--info-border)' },
  '.cm-nonmatchingBracket': { backgroundColor: 'var(--danger-soft)', outline: '1px solid var(--danger-border)' },
  '.cm-tooltip': { backgroundColor: 'var(--surface)', color: 'var(--text)', border: '1px solid var(--border-strong)', borderRadius: 'var(--radius)' },
  '.cm-tooltip-autocomplete ul li[aria-selected]': { backgroundColor: 'var(--primary-soft)', color: 'var(--text)' },
  '.cm-completionDetail': { color: 'var(--text-muted)' },
  '.cm-lintRange-error': { textDecoration: 'underline wavy var(--danger-fg)', backgroundImage: 'none', paddingBottom: '1px' },
  '.cm-lint-marker-error': { content: '"!"' },
});

function toNamespace(schema: SqlHints['schema']): SQLNamespace {
  return Object.fromEntries(Object.entries(schema).map(([table, cols]) => [table, cols.map((c) => ({ label: c.name, detail: c.detail, type: 'property' }))]));
}

/** `$$Nome` → the variable names, closing the `$$`; plus the server's functions after a word. */
function extraSource(hints: SqlHints) {
  return (context: CompletionContext): CompletionResult | null => {
    const variable = context.matchBefore(/\$\$[^$\n]*/);
    if (variable) {
      return {
        from: variable.from + 2,
        options: hints.variables.map((name) => ({ label: name, apply: `${name}$$`, type: 'variable', detail: 'variável' })),
        validFor: /^[^$\n]*$/,
      };
    }
    const word = context.matchBefore(/[A-Za-z_][\w]*/);
    if (!word || (word.from === word.to && !context.explicit)) return null;
    return {
      from: word.from,
      options: hints.functions.map((f) => ({ label: f, type: 'function', apply: `${f}(` })),
      validFor: /^[\w]*$/,
    };
  };
}

function lineColumnToRange(state: EditorState, mark: SqlIssueMark): { from: number; to: number } {
  const lineNo = Math.min(Math.max(1, mark.line), state.doc.lines);
  const line = state.doc.line(lineNo);
  const from = Math.min(line.to, line.from + Math.max(0, mark.column - 1));
  let to = from + (mark.length ?? 0);
  if (!mark.length) {
    const rest = line.text.slice(from - line.from);
    const word = /^[\w$]+/.exec(rest);
    to = from + (word ? word[0].length : 1);
  }
  return { from, to: Math.min(Math.max(to, from + 1), Math.max(line.to, from + 1)) };
}

export const SqlEditor = forwardRef<
  SqlEditorHandle,
  {
    value: string;
    onChange: (value: string) => void;
    hints: SqlHints;
    issues: SqlIssueMark[];
    label: string;
    readOnly?: boolean;
    /** Ctrl/Cmd+Enter. */
    onRun?: () => void;
    /** The element that says what is wrong (linked to the text area while there is an error). */
    describedBy?: string;
    invalid?: boolean;
  }
>(function SqlEditor({ value, onChange, hints, issues, label, readOnly = false, onRun, describedBy, invalid = false }, ref) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onRunRef = useRef(onRun);
  onRunRef.current = onRun;
  const language = useRef(new Compartment());
  const access = useRef(new Compartment());
  const aria = useRef(new Compartment());

  useImperativeHandle(ref, () => ({
    insert: (text) => {
      const v = view.current;
      if (!v) return;
      const { from, to } = v.state.selection.main;
      v.dispatch({ changes: { from, to, insert: text }, selection: { anchor: from + text.length }, scrollIntoView: true });
      v.focus();
    },
    focus: () => view.current?.focus(),
  }));

  // Created once; the props below reconfigure it. The editor stays mounted while its tab is hidden.
  useEffect(() => {
    if (!host.current) return;
    const v = new EditorView({
      parent: host.current,
      state: EditorState.create({
        doc: value,
        extensions: [
          Prec.highest(
            keymap.of([
              {
                key: 'Mod-Enter',
                preventDefault: true,
                run: () => {
                  onRunRef.current?.();
                  return true;
                },
              },
            ]),
          ),
          basicSetup,
          theme,
          syntaxHighlighting(highlight),
          EditorView.lineWrapping,
          language.current.of([]),
          access.current.of([]),
          aria.current.of([]),
          EditorView.updateListener.of((u) => {
            if (u.docChanged) onChangeRef.current(u.state.doc.toString());
          }),
        ],
      }),
    });
    view.current = v;
    return () => {
      v.destroy();
      view.current = null;
    };
    // The document is set at creation; later changes go through the effects below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // The text changed from outside (another query, a restored draft, an insert): replace it, keeping the editor.
  useEffect(() => {
    const v = view.current;
    if (!v) return;
    const current = v.state.doc.toString();
    if (current !== value) v.dispatch({ changes: { from: 0, to: current.length, insert: value } });
  }, [value]);

  const hintsKey = JSON.stringify([hints.dialect, Object.keys(hints.schema).length, hints.functions.length, hints.variables]);
  useEffect(() => {
    const v = view.current;
    if (!v) return;
    const lang = sql({ dialect: dialectOf(hints.dialect), schema: toNamespace(hints.schema), upperCaseKeywords: true });
    // basicSetup already brings the autocompletion; the language's data only adds the sources.
    v.dispatch({ effects: language.current.reconfigure([lang, lang.language.data.of({ autocomplete: extraSource(hints) })]) });
    // `hintsKey` stands for the hints' content (a new object each render would reconfigure on every keystroke).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hintsKey]);

  useEffect(() => {
    const v = view.current;
    if (!v) return;
    v.dispatch({ effects: access.current.reconfigure([EditorState.readOnly.of(readOnly), EditorView.editable.of(!readOnly)]) });
  }, [readOnly]);

  useEffect(() => {
    const v = view.current;
    if (!v) return;
    const attrs: Record<string, string> = { 'aria-label': label };
    if (invalid) attrs['aria-invalid'] = 'true';
    if (describedBy && invalid) attrs['aria-describedby'] = describedBy;
    v.dispatch({ effects: aria.current.reconfigure(EditorView.contentAttributes.of(attrs)) });
  }, [label, invalid, describedBy]);

  const issuesKey = JSON.stringify(issues);
  useEffect(() => {
    const v = view.current;
    if (!v) return;
    const diagnostics: Diagnostic[] = issues.map((m) => ({ ...lineColumnToRange(v.state, m), severity: 'error', message: m.message }));
    v.dispatch(setDiagnostics(v.state, diagnostics));
    // `issuesKey` stands for the issues' content.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [issuesKey]);

  return <div ref={host} className="q-sql-editor" data-testid="sql-editor" />;
});

export default SqlEditor;

