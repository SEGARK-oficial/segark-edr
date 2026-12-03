import { useCallback, useRef } from 'react';

/** The visible text of a column header; null for a header that is only for screen readers (actions). */
function headerText(th: Element): string | null {
  const hiddenOnly = th.children.length === 1 && th.firstElementChild?.classList.contains('sr-only') && !th.firstChild?.nodeValue?.trim();
  if (hiddenOnly) return null;
  const text = th.textContent?.trim() ?? '';
  return text || null;
}

function label(table: HTMLTableElement): void {
  const headers = Array.from(table.querySelectorAll('thead th')).map(headerText);
  for (const row of Array.from(table.tBodies).flatMap((body) => Array.from(body.rows))) {
    Array.from(row.cells).forEach((cell, index) => {
      // A cell that spans the row (details, "no rows") belongs to no column.
      const text = cell.colSpan > 1 ? null : headers[index];
      if (text && cell.dataset.label !== text) cell.dataset.label = text;
    });
  }
}

/**
 * For a table with the `table-cards` class (design-system.css: one card per row on a phone): copies
 * each column header into its cells as `data-label`, and keeps doing it as rows change. Put the
 * returned ref on the <table>. A table that writes its own `data-label` does not need this.
 */
export function useCardLabels(): (table: HTMLTableElement | null) => void {
  const observer = useRef<MutationObserver | null>(null);
  return useCallback((table: HTMLTableElement | null) => {
    observer.current?.disconnect();
    observer.current = null;
    if (!table) return;
    label(table);
    observer.current = new MutationObserver(() => label(table));
    observer.current.observe(table, { childList: true, subtree: true });
  }, []);
}
