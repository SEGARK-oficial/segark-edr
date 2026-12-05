import type { MouseEvent } from 'react';

/** A plain click opens the detection beside the case (`?det=`); Ctrl/⌘/Shift/middle click keep the link's own page. */
export function previewClick(open: (id: string) => void, id: string) {
  return (e: MouseEvent<HTMLAnchorElement>) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    open(id);
  };
}
