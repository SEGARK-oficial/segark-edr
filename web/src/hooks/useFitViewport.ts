import { useLayoutEffect, useRef, useState } from 'react';

/** Wide and tall enough for a page that fits the window (lists and panels scroll inside it). */
const FITS = '(min-width: 1000px) and (min-height: 720px)';
/** Breathing room under the page, in px. */
const BOTTOM_GAP = 16;
/** Never shorter than this, in px: below it the page scrolls like any other. */
const MIN_HEIGHT = 520;

/**
 * A work page (a queue with its filters and preview) that fits the window instead of growing past it: the element
 * gets `--fit-h` = the window height below its top, and `fit` says the layout is on. Its lists and side panels then
 * scroll inside, the header and the summary stay in view. The top is measured (not assumed), so a notice above the
 * page (license, key backup) only shortens it. On a small or short window nothing changes and the document scrolls.
 */
export function useFitViewport<T extends HTMLElement>(enabled = true) {
  const ref = useRef<T>(null);
  const [fit, setFit] = useState(false);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !enabled || typeof window.matchMedia !== 'function') {
      setFit(false);
      return;
    }
    const mq = window.matchMedia(FITS);
    let frame = 0;
    const update = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        if (!mq.matches) {
          el.style.removeProperty('--fit-h');
          setFit(false);
          return;
        }
        const top = el.getBoundingClientRect().top + window.scrollY;
        el.style.setProperty('--fit-h', `${Math.max(MIN_HEIGHT, Math.floor(window.innerHeight - top - BOTTOM_GAP))}px`);
        setFit(true);
      });
    };
    update();
    window.addEventListener('resize', update);
    mq.addEventListener?.('change', update);
    // What sits above the page (a notice that appears or goes) moves its top.
    const observer = typeof ResizeObserver === 'function' ? new ResizeObserver(update) : null;
    for (let sibling = el.previousElementSibling; sibling; sibling = sibling.previousElementSibling) {
      observer?.observe(sibling);
    }
    if (el.parentElement) observer?.observe(el.parentElement);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('resize', update);
      mq.removeEventListener?.('change', update);
      observer?.disconnect();
      el.style.removeProperty('--fit-h');
    };
  }, [enabled]);

  return { ref, fit };
}
