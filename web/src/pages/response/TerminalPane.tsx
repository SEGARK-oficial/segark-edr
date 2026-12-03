import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { useEffect, useRef } from 'react';

export interface TerminalPaneProps {
  /** Keystrokes typed by the operator. */
  onData: (text: string) => void;
  readOnly: boolean;
  /** Called after each fit with the new size. */
  onResize: (rows: number, cols: number) => void;
  /** Receives the function that writes incoming bytes (null on unmount). */
  registerSink: (write: ((bytes: Uint8Array) => void) | null) => void;
}

/** The only module that imports xterm; loaded lazily so xterm ships in its own chunk. */
export default function TerminalPane({ onData, onResize, registerSink, readOnly }: TerminalPaneProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const terminal = useRef<Terminal | null>(null);
  const inputDisabled = useRef(readOnly);
  const callbacks = useRef({ onData, onResize, registerSink });
  useEffect(() => {
    callbacks.current = { onData, onResize, registerSink };
  }, [onData, onResize, registerSink]);

  useEffect(() => {
    inputDisabled.current = readOnly;
    if (!terminal.current) return;
    terminal.current.options.disableStdin = readOnly;
    terminal.current.options.cursorBlink = !readOnly;
  }, [readOnly]);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const term = new Terminal({
      convertEol: false,
      scrollback: 5000,
      cursorBlink: !inputDisabled.current,
      disableStdin: inputDisabled.current,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace',
      fontSize: 14,
      theme: { background: '#0b1220', foreground: '#e2e8f0', cursor: '#f59e0b', selectionBackground: '#334155' },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host);
    terminal.current = term;

    const doFit = () => {
      try {
        fit.fit();
      } catch {
        // The host has no layout yet (hidden): the next resize will fit it.
      }
    };
    doFit();

    const dataSub = term.onData((text) => callbacks.current.onData(text));
    const resizeSub = term.onResize(({ rows, cols }) => callbacks.current.onResize(rows, cols));
    callbacks.current.registerSink((bytes) => term.write(bytes));
    callbacks.current.onResize(term.rows, term.cols);
    term.focus();

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(doFit);
      observer.observe(host);
    }
    window.addEventListener('resize', doFit);

    return () => {
      window.removeEventListener('resize', doFit);
      observer?.disconnect();
      callbacks.current.registerSink(null);
      dataSub.dispose();
      resizeSub.dispose();
      terminal.current = null;
      term.dispose();
    };
  }, []);

  return <div ref={hostRef} className="lr-terminal-host" role="group" aria-label="Terminal remoto" />;
}
