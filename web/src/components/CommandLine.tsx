import { CopyButton } from './CopyButton';

/**
 * The agent sends at most 1,024 characters of a command line and marks a cut with "…" (segark-edr-agent
 * `sensor_wire.rs` MAX_CMDLINE_CHARS, the ellipsis counted): the rest never reaches the platform.
 */
export const AGENT_CMDLINE_MAX = 1024;

/** Whether the agent cut this command line (at its limit, ending in its ellipsis). */
export function cmdlineCutByAgent(cmdline: string): boolean {
  return cmdline.endsWith('…') && [...cmdline].length >= AGENT_CMDLINE_MAX - 8;
}

/**
 * A command line in full: wrapped, scrolling past a few lines instead of being clipped, with a copy button, and
 * saying so when the agent cut it (the platform never cuts it again).
 */
export function CommandLine({ value, label = 'Linha de comando' }: { value: string; label?: string }) {
  return (
    <div className="cmdline">
      <pre className="cmdline-text" tabIndex={0} aria-label={label}>
        {value}
      </pre>
      <div className="cmdline-foot">
        <CopyButton value={value} label="Copiar" className="btn btn-small" />
        {cmdlineCutByAgent(value) ? (
          <span className="muted small">
            Cortada pelo agente no limite de {AGENT_CMDLINE_MAX.toLocaleString('pt-BR')} caracteres: o restante não
            chegou à plataforma.
          </span>
        ) : null}
      </div>
    </div>
  );
}
