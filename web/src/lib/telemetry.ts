/**
 * How complete a process row of the telemetry is, said to the analyst instead of shown as if it were the whole
 * story. Agents before the full-argv export (agent PR fix/fp-atualizacao-e-argv) send one argument of the command
 * line (`--root` for runc) or only the image path; the guid fields are empty when the agent could not read the
 * process start; `4294967295` is the platform's "not sent" for the 32-bit ids (ClickHouse default).
 */

export type CmdlineQuality = 'complete' | 'incomplete' | 'missing';

const lastPart = (path: string) => path.slice(Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1);

/** Whether a command line looks like the agent's whole argv or only a fragment of it. */
export function cmdlineQuality(path: string | null | undefined, cmdline: string | null | undefined): CmdlineQuality {
  const cmd = (cmdline ?? '').trim();
  if (!cmd) return 'missing';
  const image = (path ?? '').trim();
  // only the image (no argument at all), or a lone option without the program it belongs to
  if (image && (cmd === image || cmd === lastPart(image))) return 'incomplete';
  if (/^-{1,2}[A-Za-z0-9]/.test(cmd) && !/\s/.test(cmd)) return 'incomplete';
  return 'complete';
}

export const CMDLINE_INCOMPLETE_HINT =
  'O agente deste dispositivo enviou só parte da linha de comando (o caminho ou um único argumento). ' +
  'Atualize o agente para ver o comando completo; enquanto isso, o pai e os eventos próximos ajudam a reconstruí-lo.';

/** The 32-bit "not sent" of the platform (`4294967295`) as words; any other value unchanged. */
export function idOrUnknown(value: string | number | null | undefined): string {
  const text = value === null || value === undefined ? '' : String(value);
  return text === '4294967295' || text === '' ? 'não informado' : text;
}

/** The id columns that carry the 32-bit sentinel when the agent did not send them. */
export const SENTINEL_ID_KEYS = new Set(['euid', 'egid', 'suid', 'sgid', 'fsuid', 'fsgid', 'auid', 'loginuid']);
