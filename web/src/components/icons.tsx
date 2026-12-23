// Inline 16px stroke icons (no icon font or external asset: the CSP allows only 'self').
// Decorative by default (aria-hidden); the control around them carries the accessible name.

const PATHS = {
  plus: 'M12 5v14M5 12h14',
  cases: 'M3 6h7l2 2h9v12H3zM3 6V4h7l2 2h7v2',
  dashboard: 'M3 3h7v8H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 15h7v6H3z',
  detections: 'M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6zM12 8v5M12 16.5v.5',
  devices: 'M3 5h18v11H3zM8 20h8M12 16v4',
  datalake: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6',
  discover: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4M8 11h6M11 8v6',
  processes: 'M6 3v6M6 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM6 15v6M9 12h6M18 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  terminal: 'M3 4h18v16H3zM7 9l3 3-3 3M12 15h5',
  actions: 'M13 2L4 14h7l-1 8 9-12h-7z',
  policies: 'M5 3h10l4 4v14H5zM14 3v5h5M8 12h8M8 16h6',
  download: 'M12 3v12M7 10l5 5 5-5M4 19h16',
  install: 'M12 3v12M7 10l5 5 5-5M4 19h16',
  users: 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21c0-4 3-6 7-6s7 2 7 6M16 3.5a4 4 0 0 1 0 7.5M18 15c2.5.6 4 2.6 4 6',
  audit: 'M9 4h6M9 4a2 2 0 0 0-2 2H5v15h14V6h-2a2 2 0 0 0-2-2M8 11h8M8 15h5',
  // "Excluídos": deleted items, restorable until the purge.
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6',
  platform: 'M12 2l9 5-9 5-9-5zM3 12l9 5 9-5M3 17l9 5 9-5',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
  menu: 'M4 6h16M4 12h16M4 18h16',
  collapse: 'M15 6l-6 6 6 6M20 4v16',
  expand: 'M9 6l6 6-6 6M4 4v16',
  maximize: 'M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5',
  chevronDown: 'M6 9l6 6 6-6',
  eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  eyeOff: 'M3 3l18 18M10.6 5.1A9.8 9.8 0 0 1 12 5c6.5 0 10 7 10 7a17.6 17.6 0 0 1-3.2 4.2M6.6 6.6C3.8 8.4 2 12 2 12s3.5 7 10 7a9.4 9.4 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2',
  chevronUp: 'M6 15l6-6 6 6',
  // A sortable column that is not the current order: both ways.
  sortable: 'M8 9l4-4 4 4M8 15l4 4 4-4',
  close: 'M6 6l12 12M18 6L6 18',
  external: 'M14 4h6v6M20 4l-9 9M18 14v6H4V6h6',
  panel: 'M3 4h18v16H3zM14 4v16',
  logout: 'M10 4H4v16h6M16 8l4 4-4 4M20 12H9',
  grip: 'M9 6h.5M9 12h.5M9 18h.5M15 6h.5M15 12h.5M15 18h.5',
  arrowUp: 'M12 19V5M6 11l6-6 6 6',
  arrowDown: 'M12 5v14M6 13l6 6 6-6',
  user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-4 3.6-6 8-6s8 2 8 6',
  sun: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4',
  refresh: 'M20 11a8 8 0 0 0-14.6-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.6 4.5L20 16M20 20v-4h-4',
  filter: 'M3 5h18l-7 8v6l-4 2v-8z',
  reputation: 'M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6zM9 10h6M9 14h6M10.5 8l-1 8M14.5 8l-1 8',
  moon: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z',
  lock: 'M6 11h12v10H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3M12 15v2',
  info: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v6M12 7.5v.5',
  warning: 'M12 3l10 18H2zM12 10v5M12 18v.5',
  success: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12.5l2.7 2.7L16.5 9',
  error: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9 9l6 6M15 9l-6 6',
  inbox: 'M3 13l3-8h12l3 8v6H3zM3 13h5l1.5 2.5h5L16 13h5',
  building: 'M4 21V4h10v17M14 9h6v12M2 21h20M7 8h1M10 8h1M7 12h1M10 12h1M7 16h1M10 16h1M17 13h1M17 17h1',
  keyboard: 'M2 6h20v12H2zM6 10h.5M10 10h.5M14 10h.5M18 10h.5M6 14h.5M18 14h.5M9 14h6',
  columns: 'M3 4h18v16H3zM9 4v16M15 4v16',
  chevronRight: 'M9 6l6 6-6 6',
  arrowLeft: 'M19 12H5M11 18l-6-6 6-6',
  help: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.6v.6M12 17v.5',
  home: 'M3 11l9-8 9 8M5 9.5V21h5v-6h4v6h5V9.5',
  density: 'M4 6h16M4 10h16M4 14h16M4 18h16',
  pause: 'M8 5v14M16 5v14',
  play: 'M7 4l13 8-13 8z',
  license: 'M15 3.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM11.1 12.9L3.5 20.5M6 18l2.2 2.2M8.4 15.6l2.2 2.2M15.5 7.5h.5',
  settings:
    'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
  clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2',
  plug: 'M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0zM12 18v4',
  shieldCheck: 'M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-5',
  // The detection graph (pages/investigation/StoryGraph.tsx): what a node is, at a glance.
  cpu: 'M7 7h10v10H7zM10 10h4v4h-4zM9 3v4M15 3v4M9 17v4M15 17v4M3 9h4M3 15h4M17 9h4M17 15h4',
  file: 'M6 3h9l4 4v14H6zM15 3v4h4M9 13h6M9 17h4',
  globe:
    'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.4 2.6 3.6 5.6 3.6 9s-1.2 6.4-3.6 9c-2.4-2.6-3.6-5.6-3.6-9S9.6 5.6 12 3z',
  server: 'M4 5h16v6H4zM4 13h16v6H4zM7.5 8h.5M7.5 16h.5M11 8h6M11 16h6',
  // Controle de dispositivos: a USB plug.
  usb: 'M9 2h6v6H9zM10.5 4.5h.01M13.5 4.5h.01M7 8h10v7a5 5 0 0 1-10 0zM12 20v2',
  // Criptografia: a key.
  key: 'M8 14a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM11 11l9 9M16 16l2-2M18.5 18.5l1.5-1.5',
  minus: 'M5 12h14',
  fit: 'M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5',
  target: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 11.5v1',
  // A shipping container: the fleet's container inventory.
  containers: 'M3 7l9-4 9 4v10l-9 4-9-4zM3 7l9 4 9-4M12 11v10M7.5 9v9M16.5 9v9',
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 16, className }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg
      className={`icon ${className ?? ''}`}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}

// Operating-system marks drawn for the console (simple, neutral shapes, not the vendors' logos): a generic penguin for
// Linux, a window of four panes for Windows.
const OS_PATHS = {
  linux:
    'M12 3a3.4 3.4 0 1 0 0 6.8A3.4 3.4 0 0 0 12 3zM11 6h.01M13 6h.01M11.2 7.7h1.6l-.8.8zM8.9 9.3C7.3 11.2 6 13.8 6 16.3c0 2.6 2.7 4.2 6 4.2s6-1.6 6-4.2c0-2.5-1.3-5.1-2.9-7M12 11.6c-1.3 0-2.1 1.7-2.1 3.7s.8 3.7 2.1 3.7 2.1-1.7 2.1-3.7-.8-3.7-2.1-3.7zM6.6 19.4l-2.1 1.6h4.3M17.4 19.4l2.1 1.6h-4.3',
  windows: 'M4 4.5h16v15H4zM12 4.5v15M4 12h16',
} as const;

export type OsIconName = keyof typeof OS_PATHS;

export const OS_ICON_LABEL: Record<OsIconName, string> = { linux: 'Linux', windows: 'Windows' };

/**
 * The mark of an operating system (14 px by default, `currentColor`). It names itself ("Linux", "Windows") unless
 * `decorative` (a visible text next to it already says it).
 */
export function OsIcon({
  os,
  size = 14,
  className,
  decorative = false,
}: {
  os: OsIconName;
  size?: number;
  className?: string;
  decorative?: boolean;
}) {
  const label = OS_ICON_LABEL[os];
  return (
    <svg
      className={`icon os-icon os-icon-${os} ${className ?? ''}`}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      focusable="false"
      {...(decorative ? { 'aria-hidden': true } : { role: 'img', 'aria-label': label })}
    >
      {decorative ? null : <title>{label}</title>}
      <path d={OS_PATHS[os]} />
    </svg>
  );
}
