/**
 * Small shared pieces of the policy screens: which systems a setting applies to (Linux and
 * Windows marks), which devices a policy is for (servers or workstations) and the "Esta política se aplica a"
 * counts. Inline SVG only (the CSP allows only 'self'); every mark has a text alternative.
 */
import type { ReactNode } from 'react';
import type { DeviceCounts, DeviceType, Platform } from '../../api/policies';
import './policy-ui.css';

export const PLATFORM_LABEL: Record<Platform, string> = { linux: 'Linux', windows: 'Windows' };
export const DEVICE_TYPE_LABEL: Record<DeviceType, string> = {
  server: 'Servidores',
  workstation: 'Estações de trabalho',
};
export const DEVICE_TYPE_SINGULAR: Record<DeviceType, string> = {
  server: 'Servidor',
  workstation: 'Estação de trabalho',
};

function Svg({ children, size = 14, title }: { children: ReactNode; size?: number; title?: string }) {
  return (
    <svg
      className="pui-svg"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={title ? undefined : true}
      role={title ? 'img' : undefined}
      focusable="false"
    >
      {title ? <title>{title}</title> : null}
      {children}
    </svg>
  );
}

/** Tux, simplified (outline). */
export function LinuxMark({ size, title }: { size?: number; title?: string }) {
  return (
    <Svg size={size} title={title}>
      <path d="M12 3c-2.2 0-3.5 1.9-3.5 4.4 0 1.4.3 2.3-.6 3.7C6.6 13 5 15 5 17.3c0 1.6 1 2.7 2.6 2.7h8.8c1.6 0 2.6-1.1 2.6-2.7 0-2.3-1.6-4.3-2.9-6.2-.9-1.4-.6-2.3-.6-3.7C15.5 4.9 14.2 3 12 3z" />
      <path d="M10.3 8h.01M13.7 8h.01M11 10.2l1 .6 1-.6" />
      <path d="M7.5 20.5l1.5-1.8M16.5 20.5l-1.5-1.8" />
    </Svg>
  );
}

/** Four panes. */
export function WindowsMark({ size, title }: { size?: number; title?: string }) {
  return (
    <Svg size={size} title={title}>
      <path d="M3.5 5.5l7-1v7h-7zM12.5 4.2l8-1.2v8.5h-8zM3.5 12.5h7v7l-7-1zM12.5 12.5h8V21l-8-1.2z" />
    </Svg>
  );
}

export function ServerMark({ size, title }: { size?: number; title?: string }) {
  return (
    <Svg size={size} title={title}>
      <path d="M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01M12 7h5M12 17h5" />
    </Svg>
  );
}

export function WorkstationMark({ size, title }: { size?: number; title?: string }) {
  return (
    <Svg size={size} title={title}>
      <path d="M3 5h18v11H3zM8 20h8M12 16v4" />
    </Svg>
  );
}

/** "Linux" / "Windows" marks of a setting; nothing when it applies to every system and `showAll` is false. */
export function PlatformBadges({ platforms, showAll = false }: { platforms?: Platform[]; showAll?: boolean }) {
  const list = platforms && platforms.length ? platforms : (['linux', 'windows'] as Platform[]);
  if (!showAll && list.length > 1) return null;
  return (
    <span className="pui-platforms" title={`Vale para: ${list.map((p) => PLATFORM_LABEL[p]).join(' e ')}`}>
      {list.map((p) => (
        <span key={p} className={`pui-platform pui-platform-${p}`}>
          {p === 'linux' ? <LinuxMark /> : <WindowsMark />}
          <span>{list.length === 1 ? `Só ${PLATFORM_LABEL[p]}` : PLATFORM_LABEL[p]}</span>
        </span>
      ))}
    </span>
  );
}

export function DeviceTypeBadge({ deviceType, size }: { deviceType: DeviceType; size?: 'sm' | 'md' }) {
  return (
    <span className={`pui-devtype pui-devtype-${deviceType} ${size === 'md' ? 'pui-devtype-md' : ''}`}>
      {deviceType === 'server' ? <ServerMark /> : <WorkstationMark />}
      <span>{DEVICE_TYPE_LABEL[deviceType]}</span>
    </span>
  );
}

/** "12 hosts (10 Linux / 2 Windows)". */
export function HostCounts({ counts }: { counts: DeviceCounts }) {
  return (
    <span className="pui-hosts">
      <strong>{counts.total}</strong> {counts.total === 1 ? 'host' : 'hosts'}
      {counts.total > 0 ? (
        <span className="pui-hosts-os">
          {' '}
          (<LinuxMark title="Linux" /> {counts.linux} Linux / <WindowsMark title="Windows" /> {counts.windows} Windows)
        </span>
      ) : null}
    </span>
  );
}
