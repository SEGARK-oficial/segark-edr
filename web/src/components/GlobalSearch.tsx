import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { useNavigate } from 'react-router';
import { consoleApi, type ConsoleDevice } from '../api/console';
import { useAuth } from '../auth/AuthContext';
import { isAbort } from '../lib/errors';
import { Icon } from './icons';

export type IocKind = 'sha256' | 'ip' | 'domain' | 'path' | 'user';

export interface SearchOption {
  id: string;
  label: string;
  hint: string;
  to: string;
}

const IOC_LABEL: Record<IocKind, string> = {
  sha256: 'hash SHA-256',
  ip: 'endereço IP',
  domain: 'domínio',
  path: 'caminho de arquivo',
  user: 'usuário',
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA256 = /^[a-f0-9]{64}$/i;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-f:]+$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i;
const PREFIXES: Record<string, IocKind | 'host'> = {
  'sha256:': 'sha256',
  'ip:': 'ip',
  'domain:': 'domain',
  'dominio:': 'domain',
  'path:': 'path',
  'user:': 'user',
  'usuario:': 'user',
  'host:': 'host',
};

export interface Classified {
  text: string;
  ioc: IocKind | null;
  /** Worth looking up as a hostname (devices). */
  host: boolean;
  uuid: boolean;
}

/** What a free-text search most likely is: hash, IP, domain, path, user (prefix), id, hostname. */
export function classify(raw: string): Classified {
  let text = raw.trim();
  const lower = text.toLowerCase();
  const prefix = Object.keys(PREFIXES).find((p) => lower.startsWith(p));
  if (prefix) {
    text = text.slice(prefix.length).trim();
    const kind = PREFIXES[prefix];
    return kind === 'host'
      ? { text, ioc: null, host: true, uuid: false }
      : { text, ioc: kind, host: false, uuid: false };
  }
  if (UUID.test(text)) return { text, ioc: null, host: false, uuid: true };
  if (SHA256.test(text)) return { text: text.toLowerCase(), ioc: 'sha256', host: false, uuid: false };
  if (IPV4.test(text) || (text.includes(':') && text.split(':').length > 2 && IPV6.test(text))) {
    return { text, ioc: 'ip', host: false, uuid: false };
  }
  if (text.startsWith('/')) return { text, ioc: 'path', host: false, uuid: false };
  if (DOMAIN.test(text)) return { text, ioc: 'domain', host: true, uuid: false };
  return { text, ioc: null, host: text.length >= 2, uuid: false };
}

/** Fixed options for a query (device matches are added in front when found). */
export function staticOptions(c: Classified, canInvestigate: boolean): SearchOption[] {
  if (!c.text) return [];
  const q = encodeURIComponent(c.text);
  const out: SearchOption[] = [];
  if (c.uuid) {
    out.push({ id: 'open-device', label: `Abrir o dispositivo ${c.text}`, hint: 'ID do dispositivo', to: `/devices/${q}` });
    out.push({ id: 'open-alert', label: `Abrir a detecção ${c.text}`, hint: 'ID da detecção', to: `/alerts/${q}` });
  }
  if (c.ioc && canInvestigate) {
    out.push({
      id: 'ioc',
      label: `Caçar ${IOC_LABEL[c.ioc]} ${c.text}`,
      hint: 'Busca de IOC no data lake (7 dias)',
      to: `/investigation?tab=ioc&type=${c.ioc}&value=${q}`,
    });
  }
  if (c.host || (!c.ioc && !c.uuid)) {
    out.push({ id: 'devices', label: `Dispositivos com “${c.text}”`, hint: 'Lista de dispositivos', to: `/devices?q=${q}` });
  }
  out.push({ id: 'alerts', label: `Detecções com “${c.text}”`, hint: 'Título, executável, comando, regra ou host', to: `/alerts?status=&q=${q}` });
  // Cases are found by title; like the investigation tools, they are for analysts and above.
  if (canInvestigate && !c.ioc && !c.uuid) {
    out.push({ id: 'cases', label: `Casos com “${c.text}”`, hint: 'Título do caso, abertos e encerrados', to: `/cases?status=all&q=${q}` });
  }
  return out;
}

/** Top bar search: hash/IP/domain/path → IOC hunt; hostname → device; anything → detections. */
export function GlobalSearch() {
  const auth = useAuth();
  const navigate = useNavigate();
  const listId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [text, setText] = useState('');
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [devices, setDevices] = useState<ConsoleDevice[]>([]);

  const classified = useMemo(() => classify(text), [text]);
  const canInvestigate = auth.can('analyst');

  // Hostname suggestions, debounced; the previous request is aborted.
  useEffect(() => {
    if (!classified.host || classified.text.length < 2) {
      setDevices([]);
      return;
    }
    const ctrl = new AbortController();
    const timer = window.setTimeout(() => {
      consoleApi.devices({ q: classified.text.slice(0, 64), limit: 5 }, ctrl.signal).then(
        (r) => setDevices(r.items),
        (err: unknown) => {
          if (!isAbort(err)) setDevices([]);
        },
      );
    }, 200);
    return () => {
      window.clearTimeout(timer);
      ctrl.abort();
    };
  }, [classified.host, classified.text]);

  // "/" focuses the search from anywhere (not while typing in another field).
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      if (target && (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))) return;
      e.preventDefault();
      inputRef.current?.focus();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);

  const options: SearchOption[] = useMemo(
    () => [
      ...devices.map((d) => ({
        id: `device-${d.id}`,
        label: d.hostname || d.id,
        hint: `Dispositivo${d.os_name ? ` · ${d.os_name}` : ''}${d.online ? ' · online' : ''}`,
        to: `/devices/${encodeURIComponent(d.id)}`,
      })),
      ...staticOptions(classified, canInvestigate),
    ],
    [devices, classified, canInvestigate],
  );
  const current = Math.min(active, Math.max(0, options.length - 1));
  const expanded = open && options.length > 0;

  const go = (option: SearchOption | undefined) => {
    if (!option) return;
    setOpen(false);
    setText('');
    inputRef.current?.blur();
    navigate(option.to);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setOpen(true);
      setActive((i) => (options.length ? (i + 1) % options.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActive((i) => (options.length ? (i - 1 + options.length) % options.length : 0));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      go(options[current]);
    } else if (e.key === 'Escape') {
      setOpen(false);
    }
  };

  return (
    <div className="global-search" role="search">
      <Icon name="search" className="global-search-icon" />
      <input
        ref={inputRef}
        type="search"
        role="combobox"
        aria-label="Busca global"
        aria-expanded={expanded}
        aria-controls={listId}
        aria-autocomplete="list"
        aria-activedescendant={expanded ? `${listId}-${current}` : undefined}
        placeholder="Buscar host, hash, IP, domínio ou detecção"
        value={text}
        maxLength={256}
        onChange={(e) => {
          setText(e.target.value);
          setActive(0);
          setOpen(true);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onKeyDown={onKeyDown}
      />
      <kbd className="global-search-kbd" aria-hidden="true">
        /
      </kbd>
      <ul id={listId} role="listbox" aria-label="Sugestões" className="global-search-list" hidden={!expanded}>
        {options.map((o, i) => (
          <li
            key={o.id}
            id={`${listId}-${i}`}
            role="option"
            aria-selected={i === current}
            className={i === current ? 'active' : undefined}
            onMouseDown={(e) => e.preventDefault()}
            onMouseEnter={() => setActive(i)}
            onClick={() => go(o)}
          >
            <span className="global-search-label">{o.label}</span>
            <span className="global-search-hint">{o.hint}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
