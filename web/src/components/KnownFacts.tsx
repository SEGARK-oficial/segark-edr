import type { ReactNode } from 'react';
import { KeyValue } from './ui';

/** A KeyValue that leaves out the rows without a value: for agent reports whose attributes vary by system and
 * version (a Linux-only counter, an attribute added later), where "—" rows would only be noise. */
export function KnownFacts({ items }: { items: [ReactNode, ReactNode][] }) {
  return <KeyValue items={items.filter(([, v]) => v !== null && v !== undefined && v !== '' && v !== false)} />;
}
