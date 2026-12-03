import { useEffect } from 'react';

export function usePageTitle(title: string): void {
  useEffect(() => {
    document.title = title ? `${title} · SEGARK EDR` : 'SEGARK EDR · Console';
  }, [title]);
}
