import type { TableHTMLAttributes } from 'react';
import { useCardLabels } from '../hooks/useCardLabels';

/**
 * A <table> that becomes one card per row on a phone (`table-cards`, design-system.css), each value
 * with its column name beside it, read from the header by hooks/useCardLabels. On a wide screen it is
 * an ordinary table. Use it for lists of records; an editor with inputs in the cells stays a table.
 */
export function CardTable({ className, children, ...rest }: TableHTMLAttributes<HTMLTableElement>) {
  const ref = useCardLabels();
  return (
    <table ref={ref} className={`${className ?? ''} table-cards`.trim()} {...rest}>
      {children}
    </table>
  );
}
