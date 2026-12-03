import type { SearchDefinition } from '../../api/datalake';
import { FILTER_OPS } from './datalakeDefinition';

export function QueryDefinition({ definition }: { definition: SearchDefinition }) {
  if (definition.kind === 'ioc') {
    return <p>Indicador <code>{definition.ioc.type}</code> · <code>{definition.ioc.value}</code></p>;
  }

  return (
    <div className="stack-tight">
      <p>Fonte <code>{definition.feed ?? 'Todas'}</code></p>
      {definition.text ? <p>Texto livre <code>{definition.text}</code></p> : null}
      {definition.filters?.length ? (
        <ul>
          {definition.filters.map((filter, index) => (
            <li key={index}>
              <code>{filter.field}</code> {FILTER_OPS.find((op) => op.value === filter.op)?.label ?? filter.op}{' '}
              <code>{Array.isArray(filter.value) ? filter.value.join(', ') : String(filter.value ?? '')}</code>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
