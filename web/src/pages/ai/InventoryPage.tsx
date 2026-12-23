import { lazy } from 'react';
import { AI_INVENTORY } from '../../lib/aiRoutes';
import { AiPage, AiTabs } from './AiPage';
import { AssetsTab } from './AssetsTab';

const ChangesTab = lazy(() => import('./ChangesTab').then((m) => ({ default: m.ChangesTab })));
const SupplyChainTab = lazy(() => import('./SupplyChainTab').then((m) => ({ default: m.SupplyChainTab })));
const IdentitiesTab = lazy(() => import('./IdentitiesTab').then((m) => ({ default: m.IdentitiesTab })));

/** O que há de IA na organização: ativos nos hosts, o que mudou neles, de onde vieram e as identidades nos provedores. */
export function InventoryPage() {
  return (
    <AiPage current={AI_INVENTORY} title="Inventário de IA">
      <AiTabs
        label="Seções do inventário"
        tabs={[
          { key: 'ativos', label: 'Ativos' },
          { key: 'mudancas', label: 'Mudanças' },
          { key: 'cadeia', label: 'Cadeia de suprimentos' },
          { key: 'identidades', label: 'Identidades e agentes' },
        ]}
      >
        {(tab) => (tab === 'ativos' ? <AssetsTab /> : tab === 'mudancas' ? <ChangesTab /> : tab === 'cadeia' ? <SupplyChainTab /> : <IdentitiesTab />)}
      </AiTabs>
    </AiPage>
  );
}
