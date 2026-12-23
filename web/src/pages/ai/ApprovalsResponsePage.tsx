import { lazy } from 'react';
import { AI_RESPONSE } from '../../lib/aiRoutes';
import { AiPage, AiTabs } from './AiPage';
import { ApprovalsTab } from './ApprovalsTab';

const CallsTab = lazy(() => import('./CallsTab').then((m) => ({ default: m.CallsTab })));
const ContainmentsTab = lazy(() => import('./ContainmentsTab').then((m) => ({ default: m.ContainmentsTab })));
const ResponseOrdersTab = lazy(() => import('./ResponseOrdersTab').then((m) => ({ default: m.ResponseOrdersTab })));
const LocksTab = lazy(() => import('./LocksTab').then((m) => ({ default: m.LocksTab })));

/** O que espera uma pessoa ou interrompe um agente de IA: decidir uma chamada, conter, travar; e o registro das chamadas. */
export function ApprovalsResponsePage() {
  return (
    <AiPage current={AI_RESPONSE} title="Aprovações e resposta">
      <AiTabs
        label="Seções de aprovações e resposta"
        tabs={[
          { key: 'aprovacoes', label: 'Aprovações' },
          { key: 'contencoes', label: 'Contenções' },
          { key: 'coordenada', label: 'Resposta coordenada' },
          { key: 'travas', label: 'Travas' },
          { key: 'chamadas', label: 'Registro de chamadas' },
        ]}
      >
        {(tab) =>
          tab === 'aprovacoes' ? (
            <ApprovalsTab />
          ) : tab === 'contencoes' ? (
            <ContainmentsTab />
          ) : tab === 'coordenada' ? (
            <ResponseOrdersTab />
          ) : tab === 'travas' ? (
            <LocksTab />
          ) : (
            <CallsTab />
          )
        }
      </AiTabs>
    </AiPage>
  );
}
