import { lazy } from 'react';
import { AI_POLICIES } from '../../lib/aiRoutes';
import { AiPage, AiTabs } from './AiPage';

const GovernancePolicyTab = lazy(() => import('./GovernancePolicyTab').then((m) => ({ default: m.GovernancePolicyTab })));
const ExecTrustTab = lazy(() => import('./ExecTrustTab').then((m) => ({ default: m.ExecTrustTab })));
const BrowserTab = lazy(() => import('./BrowserTab').then((m) => ({ default: m.BrowserTab })));
const PrivacyTab = lazy(() => import('./PrivacyTab').then((m) => ({ default: m.PrivacyTab })));
const CoverageTab = lazy(() => import('./CoverageTab').then((m) => ({ default: m.CoverageTab })));
const ConnectorsTab = lazy(() => import('./ConnectorsTab').then((m) => ({ default: m.ConnectorsTab })));
const SourceHealthTab = lazy(() => import('./SourceHealthTab').then((m) => ({ default: m.SourceHealthTab })));

/** As regras (ferramentas, execução, navegador, captura) e até onde elas alcançam (cobertura, conectores, coleta). */
export function AiPoliciesPage() {
  return (
    <AiPage current={AI_POLICIES} title="Políticas e cobertura">
      <AiTabs
        label="Seções de políticas e cobertura"
        tabs={[
          { key: 'ferramentas', label: 'Ferramentas' },
          { key: 'execucao', label: 'Execução' },
          { key: 'navegador', label: 'Navegador e rede' },
          { key: 'captura', label: 'Captura e privacidade' },
          { key: 'cobertura', label: 'Cobertura' },
          { key: 'conectores', label: 'Conectores' },
          { key: 'saude', label: 'Saúde da coleta' },
        ]}
      >
        {(tab) => {
          switch (tab) {
            case 'execucao':
              return <ExecTrustTab />;
            case 'navegador':
              return <BrowserTab />;
            case 'captura':
              return <PrivacyTab />;
            case 'cobertura':
              return <CoverageTab />;
            case 'conectores':
              return <ConnectorsTab />;
            case 'saude':
              return <SourceHealthTab />;
            default:
              return <GovernancePolicyTab />;
          }
        }}
      </AiTabs>
    </AiPage>
  );
}
