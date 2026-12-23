import { AiViews } from './AiPage';
import { BrowserCoverage } from './BrowserCoverage';
import { ExecCoverage } from './ExecCoverage';
import { HostCoverage } from './HostCoverage';
import { ToolCoverage } from './ToolCoverage';

/** Até onde as políticas alcançam: os hosts no todo e, por política, o que cada um recebe e aplica. */
export function CoverageTab() {
  return (
    <AiViews
      legend="Visão da cobertura"
      views={[
        { value: 'hosts', label: 'Hosts' },
        { value: 'ferramentas', label: 'Ferramentas' },
        { value: 'execucao', label: 'Execução' },
        { value: 'navegador', label: 'Navegadores' },
      ]}
    >
      {(view) => (view === 'hosts' ? <HostCoverage /> : view === 'ferramentas' ? <ToolCoverage /> : view === 'execucao' ? <ExecCoverage /> : <BrowserCoverage />)}
    </AiViews>
  );
}
