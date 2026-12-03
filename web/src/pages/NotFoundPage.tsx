import { Link, useLocation, useNavigate } from 'react-router';
import { Icon } from '../components/icons';
import { Kbd } from '../components/ui';
import { usePageTitle } from '../hooks/usePageTitle';
import './notFound.css';

export function NotFoundPage() {
  usePageTitle('Página não encontrada');
  const location = useLocation();
  const navigate = useNavigate();
  return (
    <section className="not-found" aria-labelledby="nao-encontrada">
      <span className="not-found-code" aria-hidden="true">
        404
      </span>
      <h1 id="nao-encontrada">Página não encontrada</h1>
      <p>
        O endereço <span className="not-found-path">{location.pathname}</span> não existe no console. Ele pode ter sido digitado
        errado ou o link pode ser de uma versão antiga.
      </p>
      <p className="small">
        Procurando um host, hash, IP ou detecção? Pressione <Kbd>/</Kbd> para usar a busca global.
      </p>
      <div className="not-found-actions">
        <Link className="btn btn-primary" to="/">
          <Icon name="home" /> Ir para o painel
        </Link>
        <button type="button" className="btn" onClick={() => navigate(-1)}>
          <Icon name="arrowLeft" /> Voltar
        </button>
      </div>
    </section>
  );
}
