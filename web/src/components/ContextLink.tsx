import { Link, useLocation, useResolvedPath, type LinkProps } from 'react-router';

/** Carries the originating view, including filters, to a detail page. */
export function ContextLink(props: Omit<LinkProps, 'state'>) {
  const { pathname, search, state } = useLocation();
  const destination = useResolvedPath(props.to);
  return <Link {...props} state={destination.pathname === pathname ? state : { returnTo: pathname + search }} />;
}
