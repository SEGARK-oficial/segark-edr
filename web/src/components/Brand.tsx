/** The product mark: an inline SVG (the CSP allows no external image). */
export function BrandLogo() {
  return (
    <svg className="brand-logo" width="25" height="25" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <rect x="2" y="3" width="15" height="18" rx="2" stroke="var(--brand-frame, var(--sidebar-muted))" strokeWidth="1.6" />
      <circle cx="9.5" cy="12" r="2.6" fill="var(--brand-sensor)" />
      <path d="M20 8.5v7M23 10.5v3" stroke="var(--brand-sensor)" strokeWidth="1.6" strokeLinecap="round" />
    </svg>
  );
}

/** The product name as the shell writes it; the screens outside the shell (login) reuse it. */
export function BrandName() {
  return (
    <span className="brand-name">
      SEGARK <span>EDR</span>
    </span>
  );
}
