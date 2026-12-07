import { Link, NavLink, Outlet } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { BRAND_NAME, Logo } from './Logo';

const icon = {
  projects: <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />,
  autofix: (
    <path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z" />
  ),
};

function Icon({ d }: { d: React.ReactNode }) {
  return (
    <svg
      className="nav-icon"
      viewBox="0 0 24 24"
      width="18"
      height="18"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {d}
    </svg>
  );
}

export function AppLayout() {
  const { user } = useAuth();
  const initial = (user?.email?.[0] ?? '?').toUpperCase();
  return (
    <div className="app">
      <a href="#main" className="skip-link">
        Skip to content
      </a>
      <header className="topbar">
        <div className="topbar-inner">
          <Link to="/projects" className="brand" aria-label={`${BRAND_NAME} home`}>
            <Logo />
          </Link>
          <nav aria-label="Main" className="main-nav">
            <NavLink to="/projects">
              <Icon d={icon.projects} />
              Projects
            </NavLink>
            <NavLink to="/autofix">
              <Icon d={icon.autofix} />
              Auto-Fix
            </NavLink>
          </nav>
          <div className="topbar-actions">
            <NavLink to="/account" className="account-link" title={user?.email}>
              <span className="avatar" aria-hidden="true">
                {initial}
              </span>
              <span className="account-label">Account</span>
            </NavLink>
          </div>
        </div>
      </header>
      <main id="main" className="main" tabIndex={-1}>
        <Outlet />
      </main>
      <footer className="app-footer">
        <span>
          © {new Date().getFullYear()} {BRAND_NAME} · Static security scanning and verified fixes
        </span>
        <span className="muted">Your code is analysed, never executed.</span>
      </footer>
    </div>
  );
}

const highlights = [
  ['Deep detection', 'Pattern, AST, data-flow, dependency and config analysis in one scan.'],
  ['Verified fixes', 'Every patch is syntax-checked and re-scanned before it is kept.'],
  ['One-click delivery', 'Download your whole project with every applied fix as a ZIP.'],
] as const;

export function AuthLayout({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <main className="auth-page">
      <aside className="auth-hero" aria-hidden="true">
        <div className="auth-hero-glow" />
        <div className="auth-hero-content">
          <Logo size={40} />
          <p className="auth-hero-title">
            Find vulnerabilities.
            <br />
            <span className="gradient-text">Ship the fix.</span>
          </p>
          <ul className="auth-highlights">
            {highlights.map(([h, d]) => (
              <li key={h}>
                <span className="auth-check">✓</span>
                <div>
                  <strong>{h}</strong>
                  <span>{d}</span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </aside>
      <div className="auth-form-side">
        <div className="auth-card card">
          <div className="brand auth-brand">
            <Logo size={34} />
          </div>
          <h1>{title}</h1>
          {children}
        </div>
      </div>
    </main>
  );
}
