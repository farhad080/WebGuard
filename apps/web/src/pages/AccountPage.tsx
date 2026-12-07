import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';

export function AccountPage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  return (
    <div className="page page-narrow">
      <h1>Account</h1>
      <section className="card" aria-labelledby="profile-title">
        <h2 id="profile-title">Profile</h2>
        <dl>
          <dt>Email</dt>
          <dd data-testid="account-email">{user?.email}</dd>
        </dl>
        <p className="small">
          To change your password, use <Link to="/forgot-password">password reset</Link>.
        </p>
      </section>

      <section className="card" aria-labelledby="session-title">
        <h2 id="session-title">Session</h2>
        <p className="muted small">Signing out removes the session from this browser.</p>
        <button
          type="button"
          className="btn btn-danger"
          onClick={() => {
            logout();
            navigate('/login', { replace: true });
          }}
        >
          Sign out
        </button>
      </section>
    </div>
  );
}
