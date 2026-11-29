import { useState } from 'react';
import {
  Activity,
  Aperture,
  ArrowRight,
  Eye,
  EyeOff,
  LockKeyhole,
  Radio,
  Server,
  ShieldCheck,
  UserRound,
} from 'lucide-react';
import { loginAdmin, setupAdmin } from '../api/client';

export default function AuthScreen({ setupRequired, onAuthenticated }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async (event) => {
    event.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const authenticate = setupRequired ? setupAdmin : loginAdmin;
      const user = await authenticate(username, password);
      onAuthenticated(user);
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="auth-screen">
      <div className="auth-grid-overlay" aria-hidden="true" />
      <section className="auth-showcase">
        <div className="auth-showcase-brand">
          <span className="auth-brand-mark"><Aperture /></span>
          <span>Sysmon</span>
        </div>

        <div className="auth-showcase-copy">
          <div className="auth-kicker"><Radio size={13} /> Endpoint detection and response</div>
          <h1>See every signal.<br />Respond with clarity.</h1>
          <p>
            A unified security workspace for monitoring endpoints, investigating events,
            and responding to threats in real time.
          </p>
          <div className="auth-feature-list">
            <div><ShieldCheck size={17} /><span><strong>Continuous protection</strong>Real-time visibility across your fleet</span></div>
            <div><Activity size={17} /><span><strong>Actionable telemetry</strong>Focused evidence without the noise</span></div>
            <div><Server size={17} /><span><strong>Centralized control</strong>Policies and response from one workspace</span></div>
          </div>
        </div>

        <div className="auth-telemetry" aria-hidden="true">
          <div className="auth-telemetry-head">
            <span><i /> Security monitor</span>
            <span>LIVE</span>
          </div>
          <div className="auth-telemetry-bars">
            {Array.from({ length: 28 }, (_, index) => (
              <i key={index} style={{ '--bar-height': `${20 + ((index * 17) % 64)}%`, '--bar-delay': `${index * -90}ms` }} />
            ))}
          </div>
          <div className="auth-telemetry-foot"><span>INGESTION ACTIVE</span><span>COLLECTORS ONLINE</span></div>
        </div>
      </section>

      <section className="auth-panel">
        <div className="auth-panel-top">
          <span className="auth-mobile-brand"><Aperture size={18} /> Sysmon</span>
          <span className="auth-secure-label"><ShieldCheck size={13} /> Secure access</span>
        </div>

        <div className="auth-form-wrap">
          <div className="auth-heading">
            <span className="auth-heading-icon"><LockKeyhole size={21} /></span>
            <div>
              <p className="auth-eyebrow">{setupRequired ? 'First-time setup' : 'Sysmon console'}</p>
              <h2>{setupRequired ? 'Create your administrator' : 'Welcome back'}</h2>
              <p>{setupRequired ? 'Secure your workspace with an initial account.' : 'Sign in to continue to your security workspace.'}</p>
            </div>
          </div>

          {setupRequired && (
            <p className="auth-notice">
              Setup is only available from the backend host. Choose a unique username and
              a password containing at least 12 characters.
            </p>
          )}

          <form className="auth-form" onSubmit={submit}>
            <label className="auth-field">
              <span>Username</span>
              <div className="auth-input-wrap">
                <UserRound size={17} />
                <input
                  autoFocus
                  autoComplete="username"
                  placeholder="Enter your username"
                  minLength={3}
                  maxLength={64}
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  required
                />
              </div>
            </label>

            <label className="auth-field">
              <span>Password</span>
              <div className="auth-input-wrap">
                <LockKeyhole size={17} />
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoComplete={setupRequired ? 'new-password' : 'current-password'}
                  placeholder={setupRequired ? 'At least 12 characters' : 'Enter your password'}
                  minLength={setupRequired ? 12 : 1}
                  maxLength={128}
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  required
                />
                <button
                  className="auth-password-toggle"
                  type="button"
                  onClick={() => setShowPassword((visible) => !visible)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff size={17} /> : <Eye size={17} />}
                </button>
              </div>
              {setupRequired && password.length > 0 && (
                <small className={password.length >= 12 ? 'password-valid' : ''}>
                  {password.length >= 12 ? 'Password length is valid' : `${12 - password.length} more characters required`}
                </small>
              )}
            </label>

            {error && <p className="auth-error" role="alert">{error}</p>}

            <button className="auth-submit-button" type="submit" disabled={submitting}>
              <span>{submitting ? 'Authenticating…' : setupRequired ? 'Create administrator' : 'Sign in securely'}</span>
              {submitting ? <span className="auth-spinner" /> : <ArrowRight size={17} />}
            </button>
          </form>

          <div className="auth-form-footer">
            <span><i /> Protected connection</span>
            <span>Sysmon Security Platform</span>
          </div>
        </div>
      </section>
    </main>
  );
}
