import { useEffect, useState } from 'react';
import { ArrowRight, Eye, EyeOff, Fingerprint, GitFork, LockKeyhole, Mail, ScanLine, ShieldCheck } from 'lucide-react';
import { Link, Navigate, useLocation } from 'react-router-dom';
import { Brand, ErrorNotice } from '../components/workspace/WorkspaceUI';
import NetworkArt from '../components/workspace/NetworkArt';
import { useAuth } from '../context/AuthContext';
import api from '../services/api';

const FEATURES = [
  [ScanLine, 'URL investigation', 'Compare URL models and review the features that influenced a classification.'],
  [GitFork, 'Infrastructure evidence', 'Trace observed host relationships and inspect model attention when available.'],
  [Fingerprint, 'Malware intelligence', 'Identify uploaded files by SHA-256 and analyze prepared benchmark features.'],
];

export function Landing() {
  const { user } = useAuth();
  return <div className="public-workspace">
    <header className="public-nav"><Brand /><nav aria-label="Main">
      <a href="#platform">Platform</a><a href="#about">About</a>
      <Link to={user ? '/workspace' : '/sign-in'}>{user ? 'Workspace' : 'Sign in'}</Link>
      <Link to={user ? '/workspace' : '/sign-up'} className="soc-btn-primary">Get started <ArrowRight size={15} /></Link>
    </nav></header>
    <main>
      <section className="public-hero">
        <div className="public-hero-copy"><p className="workspace-kicker">Cybersecurity investigation workspace</p>
          <h1>See the threat.<br /><span>Understand the evidence.</span></h1>
          <p>Explainable AI for malicious URL detection, malware intelligence, and infrastructure investigation.</p>
          <div className="workspace-actions">
            <Link to={user ? '/threat-analyzer' : '/sign-in'} state={{ from: '/threat-analyzer' }} className="soc-btn-primary">
              <ScanLine size={17} /> Investigate a URL <ArrowRight size={16} />
            </Link>
            <a className="soc-btn-secondary" href="#platform">Explore the platform</a>
          </div>
        </div>
        <NetworkArt />
      </section>
      <section className="public-section" id="platform"><p className="workspace-kicker">Platform</p>
        <h2>One workspace for investigation and evidence</h2>
        <div className="public-features">{FEATURES.map(([Icon, title, text]) => <article className="soc-card" key={title}>
          <Icon size={22} /><h3>{title}</h3><p>{text}</p>
        </article>)}</div>
      </section>
      <section className="public-section public-about" id="about"><div>
        <p className="workspace-kicker">Research methodology</p><h2>Understand what the model saw</h2>
        <p>CyberXAI combines a residual URL model, a graph attention network, and a soft-voting ensemble. Model-specific explanations expose feature contributions or graph attention alongside the source evidence.</p>
      </div><Link className="soc-btn-secondary" to={user ? '/research/models' : '/sign-in'} state={{ from: '/research/models' }}>View model evaluations <ArrowRight size={16} /></Link></section>
    </main>
    <footer className="public-footer"><Brand /><div><Link to="/terms">Terms</Link><Link to="/privacy">Privacy</Link></div></footer>
  </div>;
}

const COPY = {
  login: ['Your security workspace awaits.', 'Sign in to access your investigations and reports.'],
  register: ['Start investigating with intelligence.', 'Create a private CyberXAI workspace.'],
  forgot: ['Reset your password', 'Request a single-use email link to regain access.'],
  reset: ['Choose a new password', 'Your other sessions will expire after a successful reset.'],
  verify: ['Verify your email', 'Confirm your address to access the workspace.'],
  resend: ['Request a verification link', 'Use the email address attached to your CyberXAI account.'],
};

const PATHS = {
  register: '/api/account/register', forgot: '/api/account/forgot-password',
  reset: '/api/account/reset-password', verify: '/api/account/verify-email',
  resend: '/api/account/resend-verification',
};

function PasswordInput({ label, name, autoComplete, value, onChange, policy }) {
  const [visible, setVisible] = useState(false);
  return <label className="auth-field">{label}
    <span className="auth-password">
      <input className="soc-input" name={name} type={visible ? 'text' : 'password'} autoComplete={autoComplete}
        minLength={policy ? 12 : undefined} maxLength={128} required value={value} onChange={onChange} />
      <button type="button" aria-label={(visible ? 'Hide ' : 'Show ') + label.toLowerCase()} onClick={() => setVisible(!visible)}>
        {visible ? <EyeOff size={17} /> : <Eye size={17} />}
      </button>
    </span>
  </label>;
}

export function AuthPage({ mode }) {
  const { user, signIn } = useAuth();
  const location = useLocation();
  const [data, setData] = useState({ email: '', full_name: '', password: '', confirm_password: '', accepted_terms: false, remember: false });
  const [token] = useState(() => new URLSearchParams(location.hash.slice(1)).get('token') || '');
  const [configuration, setConfiguration] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState('');
  const [title, description] = COPY[mode];
  const newPassword = mode === 'register' || mode === 'reset';
  const from = location.state?.from;
  const destination = typeof from === 'string' && from.startsWith('/') && !from.startsWith('//') ? from : '/workspace';
  const score = Number(data.password.length >= 12) + Number(data.password.length >= 16) + Number(/[^a-z]/i.test(data.password));
  const update = event => setData(old => ({ ...old, [event.target.name]: event.target.type === 'checkbox' ? event.target.checked : event.target.value }));
  useEffect(() => {
    const abort = new AbortController();
    api.get('/api/account/configuration', { signal: abort.signal }).then(res => setConfiguration(res.data)).catch(() => {});
    return () => abort.abort();
  }, []);
  useEffect(() => {
    if (token) window.history.replaceState(window.history.state, '', location.pathname + location.search);
  }, [token, location.pathname, location.search]);

  if (user && mode === 'login') return <Navigate to={destination} replace />;

  async function submit(event) {
    event.preventDefault();
    setError(null);
    if (newPassword && data.password !== data.confirm_password) { setError('Passwords must match.'); return; }
    if (newPassword && (!/[^a-z]/i.test(data.password) || /^\d+$/.test(data.password))) { setError('Use a passphrase or a mix of characters.'); return; }
    setBusy(true);
    try {
      if (mode === 'login') {
        await signIn({ email: data.email, password: data.password, remember: data.remember });
      } else {
        const payload = {
          register: { email: data.email, full_name: data.full_name, password: data.password, confirm_password: data.confirm_password, accepted_terms: data.accepted_terms },
          reset: { token, password: data.password, confirm_password: data.confirm_password },
          verify: { token }, forgot: { email: data.email }, resend: { email: data.email },
        }[mode];
        const response = await api.post(PATHS[mode], payload);
        if (mode === 'register') {
          setSuccess(response.data.email_configured ? 'If the address can be registered, look for a verification link in your inbox.' :
            response.data.verification_required ? 'Email delivery is unavailable. Contact the workspace operator to verify your account.' :
              'Registration was accepted. Email delivery is unavailable in this workspace. You can proceed to sign in.');
        } else if (mode === 'verify') {
          setSuccess('Email verified. You can sign in now.');
        } else if (mode === 'reset') {
          setSuccess('Your password has been updated. Sign in with your new password.');
        } else {
          setSuccess('If this address is eligible, a link will be sent.');
        }
      }
    } catch (failure) { setError(failure); }
    finally { setBusy(false); }
  }

  return <main className="auth-shell">
    <aside className="auth-visual"><Brand /><NetworkArt />
      <div><p className="workspace-kicker">CyberXAI workspace</p><h2>Evidence for every investigation.</h2>
        <p>Bring URL predictions, model explanations, and infrastructure observations into one private workspace.</p></div>
    </aside>
    <section className="auth-form-pane"><div className="auth-form">
      <div className="mobile-brand"><Brand /></div>
      <div className="auth-form-icon">{mode === 'verify' || mode === 'forgot' || mode === 'resend' ? <Mail size={22} /> : <LockKeyhole size={22} />}</div>
      <h1>{title}</h1><p>{description}</p>
      <ErrorNotice error={error} />
      {success ? <div className="auth-success" role="status"><ShieldCheck size={22} /><p>{success}</p>
        <Link className="soc-btn-primary" to="/sign-in" state={{ from }}>Continue to sign in <ArrowRight size={16} /></Link></div> :
        <form onSubmit={submit}>
          {mode === 'register' && <label className="auth-field">Full name<input className="soc-input" name="full_name" autoComplete="name" required minLength={2} maxLength={120} value={data.full_name} onChange={update} /></label>}
          {!['verify', 'reset'].includes(mode) && <label className="auth-field">Email address<input className="soc-input" type="email" name="email" autoComplete="email" required maxLength={254} placeholder="you@example.com" value={data.email} onChange={update} /></label>}
          {(mode === 'login' || newPassword) && <PasswordInput label="Password" name="password" policy={newPassword}
            value={data.password} onChange={update} autoComplete={newPassword ? 'new-password' : 'current-password'} />}
          {newPassword && <>
            <div className="password-strength"><meter min="0" max="3" value={score} aria-label="Password strength" /><span>{['Use at least 12 characters', 'Weak', 'Fair', 'Strong'][score]}</span></div>
            <PasswordInput label="Confirm password" name="confirm_password" policy value={data.confirm_password} onChange={update} autoComplete="new-password" />
          </>}
          {mode === 'login' && <div className="auth-remember"><label><input type="checkbox" name="remember" checked={data.remember} onChange={update} /> Remember me</label>
            <Link to="/forgot-password" state={{ from }}>Forgot password?</Link></div>}
          {mode === 'register' && <label className="auth-checkbox"><input type="checkbox" name="accepted_terms" required checked={data.accepted_terms} onChange={update} />
            <span>I accept the <Link to="/terms">workspace terms</Link> and <Link to="/privacy">privacy policy</Link>.</span></label>}
          {['verify', 'reset'].includes(mode) && !token && <ErrorNotice error="Open the link from your email to continue." />}
          {['register', 'forgot', 'resend'].includes(mode) && configuration?.email_configured === false &&
            <p className="auth-hint">This workspace has no email delivery provider configured.</p>}
          <button className="soc-btn-primary auth-submit" disabled={busy || (['verify', 'reset'].includes(mode) && !token)}>
            {busy ? 'Please wait…' : { login: 'Sign in', register: 'Create account', forgot: 'Request reset link', reset: 'Update password', verify: 'Verify email', resend: 'Request verification link' }[mode]}
            <ArrowRight size={16} />
          </button>
        </form>}
      <div className="auth-links">
        {mode === 'login' ? <><Link state={{ from }} to="/sign-up">Create an account</Link><Link state={{ from }} to="/resend-verification">Resend verification</Link></> :
          <Link to="/sign-in" state={{ from }}>Back to sign in</Link>}
        {mode === 'verify' && <Link to="/resend-verification">Request another link</Link>}
      </div>
    </div></section>
  </main>;
}

export function AccessPage({ kind }) {
  const location = useLocation();
  const { load } = useAuth();
  const variants = {
    expired: ['Your session has expired', 'Sign in again to continue where you left off.'],
    unauthorized: ['Access restricted', 'Your current account has insufficient permissions for this page.'],
    offline: ['The workspace is unreachable', 'Check your connection to the CyberXAI API and try again.'],
  };
  const [title, message] = variants[kind];
  return <main className="public-message"><Brand /><div className="soc-card"><LockKeyhole size={24} /><h1>{title}</h1><p>{message}</p>
    {kind === 'offline' ? <button className="soc-btn-primary" onClick={load}>Retry connection</button> :
      <Link to={kind === 'expired' ? '/sign-in' : '/workspace'} state={location.state} className="soc-btn-primary">
        {kind === 'expired' ? 'Sign in' : 'Return to Command Center'}</Link>}</div></main>;
}

export function Policy({ type }) {
  return <main className="public-message"><Brand /><article className="soc-card">
    <h1>{type === 'privacy' ? 'Workspace privacy' : 'Workspace terms'}</h1>
    {type === 'privacy' ? <><p>CyberXAI stores your account, investigation records, reports, and activity in the configured workspace database. Saved URLs omit query strings and fragments.</p>
      <p>Investigation inputs can be processed by the configured intelligence services. Conversation context is sent to Gemini when you use the copilot. Review your history, export personal data, or delete your account under Profile.</p></> :
      <><p>Use CyberXAI to investigate systems, data, and samples you are authorized to examine. Model outputs and external evidence should be independently verified before acting.</p>
      <p>Protect your account credentials and only share reports with authorized recipients.</p></>}
  </article></main>;
}
