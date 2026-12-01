import { useState } from 'react';
import { Download, LockKeyhole, LogOut, ShieldCheck, UserRound } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Busy, Dialog, ErrorNotice, WorkspaceHeading, displayTime } from '../components/workspace/WorkspaceUI';
import { useAuth } from '../context/AuthContext';
import api from '../services/api';
import { downloadFile, useResource } from '../services/workspace';

function useOperation() {
  const [state, setState] = useState({ busy: false, message: '', error: null });
  async function run(task, message) {
    setState({ busy: true, message: '', error: null });
    try { await task(); setState({ busy: false, message, error: null }); }
    catch (error) { setState({ busy: false, message: '', error }); }
  }
  return { ...state, run };
}

function Status({ operation }) {
  return <><ErrorNotice error={operation.error} />{operation.message && <p className="workspace-muted" role="status">{operation.message}</p>}</>;
}

export function ProfilePage() {
  const { user, updateUser, clearSession } = useAuth();
  const [name, setName] = useState(user.name);
  const [confirm, setConfirm] = useState(false);
  const operation = useOperation();
  const deletion = useOperation();
  const { data: activity } = useResource('/api/workspace/activity');

  return <>
    <WorkspaceHeading label="Account" title="My Profile" description="Manage your identity, workspace preferences, and personal data."
      actions={<><Link to="/profile/security" className="soc-btn-secondary"><LockKeyhole size={16} />Security settings</Link><Link to="/profile/preferences" className="soc-btn-secondary">Preferences</Link></>} />
    <Status operation={operation} />
    <div className="workspace-overview-grid">
      <section className="soc-card workspace-panel">
        <div className="workspace-panel-heading"><div><h2>Account information</h2><p>{user.email}</p></div><UserRound size={18} /></div>
        <dl className="workspace-detail-grid"><div><dt>Email status</dt><dd>{user.verified ? 'Verified' : 'Pending verification'}</dd></div>
          <div><dt>Member since</dt><dd>{displayTime(user.created_at)}</dd></div></dl>
        <form className="workspace-form" onSubmit={event => { event.preventDefault(); operation.run(async () => {
          updateUser((await api.patch('/api/account/profile', { full_name: name })).data);
        }, 'Profile updated.'); }}>
          <label>Full name<input className="soc-input" autoComplete="name" value={name} required minLength={2} maxLength={120} onChange={event => setName(event.target.value)} /></label>
          <button className="soc-btn-primary" disabled={operation.busy}>Save profile</button>
        </form>
        {!user.verified && <button className="workspace-inline-link" disabled={operation.busy}
          onClick={() => operation.run(() => api.post('/api/account/resend-verification', { email: user.email }), 'If eligible, a verification link will be sent.')}>Resend verification</button>}
      </section>

    </div>
    <div className="workspace-overview-grid">
      <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Personal data</h2><p>Export or delete your account records</p></div></div>
        <div className="workspace-actions"><button className="soc-btn-secondary" disabled={operation.busy}
          onClick={() => operation.run(() => downloadFile('/api/exports/personal.json'), 'Personal data download started.')}><Download size={16} /> Export personal data</button>
          <button className="soc-btn-secondary destructive" onClick={() => setConfirm(true)}>Delete account</button></div>
      </section>
      <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Recent account activity</h2></div><Link className="workspace-inline-link" to="/activity">View all</Link></div>
        <div className="workspace-health-list">{activity?.items.slice(0, 4).map(event => <div key={event.id}><span>{event.action.replaceAll('_', ' ')}</span><small>{displayTime(event.timestamp)}</small></div>)}</div>
      </section>
    </div>
    {confirm && <Dialog title="Delete your account?" onClose={() => setConfirm(false)}>
      <p className="workspace-muted">This permanently removes your account, activity, investigations, reports, and sessions.</p>
      <Status operation={deletion} />
      <form className="workspace-form" onSubmit={event => {
        event.preventDefault();
        const password = new FormData(event.currentTarget).get('password');
        deletion.run(async () => { await api.delete('/api/account/me', { data: { password } }); clearSession(); }, 'Account deleted.');
      }}>
        <label>Confirm your password<input className="soc-input" name="password" type="password" autoComplete="current-password" required /></label>
        <button className="soc-btn-secondary destructive" disabled={deletion.busy}>Permanently delete account</button>
      </form>
    </Dialog>}
  </>;
}

export function PreferencesPage() {
  const { user, updateUser } = useAuth();
  const [preferences, setPreferences] = useState({
    theme: user.preferences.theme || 'dark', default_model: user.preferences.default_model || 'auto',
    dashboard_range: user.preferences.dashboard_range || '7', retention_days: user.preferences.retention_days ?? '',
  });
  const operation = useOperation();
  return <div className="preferences-workspace">
    <WorkspaceHeading label="Account" title="Preferences" description="Set defaults for your investigations, dashboard, and record retention."
      actions={<Link to="/settings" className="soc-btn-secondary">System settings</Link>} />
    <Status operation={operation} />
      <section className="soc-card workspace-panel preference-sheet">
        <div className="workspace-panel-heading"><div><h2>Workspace preferences</h2><p>Defaults apply to this account</p></div></div>
        <form className="workspace-form" onSubmit={event => { event.preventDefault(); operation.run(async () => {
          const payload = { ...preferences, retention_days: preferences.retention_days === '' ? null : Number(preferences.retention_days) };
          updateUser((await api.patch('/api/account/preferences', payload)).data);
        }, 'Preferences saved.'); }}>
          <label>Theme<select className="soc-input" value={preferences.theme} onChange={event => setPreferences({ ...preferences, theme: event.target.value })}>
            <option value="dark">Dark</option><option value="contrast">High contrast</option>
          </select></label>
          <label>Default model<select className="soc-input" value={preferences.default_model} onChange={event => setPreferences({ ...preferences, default_model: event.target.value })}>
            <option value="auto">Automatic</option><option value="dl">HybridURLNet</option><option value="gnn">URLInfraGNN</option><option value="ensemble">Soft-voting ensemble</option>
          </select></label>
          <label>Default date range<select className="soc-input" value={preferences.dashboard_range} onChange={event => setPreferences({ ...preferences, dashboard_range: event.target.value })}>
            <option value="today">Today</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option>
          </select></label>
          <label>Retention period in days<input className="soc-input" type="number" min="1" max="3650" value={preferences.retention_days} placeholder="Keep until deleted"
            onChange={event => setPreferences({ ...preferences, retention_days: event.target.value })} /></label>
          <p className="workspace-muted">Retention applies when the workspace operator runs scheduled cleanup.</p>
          <button className="soc-btn-primary" disabled={operation.busy}>Save preferences</button>
        </form>
      </section>
  </div>;
}

export function SecurityPage() {
  const { signOut, clearSession } = useAuth();
  const { data, loading, error, refresh } = useResource('/api/account/sessions');
  const operation = useOperation();
  const [confirmation, setConfirmation] = useState(false);

  return <>
    <WorkspaceHeading label="Account" title="Security" description="Manage your password and active browser sessions." />
    <Status operation={operation} />
    <div className="workspace-overview-grid">
      <section className="soc-card workspace-panel">
        <div className="workspace-panel-heading"><div><h2>Active sessions</h2><p>Revoke access from another browser or device</p></div><ShieldCheck size={18} /></div>
        <ErrorNotice error={error} />
        {loading && !data ? <Busy /> : <div className="workspace-session-list">{data?.map(session => <div key={session.id}>
          <span><strong>{session.current ? 'Current browser' : 'Browser session'}</strong>
            <small>Created {displayTime(session.created_at)}</small><small>Expires {displayTime(session.expires_at)}</small></span>
          <button className="soc-btn-secondary" disabled={operation.busy} onClick={() => operation.run(async () => {
            await api.delete('/api/account/sessions/' + session.id); if (session.current) clearSession(); else refresh();
          }, 'Session revoked.')}>Revoke</button></div>)}</div>}
        <button className="soc-btn-secondary" onClick={() => setConfirmation(true)}><LogOut size={16} /> Sign out from all devices</button>
      </section>
      <section className="soc-card workspace-panel">
        <div className="workspace-panel-heading"><div><h2>Change password</h2><p>Changing your password revokes all active sessions.</p></div></div>
        <form className="workspace-form" onSubmit={event => {
          event.preventDefault();
          const payload = Object.fromEntries(new FormData(event.currentTarget));
          operation.run(async () => { await api.post('/api/account/change-password', payload); clearSession(); }, 'Password changed.');
        }}>
          <label>Current password<input className="soc-input" name="current_password" type="password" autoComplete="current-password" required maxLength={128} /></label>
          <label>New password<input className="soc-input" name="password" type="password" autoComplete="new-password" required minLength={12} maxLength={128} /></label>
          <label>Confirm password<input className="soc-input" name="confirm_password" type="password" autoComplete="new-password" required minLength={12} maxLength={128} /></label>
          <button className="soc-btn-primary" disabled={operation.busy}>Update password</button>
        </form>
      </section>
    </div>
    {confirmation && <Dialog title="Sign out from all devices?" onClose={() => setConfirmation(false)}>
      <p className="workspace-muted">All active browser sessions, including this one, will expire.</p>
      <Status operation={operation} />
      <div className="workspace-actions"><button className="soc-btn-secondary" onClick={() => setConfirmation(false)}>Cancel</button>
        <button className="soc-btn-primary" disabled={operation.busy} onClick={() => operation.run(() => signOut(true), 'All sessions revoked.')}>Sign out everywhere</button></div>
    </Dialog>}
  </>;
}
