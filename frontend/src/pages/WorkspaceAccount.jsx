import { useState } from 'react';
import { Download, UserRound } from 'lucide-react';
import { Link } from 'react-router-dom';
import { ErrorNotice, WorkspaceHeading, displayTime } from '../components/workspace/WorkspaceUI';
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
  const { user, updateUser } = useAuth();
  const [name, setName] = useState(user.name);
  const operation = useOperation();
  const { data: activity } = useResource('/api/workspace/activity');

  return <>
    <WorkspaceHeading label="Settings" title="Workspace Profile" description="Change your display name or export workspace data."
      actions={<Link to="/profile/preferences" className="soc-btn-secondary">Preferences</Link>} />
    <Status operation={operation} />
    <div className="workspace-overview-grid">
      <section className="soc-card workspace-panel">
        <div className="workspace-panel-heading"><h2>Display name</h2><UserRound size={18} /></div>
        <form className="workspace-form" onSubmit={event => { event.preventDefault(); operation.run(async () => {
          updateUser((await api.patch('/api/account/profile', { full_name: name })).data);
        }, 'Profile updated.'); }}>
          <label>Full name<input className="soc-input" autoComplete="name" value={name} required minLength={2} maxLength={120} onChange={event => setName(event.target.value)} /></label>
          <button className="soc-btn-primary" disabled={operation.busy}>Save profile</button>
        </form>
      </section>

    </div>
    <div className="workspace-overview-grid">
      <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Workspace data</h2></div></div>
        <div className="workspace-actions"><button className="soc-btn-secondary" disabled={operation.busy}
          onClick={() => operation.run(() => downloadFile('/api/exports/personal.json'), 'Workspace data download started.')}><Download size={16} /> Export workspace data</button></div>
      </section>
      <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Recent workspace activity</h2></div><Link className="workspace-inline-link" to="/activity">View all</Link></div>
        <div className="workspace-health-list">{activity?.items.slice(0, 4).map(event => <div key={event.id}><span>{event.action.replaceAll('_', ' ')}</span><small>{displayTime(event.timestamp)}</small></div>)}</div>
      </section>
    </div>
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
    <WorkspaceHeading label="Settings" title="Preferences" description="Set defaults for your investigations, dashboard, and record retention."
      actions={<Link to="/settings" className="soc-btn-secondary">System settings</Link>} />
    <Status operation={operation} />
      <section className="soc-card workspace-panel preference-sheet">
        <div className="workspace-panel-heading"><div><h2>Workspace preferences</h2><p>Defaults apply to this workspace</p></div></div>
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
