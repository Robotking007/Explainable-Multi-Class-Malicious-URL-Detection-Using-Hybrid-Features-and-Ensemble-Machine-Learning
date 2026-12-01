import { useState } from 'react';
import { Activity, ArrowRight, ArrowUpRight, ChartNoAxesCombined, FileChartColumn, ScanLine, Shield, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useAuth } from '../context/AuthContext';
import { useBackend } from '../context/BackendContext';
import { Busy, DateInputs, EmptyPanel, ErrorNotice, WorkspaceHeading, displayTime } from '../components/workspace/WorkspaceUI';
import { ranges, useResource } from '../services/workspace';
import useReducedMotion from '../utils/motion';

const colors = { benign: '#41c793', phishing: '#efba58', malware: '#f47b82', defacement: '#a394ff' };
const checkpointLabels = {
  url_voting_classifier: 'Soft-voting ensemble', url_dl_model: 'HybridURLNet', url_gnn_model: 'URLInfraGNN',
  malware_binary_rf: 'Memory binary model', malware_family_rf: 'Memory family model',
};

export default function CommandCenter() {
  const reducedMotion = useReducedMotion();
  const { user } = useAuth();
  const { status, backendMeta, refreshStatus } = useBackend();
  const [range, setRange] = useState(user.preferences?.dashboard_range || '7');
  const [custom, setCustom] = useState({ start: '', end: '' });
  const { data, loading, error, refresh } = useResource('/api/workspace/overview', ranges(range, custom));
  const counts = data?.classes;
  const threats = counts ? counts.phishing + counts.malware + counts.defacement : null;
  const classified = counts ? Object.values(counts).reduce((sum, item) => sum + item, 0) : 0;
  const metrics = [
    [ScanLine, 'Investigations', data?.total, 'All recorded analysis types'],
    [ShieldAlert, 'URL threats', threats, 'Phishing, malware, and defacement'],
    [ShieldCheck, 'Benign URLs', counts?.benign, 'Model classifications'],
    [ChartNoAxesCombined, 'Mean confidence', data?.average_confidence == null ? null : (data.average_confidence * 100).toFixed(1) + '%', 'URL predictions'],
  ];

  return <>
    <WorkspaceHeading label="Operations overview" title="Command Center"
      description={'Welcome, ' + user.name.split(/\s+/)[0] + '. Review the evidence collected across your investigations.'}
      actions={<>
        <label className="workspace-range"><span className="sr-only">Dashboard date range</span>
          <select className="soc-input" value={range} onChange={event => setRange(event.target.value)}>
            <option value="today">Today</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option>
            <option value="90">Last 90 days</option><option value="custom">Custom range</option>
          </select>
        </label>
        <Link className="soc-btn-primary" to="/threat-analyzer"><ScanLine size={16} />New investigation</Link>
      </>} />
    {range === 'custom' && <DateInputs {...custom} onChange={(key, value) => setCustom({ ...custom, [key]: value })} />}
    {error && <div className="workspace-actions"><ErrorNotice error={error} /><button className="soc-btn-secondary" onClick={refresh}>Retry</button></div>}
    <div className="workspace-metrics command-metrics" aria-busy={loading}>
      {metrics.map(([Icon, label, value, detail]) => <article className="soc-card workspace-metric" key={label}>
        <div><p>{label}</p><span><Icon size={17} /></span></div>
        <strong>{typeof value === 'number' ? value.toLocaleString() : value ?? '—'}</strong><small>{detail}</small>
      </article>)}
    </div>
    <div className="workspace-overview-grid">
      <section className="soc-card workspace-panel activity-panel">
        <div className="workspace-panel-heading"><div><h2>Investigation activity</h2><p>Recorded activity by day in UTC</p></div><Activity size={18} /></div>
        {loading && !data ? <Busy text="Loading activity" /> : data?.timeline?.length ?
          <div className="workspace-chart" role="img" aria-label="Number of investigations by date">
            <ResponsiveContainer width="100%" height="100%"><AreaChart data={data.timeline} margin={{ top: 12, right: 12, left: -18, bottom: 0 }}>
              <defs><linearGradient id="scan-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#598aff" stopOpacity={0.4} /><stop offset="100%" stopColor="#598aff" stopOpacity={0.02} /></linearGradient></defs>
              <CartesianGrid stroke="#253047" strokeDasharray="3 6" vertical={false} /><XAxis dataKey="date" tick={{ fill: '#9dabc2', fontSize: 11 }} tickFormatter={date => date.slice(5)} tickLine={false} />
              <YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: '#9dabc2', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: '#151e30', borderColor: '#334464', color: '#eef3fc' }} />
              <Area isAnimationActive={!reducedMotion} animationDuration={360} type="monotone" dataKey="scans" name="Investigations" stroke="#779aff" strokeWidth={2} fill="url(#scan-fill)" dot />
            </AreaChart></ResponsiveContainer>
          </div> : <EmptyPanel icon={Activity} title={error ? 'Activity unavailable' : 'No investigations in this period'}
            text={error ? 'The workspace could not retrieve your activity.' : 'Your completed investigations will appear here.'}
            to={error ? undefined : '/threat-analyzer'} action="Analyze a URL" />}
      </section>
      <section className="soc-card workspace-panel">
        <div className="workspace-panel-heading"><div><h2>URL classification</h2><p>Distribution of classified URLs</p></div><Shield size={18} /></div>
        <div className="workspace-distribution" aria-label={classified ? 'Class distribution' : 'No classifications'}>
          {Object.entries(colors).map(([label, color]) => <span key={label}
            style={{ backgroundColor: color, flexGrow: counts?.[label] || 0 }} title={label} />)}
        </div>
        <div className="workspace-distribution-legend">{Object.entries(colors).map(([label, color]) =>
          <Link to={'/threats/' + label} key={label}><i style={{ backgroundColor: color }} /> <span>{label}</span><strong>{counts?.[label] ?? '—'}</strong></Link>)}</div>
      </section>
    </div>
    <div className="workspace-overview-grid">
      <section className="soc-card workspace-panel">
        <div className="workspace-panel-heading"><div><h2>Recent investigations</h2><p>Latest results from your workspace</p></div>
          <Link to="/scan-history" className="workspace-inline-link">View history <ArrowRight size={15} /></Link></div>
        {data?.recent?.length ? <div className="workspace-list">{data.recent.slice(0, 7).map(item =>
          <Link to={'/scan-history?scan=' + encodeURIComponent(item.id)} key={item.id}>
            <span><strong>{item.url || item.fileName || item.kind.replaceAll('_', ' ')}</strong><small>{displayTime(item.timestamp)}</small></span>
            <span className="workspace-label">{item.classification || (item.status === 'hash_only' ? 'Hash only' : item.kind.replaceAll('_', ' '))}</span>
            <ArrowUpRight size={15} /></Link>)}</div> : <p className="workspace-muted">Recent results will appear after your first investigation.</p>}
      </section>
      <section className="soc-card workspace-panel">
        <div className="workspace-panel-heading"><div><h2>System health</h2><p>Local checkpoint files</p></div>
          <button className="workspace-inline-link" onClick={refreshStatus}>Refresh</button></div>
        {status === 'online' && backendMeta?.models_present ? <div className="workspace-health-list">
          {Object.entries(backendMeta.models_present).map(([key, ready]) => <div key={key}>
            <span>{checkpointLabels[key] || key}</span><span className={'workspace-health ' + (ready ? 'online' : 'offline')}><i />{ready ? 'Present' : 'Missing'}</span>
          </div>)}
        </div> : <p className="workspace-muted">Checkpoint status is {status === 'checking' ? 'loading' : 'unavailable'}.</p>}
      </section>
    </div>
    <div className="workspace-overview-grid">
      <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Model usage</h2><p>Models recorded on investigations in this period</p></div></div>
        {data?.models?.length ? <div className="workspace-health-list">{data.models.map(model => <div key={model.name}><span>{model.name}</span><strong>{model.count}</strong></div>)}</div>
          : <p className="workspace-muted">No model usage recorded in this period.</p>}</section>
      <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Recent downloads</h2><p>Reports downloaded during this period</p></div><Link className="workspace-inline-link" to="/reports"><FileChartColumn size={16} />Reports</Link></div>
        {data?.downloads?.length ? <div className="workspace-list">{data.downloads.map(item => <Link key={item.id + item.timestamp} to={'/reports?q=' + item.id}><span><strong>{item.id}</strong><small>{displayTime(item.timestamp)}</small></span><ArrowRight size={15} /></Link>)}</div>
          : <p className="workspace-muted">Downloaded reports will appear here.</p>}</section>
    </div>
  </>;
}
