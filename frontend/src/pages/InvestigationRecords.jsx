import { useState } from 'react';
import { Activity, Download, FileChartColumn, FileJson, Files, History, RotateCcw, Search, Trash2 } from 'lucide-react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import {
  Busy, DateInputs, Dialog, EmptyPanel, ErrorNotice, Pagination, WorkspaceHeading, WorkspaceNotice, displayTime,
} from '../components/workspace/WorkspaceUI';
import api from '../services/api';
import { downloadFile, useResource } from '../services/workspace';

const SCAN_LABELS = {
  url: 'URL classification', reputation: 'URL reputation lookup', dynamic: 'Dynamic analysis', graph: 'Infrastructure graph', intelligence: 'Host intelligence',
  explainability: 'Explainability', file: 'File identification', cloud_file: 'MetaDefender file scan', memory_sample: 'Memory forensics', static_sample: 'Static PE sample', api_sequence: 'API sequence', sandbox_lookup: 'Falcon hash lookup',
};
const REPORT_OPTIONS = {
  url: 'URL investigation', dynamic: 'Dynamic analysis', malware: 'Malware investigation',
  explainability: 'Explainable AI', activity: 'User activity', combined: 'Combined investigation', evidence: 'Investigation evidence',
};
const scanRoutes = { url: '/threat-analyzer', reputation: '/threat-analyzer', graph: '/infrastructure-graph', dynamic: '/dynamic-analysis', intelligence: '/url-intelligence', explainability: '/explainable-ai' };
const reportKind = kind => ['file', 'cloud_file', 'memory_sample', 'static_sample', 'api_sequence', 'sandbox_lookup'].includes(kind) ? 'malware' :
  ['url', 'dynamic', 'explainability'].includes(kind) ? kind : 'evidence';

function ScanStatus({ item }) {
  const value = item.classification || (item.status === 'hash_only' ? 'Hash only' : item.status || '—');
  const tone = ['benign', 'phishing', 'malware', 'defacement'].includes(value.toLowerCase()) ? value.toLowerCase() : 'neutral';
  return <span className={'classification-chip ' + tone}>{value}</span>;
}

function ObjectPreview({ data }) {
  if (!data || !Object.keys(data).length) return <p className="workspace-muted">No additional evidence was recorded.</p>;
  return <div className="workspace-evidence">{Object.entries(data).map(([key, value]) =>
    <details key={key} open={Object.keys(data).length < 5}>
      <summary>{key.replaceAll('_', ' ')}</summary>
      <pre>{typeof value === 'string' ? value : JSON.stringify(value, null, 2)}</pre>
    </details>)}</div>;
}

function RecordPanel({ id, onClose, onRefresh }) {
  const { data, loading, error } = useResource('/api/investigations/' + encodeURIComponent(id));
  const [actionError, setActionError] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [ready, setReady] = useState(null);

  async function makeReport(format, kind = reportKind(data.kind)) {
    setBusy(true);
    setActionError(null);
    try {
      const { data: report } = await api.post('/api/reports', {
        scan_id: id, format, kind,
      });
      setReady(report);
      await downloadFile('/api/reports/' + report.id + '/download');
    } catch (failure) { setActionError(failure); }
    finally { setBusy(false); }
  }

  async function remove() {
    setBusy(true);
    try { await api.delete('/api/investigations/' + encodeURIComponent(id)); onRefresh(); onClose(); }
    catch (failure) { setActionError(failure); }
    finally { setBusy(false); }
  }

  return <Dialog title="Investigation details" wide onClose={onClose}>
    <ErrorNotice error={error || actionError} />
    {loading ? <Busy text="Retrieving evidence" /> : data && <>
      <div className="workspace-record-title"><div><p className="workspace-kicker">{SCAN_LABELS[data.kind] || data.kind}</p>
        <h3>{data.url || data.fileName || SCAN_LABELS[data.kind]}</h3></div><ScanStatus item={data} /></div>
      <dl className="workspace-detail-grid">
        <div><dt>Investigation ID</dt><dd className="technical">{data.id}</dd></div>
        <div><dt>Recorded</dt><dd>{displayTime(data.timestamp)}</dd></div>
        <div><dt>Model</dt><dd>{data.model_type || '—'}</dd></div>
        <div><dt>Confidence</dt><dd>{data.confidence == null ? '—' : (data.confidence * 100).toFixed(1) + '%'}</dd></div>
        {data.evidence?.threat_intelligence === 'matched' && <div><dt>Verdict basis</dt><dd>Exact threat intelligence match</dd></div>}
        {data.evidence?.model_comparison && data.evidence.model_comparison.classification !== data.classification &&
          <div><dt>Model review</dt><dd>Models disagree · review recommended</dd></div>}
      </dl>
      <div className="workspace-actions">
        <button className="soc-btn-primary" disabled={busy} onClick={() => makeReport('pdf')}><Download size={15} /> PDF report</button>
        <button className="soc-btn-secondary" disabled={busy} onClick={() => makeReport('json')}><FileJson size={15} /> JSON</button>
        {['url', 'file'].includes(data.kind) && <button className="soc-btn-secondary" disabled={busy} onClick={() => makeReport('pdf', 'combined')}><Files size={15} /> Combined report</button>}
        {data.kind === 'url' && <button className="soc-btn-secondary" disabled={busy} onClick={() => makeReport('pdf', 'explainability')}>Attribution report</button>}
        {data.kind === 'url' && <Link className="soc-btn-secondary" to={'/explainable-ai?scan=' + encodeURIComponent(id)}>Explain this scan</Link>}
        {data.kind === 'cloud_file' && <Link className="soc-btn-secondary" to={'/threat-analyzer?mode=file&scan=' + encodeURIComponent(id)}>Open file scan</Link>}
        {data.url && scanRoutes[data.kind] && <Link className="soc-btn-secondary" to={scanRoutes[data.kind] + '?url=' + encodeURIComponent(data.url) +
          (data.kind === 'reputation' ? '&method=' + (data.evidence?.provider === 'MetaDefender Cloud' ? 'metadefender' : 'abuse') : '')}><RotateCcw size={15} /> Repeat analysis</Link>}
        <button className="workspace-icon-button destructive" aria-label="Delete investigation" onClick={() => setConfirm(true)}><Trash2 size={17} /></button>
      </div>
      {confirm && <div className="workspace-confirm"><p>Delete this investigation and its reports?</p>
        <button className="soc-btn-secondary" onClick={() => setConfirm(false)}>Keep record</button>
        <button className="soc-btn-secondary destructive" disabled={busy} onClick={remove}>Delete</button></div>}
      {ready && <p className="workspace-muted" role="status">Report generated. <Link to={'/reports?q=' + ready.id}>Open Reports Center</Link></p>}
      <ObjectPreview data={data.evidence} />
    </>}
  </Dialog>;
}

export function HistoryPage() {
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const navigate = useNavigate();
  const [filters, setFilters] = useState({
    kind: '', classification: params.get('classification') || '', model: params.get('model') || '', start: '', end: '', minimum_confidence: '', minimum_risk: '', sort: 'newest',
  });
  const [page, setPage] = useState(1);
  const [feedback, setFeedback] = useState(null);
  const query = params.get('q') || '';
  const selected = params.get('scan');
  const cleaned = Object.fromEntries(Object.entries(filters).filter(([, value]) => value !== ''));
  const { data, loading, error, refresh } = useResource('/api/investigations', { ...cleaned, q: query, page });
  const update = (key, value) => { setFilters(old => ({ ...old, [key]: value })); setPage(1); };
  const setParam = (key, value) => setParams(old => {
    const next = new URLSearchParams(old);
    if (value) next.set(key, value); else next.delete(key);
    return next;
  }, { replace: true });
  const [exporting, setExporting] = useState(false);

  async function exportCsv() {
    setFeedback(null);
    setExporting(true);
    try { await downloadFile('/api/exports/history.csv', { ...cleaned, q: query }); setFeedback('CSV download started.'); }
    catch (failure) { setFeedback(failure); }
    finally { setExporting(false); }
  }

  return <>
    <WorkspaceHeading label="Activity" title="Scan History" description="Search and review your saved investigation evidence."
      actions={<button className="soc-btn-secondary" disabled={exporting} onClick={exportCsv}><Download size={16} />{exporting ? 'Preparing CSV…' : 'Export CSV'}</button>} />
    <section className="soc-card workspace-panel">
      <div className="workspace-filters">
        <label className="workspace-search-field"><Search size={16} /><input className="soc-input" placeholder="Search URL, file, model, or ID" aria-label="Search investigations" maxLength={200} value={query}
          onChange={event => { setPage(1); setParam('q', event.target.value); }} /></label>
        <select className="soc-input" aria-label="Analysis type" value={filters.kind} onChange={event => update('kind', event.target.value)}>
          <option value="">All analysis types</option>{Object.entries(SCAN_LABELS).map(([kind, title]) => <option key={kind} value={kind}>{title}</option>)}
        </select>
        <select className="soc-input" aria-label="Threat class" value={filters.classification} onChange={event => update('classification', event.target.value)}>
          <option value="">All threat classes</option>{['benign', 'phishing', 'malware', 'defacement', 'unresolved'].map(label => <option key={label}>{label}</option>)}
        </select>
        <select className="soc-input" aria-label="Sort records" value={filters.sort} onChange={event => update('sort', event.target.value)}>
          <option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="confidence">Confidence</option>
        </select>
      </div>
      <details className="workspace-refine"><summary>More filters</summary><div className="workspace-filters">
        <DateInputs {...filters} onChange={update} />
        <label>Model<input className="soc-input" value={filters.model} placeholder="e.g. deep_learning" onChange={event => update('model', event.target.value)} /></label>
        <label>Minimum confidence (%)<input className="soc-input" type="number" min="0" max="100" value={filters.minimum_confidence === '' ? '' : Number(filters.minimum_confidence) * 100} onChange={event => update('minimum_confidence', event.target.value === '' ? '' : Number(event.target.value) / 100)} /></label>
        <label>Minimum risk score<input className="soc-input" type="number" min="0" value={filters.minimum_risk} onChange={event => update('minimum_risk', event.target.value)} /></label>
      </div></details>
      <ErrorNotice error={error || (typeof feedback === 'object' ? feedback : null)} />
      <WorkspaceNotice message={typeof feedback === 'string' ? feedback : ''} onDismiss={() => setFeedback(null)} />
      {loading && !data ? <Busy text="Loading history" /> : data?.items.length ? <>
        <div className="workspace-table-wrap" aria-busy={loading}><table className="workspace-table">
          <thead><tr><th>Investigation</th><th>Analysis</th><th>Classification</th><th>Confidence</th><th>Recorded</th><th><span className="sr-only">Open</span></th></tr></thead>
          <tbody>{data.items.map(item => <tr key={item.id}><td><strong>{item.url || item.fileName || item.id}</strong><small>{item.model_type || item.id}</small></td>
            <td>{SCAN_LABELS[item.kind] || item.kind}</td><td><ScanStatus item={item} /></td><td>{item.confidence == null ? '—' : (item.confidence * 100).toFixed(1) + '%'}</td>
            <td>{displayTime(item.timestamp)}</td><td><button className="workspace-inline-link" onClick={() => setParam('scan', item.id)}>Open</button></td>
          </tr>)}</tbody>
        </table></div><Pagination page={page} size={25} total={data.total} onChange={setPage} />
      </> : !error && <EmptyPanel icon={History} title="No matching investigations" text="Try different filters or run a new investigation."
        to="/threat-analyzer" action="New analysis" />}
    </section>
    {selected && <RecordPanel key={selected} id={selected} onClose={() => state?.returnPath ? navigate(state.returnPath) : setParam('scan', '')} onRefresh={refresh} />}
  </>;
}

export function ActivityPage() {
  const [filters, setFilters] = useState({ start: '', end: '' });
  const [page, setPage] = useState(1);
  const { data, loading, error } = useResource('/api/workspace/activity', { page, start: filters.start || undefined, end: filters.end || undefined });

  return <>
    <WorkspaceHeading label="Activity" title="Activity Timeline" description="Review account events, analyses, and report actions." />
    <section className="soc-card workspace-panel">
      <DateInputs {...filters} onChange={(key, value) => { setFilters(old => ({ ...old, [key]: value })); setPage(1); }} />
      <ErrorNotice error={error} />
      {loading && !data ? <Busy /> : data?.items.length ? <>
        <div className="workspace-timeline">{data.items.map(item => <article key={item.id}>
          <span><Activity size={15} /></span><div><h3>{SCAN_LABELS[item.action] || item.action.replaceAll('_', ' ')}</h3>
            <p>{displayTime(item.timestamp)}{item.resource_id && ' · ' + item.resource_id}</p></div>
          <span className="workspace-label">{item.status.replaceAll('_', ' ')}</span>
        </article>)}</div>
        <Pagination page={page} size={40} total={data.total} onChange={setPage} />
      </> : !error && <EmptyPanel icon={Activity} title="No events in this period" text="Change the date range to view more activity." />}
    </section>
  </>;
}

export function ReportsPage() {
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get('q') || '');
  const [dates, setDates] = useState({ start: '', end: '' });
  const [page, setPage] = useState(1);
  const [confirmation, setConfirmation] = useState(null);
  const [operation, setOperation] = useState('');
  const [feedback, setFeedback] = useState(null);
  const { data, loading, error, refresh } = useResource('/api/reports', {
    page, q, start: dates.start || undefined, end: dates.end || undefined,
  });

  async function run(key, action, success) {
    setOperation(key);
    setFeedback(null);
    try { await action(); setFeedback(success); refresh(); }
    catch (failure) { setFeedback(failure); }
    finally { setOperation(''); }
  }

  return <>
    <WorkspaceHeading label="Activity" title="Reports Center" description="Preview and export reports generated from your saved evidence."
      actions={<Link className="soc-btn-secondary" to="/scan-history">Open investigations</Link>} />
    <section className="soc-card workspace-panel">
      <div className="workspace-filters">
        <label className="workspace-search-field"><Search size={16} /><input className="soc-input" aria-label="Search reports" value={q} maxLength={180} placeholder="Find a report type or ID" onChange={event => { setQ(event.target.value); setPage(1); }} /></label>
        <DateInputs {...dates} onChange={(key, value) => { setDates(old => ({ ...old, [key]: value })); setPage(1); }} />
        <button className="soc-btn-primary" disabled={!!operation} onClick={() => run('activity', () => api.post('/api/reports', { kind: 'activity', format: 'pdf', start: dates.start || null, end: dates.end || null }), 'Activity report is ready.')}>
          <FileChartColumn size={16} />{operation === 'activity' ? 'Preparing…' : 'Generate activity report'}
        </button>
      </div>
      <ErrorNotice error={error || (typeof feedback === 'object' ? feedback : null)} />
      <WorkspaceNotice message={typeof feedback === 'string' ? feedback : ''} onDismiss={() => setFeedback(null)} />
      {loading && !data ? <Busy text="Loading reports" /> : data?.items.length ? <>
        <div className="workspace-table-wrap"><table className="workspace-table"><thead><tr><th>Report</th><th>Investigation</th><th>Generated</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>{data.items.map(item => <tr key={item.id}><td><strong>{item.title || REPORT_OPTIONS[item.kind]}</strong><small>{item.format.toUpperCase()} · {item.id}</small></td>
            <td>{item.scan_id ? <Link className="workspace-inline-link" to={'/scan-history?scan=' + item.scan_id}>Open investigation</Link> : 'Activity summary'}</td>
            <td>{displayTime(item.created_at)}</td><td><span className="classification-chip benign">{item.status}</span></td>
            <td><div className="workspace-actions">
              <Link className="workspace-inline-link" to={'/reports/' + encodeURIComponent(item.id)}>Preview</Link>
              <button className="workspace-icon-button" disabled={!!operation} aria-label="Download report" onClick={() => run(item.id, () => downloadFile('/api/reports/' + item.id + '/download'), 'Download started.')}><Download size={16} /></button>
              <button className="workspace-icon-button" disabled={!!operation} aria-label="Regenerate report" onClick={() => run(item.id, () => api.post('/api/reports/' + item.id + '/regenerate'), 'A new report was generated.')}><RotateCcw size={16} /></button>
              <button className="workspace-icon-button destructive" disabled={!!operation} aria-label="Delete report" onClick={() => setConfirmation(item.id)}><Trash2 size={16} /></button>
            </div></td></tr>)}</tbody></table></div>
        <Pagination page={page} size={25} total={data.total} onChange={setPage} />
      </> : !error && <EmptyPanel icon={Files} title="No reports match your search" text="Generate an activity report or open a saved investigation to create an evidence report." to="/scan-history" action="View scan history" />}
    </section>
    {confirmation && <Dialog title="Delete this report?" onClose={() => setConfirmation(null)}>
      <p className="workspace-muted">The associated investigation will remain available.</p><div className="workspace-actions">
        <button className="soc-btn-secondary" onClick={() => setConfirmation(null)}>Cancel</button>
        <button className="soc-btn-secondary destructive" onClick={() => { run(confirmation, () => api.delete('/api/reports/' + confirmation), 'Report deleted.'); setConfirmation(null); }}>Delete report</button>
      </div>
    </Dialog>}
  </>;
}
