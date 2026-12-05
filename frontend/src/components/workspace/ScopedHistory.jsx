import { useState } from 'react';
import { Download, FileText, History } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import api from '../../services/api';
import { downloadFile, useResource } from '../../services/workspace';
import { Busy, DateInputs, ErrorNotice, Pagination, displayTime } from './WorkspaceUI';

export default function ScopedHistory({ scope, title = 'Investigation history', emptyMessage = 'No saved investigations match this view.', returnPath, onSelect, revision = 0 }) {
  const [params, setParams] = useSearchParams();
  const dates = { start: params.get('start') || '', end: params.get('end') || '' };
  const [page, setPage] = useState(1);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState(null);
  const boundaries = { start: dates.start || undefined, end: dates.end || undefined };
  const filters = { ...scope, ...boundaries };
  const overview = useResource('/api/workspace/overview', filters, revision);
  const listing = useResource('/api/investigations', { ...filters, page, limit: 10 }, revision);

  async function exportData(format) {
    setBusy(true);
    setError(null);
    setMessage('');
    try {
      if (format === 'pdf') {
        const { data } = await api.post('/api/reports', { kind: 'activity', format, scope, ...boundaries });
        await downloadFile('/api/reports/' + data.id + '/download');
      } else {
        await downloadFile('/api/exports/history.' + format, filters);
      }
      setMessage(format.toUpperCase() + ' download started.');
    } catch (failure) { setError(failure); }
    finally { setBusy(false); }
  }

  return <section className="soc-card workspace-panel scoped-history">
    <div className="workspace-panel-heading"><div><h2>{title}</h2><p>Saved evidence for your account and selected UTC dates.</p></div><History size={19} /></div>
    <div className="scope-tools">
      <DateInputs {...dates} onChange={(field, value) => {
        const updated = new URLSearchParams(params);
        if (value) updated.set(field, value); else updated.delete(field);
        setParams(updated, { replace: true });
        setPage(1);
      }} />
      <div className="workspace-actions">
        <button className="soc-btn-secondary" disabled={busy} onClick={() => exportData('pdf')}><FileText size={15} />Activity PDF</button>
        {['csv', 'json'].map(format => <button key={format} className="soc-btn-secondary" disabled={busy} onClick={() => exportData(format)}><Download size={15} />{format.toUpperCase()}</button>)}
      </div>
    </div>
    <ErrorNotice error={error || overview.error || listing.error} />
    {message && <p className="workspace-muted" role="status">{message}</p>}
    <div className="scope-summary">
      <span><strong>{overview.data?.total?.toLocaleString() ?? '—'}</strong> investigations</span>
      <span><strong>{overview.data?.average_confidence == null ? '—' : (overview.data.average_confidence * 100).toFixed(1) + '%'}</strong> mean confidence</span>
      <span><strong>{overview.data?.models?.length ?? '—'}</strong> recorded models</span>
    </div>
    {listing.loading && !listing.data ? <Busy text="Loading saved investigations" /> : listing.data?.items.length ? <>
      <div className="workspace-table-wrap"><table className="workspace-table"><thead><tr><th>Investigation</th><th>Outcome</th><th>Confidence</th><th>Recorded</th><th>Actions</th></tr></thead>
      <tbody>{listing.data.items.map(item => <tr key={item.id}><td><strong>{item.url || item.fileName || item.kind.replaceAll('_', ' ')}</strong><small>{item.model_type || item.id}</small></td>
        <td>{item.classification || (item.status === 'hash_only' ? 'Hash only' : item.status)}</td>
        <td>{item.confidence == null ? '—' : (item.confidence * 100).toFixed(1) + '%'}</td><td>{displayTime(item.timestamp)}</td>
        <td><div className="workspace-actions">{onSelect && <button className="workspace-inline-link" onClick={() => onSelect(item.id)}>Open</button>}
        <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(item.id)} state={{ returnPath: returnPath && returnPath + (params.size ? '?' + params.toString() : '') }}>Evidence & reports</Link></div></td></tr>)}</tbody></table></div>
      <Pagination page={page} size={10} total={listing.data.total} onChange={setPage} />
    </> : !listing.error && <p className="scope-empty">{emptyMessage}</p>}
  </section>;
}
