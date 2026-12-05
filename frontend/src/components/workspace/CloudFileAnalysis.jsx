import { useEffect, useState } from 'react';
import { Fingerprint } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useScans } from '../../context/ScanContext';
import api from '../../services/api';
import useRequestScope from '../../utils/requestScope';
import { ErrorNotice, displayTime } from './WorkspaceUI';

export default function CloudFileAnalysis({ scanId }) {
  const { refreshHistory } = useScans();
  const requestSignal = useRequestScope();
  const [file, setFile] = useState(null);
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(() => scanId ? { scan_id: scanId, status: 'pending' } : null);

  useEffect(() => {
    if (result?.status !== 'pending' || error) return;
    const controller = new AbortController();
    const timer = window.setTimeout(async () => {
      try {
        const { data } = await api.get('/api/metadefender/file/' + encodeURIComponent(result.scan_id), { signal: controller.signal });
        if (controller.signal.aborted) return;
        setResult(data);
        if (data.status !== 'pending') refreshHistory();
      } catch (failure) {
        if (!controller.signal.aborted) setError(failure);
      }
    }, 5000);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [result, error, refreshHistory]);

  async function submit(event) {
    event.preventDefault();
    if (!file || !consent || busy) return;
    if (!file.size || file.size > 50 * 1024 * 1024) {
      setError('Choose a non-empty file no larger than 50 MB.');
      return;
    }
    const signal = requestSignal();
    const body = new FormData();
    body.append('file', file);
    body.append('consent', 'true');
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const { data, headers } = await api.post('/api/metadefender/file', body, {
        signal, timeout: 60000, headers: { 'Content-Type': 'multipart/form-data' },
      });
      if (signal.aborted) return;
      if (!data?.scan_id || headers['x-investigation-id'] !== data.scan_id) {
        throw new Error('The API did not return a saved file scan.');
      }
      setResult(data);
      setConsent(false);
      refreshHistory();
    } catch (failure) {
      if (!signal.aborted) setError(failure);
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  return <section className="soc-card workspace-panel identification-panel">
    <div className="workspace-panel-heading"><div><h2>MetaDefender Cloud file scan</h2>
      <p>Check the SHA-256 for an existing report or submit the file for a new scan · up to 50 MB.</p></div><Fingerprint size={19} /></div>
    <form className="workspace-form" onSubmit={submit}>
      <label>Choose file<input className="soc-input" type="file" disabled={busy || result?.status === 'pending'}
        onChange={event => { setFile(event.target.files[0]); setConsent(false); setError(null); }} /></label>
      <label><span><input type="checkbox" checked={consent} disabled={busy} onChange={event => setConsent(event.target.checked)} />
        {' '}I can share the file hash and, if a scan is needed, the file with OPSWAT. The service may retain and share the file or its results.</span></label>
      <button className="soc-btn-primary" disabled={!file || !consent || busy || result?.status === 'pending'}>
        {busy ? 'Checking…' : 'Check file with MetaDefender'}</button>
    </form>
    <ErrorNotice error={error} onRetry={error && result?.status === 'pending' ? () => setError(null) : undefined} />
    {result && <div className="file-result flagship-result">
      <h3>{result.filename || 'Saved file scan'}</h3>
      {result.sha256 && <code>{result.sha256}</code>}
      {result.result_source && <p className="workspace-muted">{result.result_source === 'hash_match' ?
        'Existing report for this SHA-256' : 'New scan for this file'}</p>}
      {Number.isFinite(Date.parse(result.provider_scan_started_at)) &&
        <p className="workspace-muted">Scan started {displayTime(result.provider_scan_started_at)}</p>}
      <p className="workspace-muted" role="status">{result.status === 'pending' ? `Scan in progress${result.progress == null ? '' : ` · ${result.progress}%`}` :
        result.status === 'completed' ? result.verdict :
          `Inconclusive. ${result.reason || 'MetaDefender did not return a usable file verdict.'}`}</p>
      {result.engines != null && <p className="workspace-muted">{result.detections} of {result.engines} engines flagged the file.</p>}
      {result.verdict === 'No threats detected' && <p className="workspace-muted">This report records zero detections at the time of the scan.</p>}
      <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(result.scan_id)}>Open saved evidence</Link>
    </div>}
  </section>;
}
