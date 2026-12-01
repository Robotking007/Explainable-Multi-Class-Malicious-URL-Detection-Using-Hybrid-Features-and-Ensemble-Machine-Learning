import { useState } from 'react';
import { ArrowUpRight, Copy, Fingerprint, Upload } from 'lucide-react';
import { Link } from 'react-router-dom';
import { identifyFile, MALWARE_MODULES } from '../../services/malwareService';
import { Busy, ErrorNotice } from './WorkspaceUI';
import useRequestScope from '../../utils/requestScope';

export default function FileIdentification({ module, onResult }) {
  const requestSignal = useRequestScope();
  const details = MALWARE_MODULES.find(item => item.id === module);
  const [file, setFile] = useState(null);
  const [drag, setDrag] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState('');

  function select(candidate) {
    if (!candidate || busy) return;
    setResult(null);
    setNotice('');
    if (!candidate.size || candidate.size > details.maxSizeMb * 1024 * 1024) {
      setError('Choose a non-empty file no larger than ' + details.maxSizeMb + ' MB.');
      setFile(null);
      return;
    }
    setFile(candidate);
    setError(null);
  }

  async function run(event) {
    event.preventDefault();
    if (!file || busy) return;
    setError(null); setBusy(true); setProgress(null); setResult(null);
    const signal = requestSignal();
    try {
      const saved = await identifyFile(file, module, { signal, onProgress: setProgress });
      if (signal.aborted) return;
      setResult(saved);
      onResult?.();
    } catch (failure) { if (!signal.aborted) setError(failure); }
    finally { if (!signal.aborted) setBusy(false); }
  }

  return <section className="soc-card workspace-panel identification-panel">
    <div className="workspace-panel-heading"><div><h2>File identification</h2>
      <p>Identify a file by SHA-256 and save its metadata. Classification requires prepared input.</p></div><Fingerprint size={19} /></div>
    <form onSubmit={run}>
      <div className={'file-drop' + (drag ? ' drag-active' : '')} onDragOver={event => { event.preventDefault(); setDrag(!busy); }}
        onDragLeave={() => setDrag(false)} onDrop={event => { event.preventDefault(); setDrag(false); select(event.dataTransfer.files[0]); }}>
        <Upload size={20} />
        <label className="file-select">Choose file
          <input type="file" aria-label="Choose file" disabled={busy} onChange={event => { select(event.currentTarget.files[0]); event.currentTarget.value = ''; }} />
        </label><p>or drop it here · up to {details.maxSizeMb} MB</p>
        {file && <p className="technical">{file.name} · {file.size.toLocaleString()} bytes</p>}
        <button className="soc-btn-primary" disabled={!file || busy}>{busy ? 'Identifying…' : 'Identify file'}</button>
      </div>
    </form>
    <ErrorNotice error={error} />
    {busy && (progress == null || progress >= 100 ? <Busy text={progress === 100 ? 'Waiting for SHA-256' : 'Sending file'} /> :
      <p className="file-progress" role="status"><progress max={100} value={progress} aria-label="File upload progress" /> {progress}% uploaded</p>)}
    {result && <div className="file-result flagship-result">
      <span className="workspace-label">Hash only</span><h3>{result.fileName}</h3>
      <code>{result.sha256}</code>
      <div className="workspace-actions">
        <button className="soc-btn-secondary" onClick={async () => {
          try { await navigator.clipboard.writeText(result.sha256); setNotice('SHA-256 copied.'); }
          catch { setNotice('Clipboard access is unavailable.'); }
        }}><Copy size={15} />Copy hash</button>
        <Link className="soc-btn-secondary" to={'/malware/falcon?hash=' + result.sha256 + '&scan=' + encodeURIComponent(result.id)}>Open in Falcon <ArrowUpRight size={15} /></Link>
        <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(result.id)}>Evidence & reports</Link>
      </div>
    </div>}
    {notice && <p role="status" className="workspace-muted">{notice}</p>}
  </section>;
}
