import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, FileCode, FileScan, GitBranch, LockKeyhole, Monitor, ScanLine } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import api from '../services/api';
import { useBackend } from '../context/BackendContext';
import { webUrl } from '../utils/webUrl';
import useRequestScope from '../utils/requestScope';

const DOM_FIELDS = [
  ['page_title', 'Page title'], ['forms_count', 'Forms'], ['password_fields', 'Password fields'],
  ['hidden_iframes', 'Hidden iframes'], ['elements_total', 'DOM elements'], ['external_scripts', 'External scripts'],
  ['js_obfuscation_score', 'JS obfuscation score'],
  ['form_action_external', 'External form destination', (value, dom) => {
    if (value) return dom.external_form_hosts?.join(', ') || 'Observed';
    return dom.forms_count === 0 ? 'No forms found' : 'No cross-host form action found';
  }],
  ['page_title_brand_mismatch', 'Brand title mismatch', (value, dom) => {
    if (value) return dom.title_keywords?.length ? `Title keywords differ from host (${dom.title_keywords.join(', ')})` : 'Observed';
    return dom.title_keywords?.length ? 'Title keyword matches the host' : 'No monitored keywords in the title';
  }],
];

function shown(value) {
  if (value == null || value === '') return '—';
  return typeof value === 'boolean' ? (value ? 'Observed' : 'Not observed') : String(value);
}

function EvidenceGrid({ source, fields }) {
  return <dl className="workspace-detail-grid">{fields.map(([key, title, format = shown]) => <div key={key}><dt>{title}</dt><dd>{source?.[key] == null ? '—' : format(source[key], source)}</dd></div>)}</dl>;
}

const REMOTE_KEYS = new Set([
  'Backspace', 'Delete', 'Enter', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End', 'PageUp', 'PageDown',
]);

function LivePreview({ url, enabled }) {
  const { apiUrl } = useBackend();
  const connection = useRef(null);
  const canvas = useRef(null);
  const lastMove = useRef(0);
  const [status, setStatus] = useState('idle');
  const [error, setError] = useState(null);
  const running = status === 'starting' || status === 'live';

  useEffect(() => () => {
    const socket = connection.current;
    connection.current = null;
    socket?.close();
  }, []);

  useEffect(() => {
    const viewport = canvas.current;
    function scroll(event) {
      const socket = connection.current;
      if (socket?.readyState !== WebSocket.OPEN) return;
      event.preventDefault();
      const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? 600 : 1;
      socket.send(JSON.stringify({ type: 'wheel', deltaX: event.deltaX * unit, deltaY: event.deltaY * unit }));
    }
    viewport.addEventListener('wheel', scroll, { passive: false });
    return () => viewport.removeEventListener('wheel', scroll);
  }, []);

  function start() {
    const address = new URL(apiUrl.replace(/\/+$/, '') + '/api/dynamic-analysis/preview', window.location.href);
    address.protocol = address.protocol === 'https:' ? 'wss:' : 'ws:';
    const socket = new WebSocket(address);
    connection.current = socket;
    setError(null);
    setStatus('starting');
    let pending = null;
    let drawing = false;
    let displayed = false;

    socket.addEventListener('open', () => socket.send(JSON.stringify({ url })));
    socket.addEventListener('message', async event => {
      if (connection.current !== socket) return;
      if (typeof event.data === 'string') {
        setError(JSON.parse(event.data).error);
        return;
      }
      pending = event.data;
      if (drawing) return;
      drawing = true;
      try {
        while (pending && connection.current === socket) {
          const frame = pending;
          pending = null;
          const bitmap = await createImageBitmap(frame);
          if (connection.current === socket && canvas.current) {
            canvas.current.getContext('2d').drawImage(bitmap, 0, 0, 960, 600);
            if (!displayed) {
              displayed = true;
              setStatus('live');
            }
          }
          bitmap.close();
        }
      } catch {
        setError('The browser could not display the live session.');
        socket.close();
      } finally {
        drawing = false;
      }
    });
    socket.addEventListener('error', () => {
      if (connection.current === socket) setError('The isolated browser connection failed.');
    });
    socket.addEventListener('close', event => {
      if (connection.current !== socket) return;
      connection.current = null;
      setStatus('ended');
      if (event.code === 1011) setError('The isolated browser session ended unexpectedly.');
    });
  }

  function stop() {
    const socket = connection.current;
    connection.current = null;
    socket?.close();
    setStatus('stopped');
  }

  function send(input) {
    const socket = connection.current;
    if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify(input));
  }

  function pointer(event, type) {
    if (type === 'move') {
      if (event.timeStamp - lastMove.current < 45) return;
      lastMove.current = event.timeStamp;
    } else if (event.button !== 0) {
      return;
    }
    if (type === 'down') {
      event.currentTarget.focus();
      event.currentTarget.setPointerCapture(event.pointerId);
    }
    const bounds = event.currentTarget.getBoundingClientRect();
    const x = Math.max(0, Math.min(959, (event.clientX - bounds.left) * 960 / bounds.width));
    const y = Math.max(0, Math.min(599, (event.clientY - bounds.top) * 600 / bounds.height));
    send({ type, x, y });
  }

  function keyboard(event) {
    if (event.metaKey || event.ctrlKey || event.altKey || (event.key.length !== 1 && !REMOTE_KEYS.has(event.key))) return;
    event.preventDefault();
    send({ type: 'key', key: event.key });
  }

  return <section className="soc-card workspace-panel flagship-result dynamic-live-panel">
    <div className="workspace-panel-heading"><div><h2>Live preview</h2>
      <p role="status">{{ idle: 'Open an interactive session in isolated Chromium.', starting: 'Opening isolated browser…',
        live: 'Connected. Click, scroll, or type in the page.', ended: 'Preview ended', stopped: 'Preview stopped' }[status]}</p></div><Monitor size={18} /></div>
    <div hidden={status !== 'live'}><canvas ref={canvas} className="dynamic-viewport-preview" width={960} height={600}
      tabIndex={0} aria-label="Interactive isolated browser" onPointerMove={event => pointer(event, 'move')}
      onPointerDown={event => pointer(event, 'down')} onPointerUp={event => pointer(event, 'up')}
      onKeyDown={keyboard} /></div>
    <ErrorNotice error={error} />
    <div className="workspace-actions">{running ? <button type="button" className="soc-btn-secondary" onClick={stop}>Stop preview</button> :
      <button type="button" className="soc-btn-secondary" disabled={!enabled} onClick={start}>Start live preview</button>}</div>
  </section>;
}

export default function DynamicAnalysis() {
  const requestSignal = useRequestScope();
  const [params] = useSearchParams();
  const { backendMeta } = useBackend();
  const available = backendMeta?.features?.dynamic_analysis === true;
  const reportsAvailable = backendMeta?.features?.falcon_url_reports === true;
  const [value, setValue] = useState(params.get('url') || params.get('query') || '');
  const [result, setResult] = useState(null);
  const [id, setId] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const parent = params.get('scan');

  async function inspect(event) {
    event.preventDefault();
    const lookup = reportsAvailable && event.nativeEvent.submitter?.value !== 'inspect';
    setResult(null);
    setError(null);
    let url;
    try { url = webUrl(value); }
    catch { setError('Enter an HTTP or HTTPS URL without embedded credentials.'); return; }
    const signal = requestSignal();
    setBusy(true);
    try {
      const endpoint = lookup ? '/api/dynamic-analysis/reports' : '/api/dynamic-analysis/start';
      const response = await api.post(endpoint, { url }, {
        signal,
        headers: parent ? { 'X-CyberXAI-Investigation': parent } : undefined,
        ...(!lookup && {
          // Allow the WSL worker's 80-second deadline plus initial URL validation.
          timeout: 100000,
          timeoutErrorMessage: 'The isolated browser inspection timed out before returning evidence.',
        }),
      });
      if (signal.aborted) return;
      setResult(response.data);
      setId(response.headers['x-investigation-id']);
    } catch (failure) { if (signal.aborted) return; setError(failure); }
    finally { if (!signal.aborted) setBusy(false); }
  }

  const tls = result?.browser_details;
  const stages = result?.agent_trajectory || [];
  const redirects = result?.redirect_chain || [];
  const signatures = result?.js_behavior?.detected_threats || [];
  return <>
    <WorkspaceHeading label="Investigation" title="Dynamic Analysis"
      description="Find existing Falcon Sandbox reports or inspect a page when an isolated browser is available." />
    <section className="soc-card workspace-panel flagship-panel">
      <div className="workspace-panel-heading"><div><h2>On-demand inspection</h2><p>Dynamic observations are recorded independently of URL model predictions.</p></div><FileScan size={19} /></div>
      <form className="flagship-form" onSubmit={inspect}>
        <label>Target URL<input className="soc-input technical" value={value} onChange={event => setValue(event.target.value)} disabled={busy} readOnly={!!parent}
          placeholder="https://example.com" required maxLength={4096} /></label>
        {reportsAvailable && <button className="soc-btn-primary" type="submit" value="reports" disabled={busy}><FileScan size={16} />Find Falcon reports</button>}
        <button className={reportsAvailable ? 'soc-btn-secondary' : 'soc-btn-primary'} type="submit" value="inspect" disabled={busy || !available}><ScanLine size={16} />Start inspection</button>
      </form>
      {reportsAvailable && <p className="workspace-muted">Falcon receives the submitted URL without query parameters or fragments to look up existing reports.</p>}
      {!available && <p className="workspace-muted">Fresh browser inspection requires an isolated deployment.</p>}
      <ErrorNotice error={error} />
    </section>
    {busy ? <section className="soc-card workspace-panel"><Busy text="Retrieving evidence" /></section> : result?.provider ? (
      <section className="soc-card workspace-panel flagship-result">
        <div className="workspace-panel-heading"><div><h2>Falcon Sandbox reports</h2><p className="technical break-all">{result.url}</p></div><FileScan size={18} /></div>
        {result.reports.length ? <div className="workspace-table-wrap" tabIndex={0} role="region" aria-label="Falcon Sandbox reports">
          <table className="workspace-table"><thead><tr><th>Recorded</th><th>Environment</th><th>Verdict</th><th>Score</th><th>Report</th></tr></thead>
            <tbody>{result.reports.map((item, index) => <tr key={item.job_id || item.sha256 + index}>
              <td>{item.analysis_start_time || 'Unavailable'}</td><td>{item.environment_description || 'Unavailable'}</td>
              <td>{item.verdict || 'Unavailable'}</td><td>{item.threat_score ?? 'Unavailable'}</td>
              <td><a className="workspace-inline-link" href={'https://www.hybrid-analysis.com/sample/' + encodeURIComponent(item.sha256)} target="_blank" rel="noreferrer">Open in Falcon <ArrowUpRight size={14} /></a></td>
            </tr>)}</tbody></table>
        </div> : <p className="workspace-muted" role="status">Falcon Sandbox returned no existing reports for this URL.</p>}
        {id && <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(id)}>Open saved evidence <ArrowUpRight size={15} /></Link>}
      </section>
    ) : result ? <>
      <LivePreview url={result.url} enabled={available} />
      <div className="workspace-overview-grid flagship-result">
        <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Observed timeline</h2><p>{result.playwright_isolated_engine || 'Inspection method unavailable'}</p></div><GitBranch size={18} /></div>
          {!stages.length && <p className="workspace-muted">The backend did not return stage details.</p>}
          <div className="workspace-timeline">{stages.map((step, index) => <article key={step.step || index}>
            <span>{index + 1}</span><div><h3>{step.phase || step.name}</h3><p>{step.summary}</p></div><span className="workspace-label">{step.status}</span>
          </article>)}</div>
          {id && <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(id)}>Open saved evidence <ArrowUpRight size={15} /></Link>}
        </section>
        <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Inspection outcome</h2><p>Heuristic observations</p></div><LockKeyhole size={18} /></div>
          <EvidenceGrid source={result} fields={[[ 'verdict', 'Heuristic outcome' ], ['risk_score', 'Observation risk score'], ['domain_changed', 'Domain changed'], ['elapsed_ms', 'Elapsed time (ms)']]} />
          <EvidenceGrid source={tls} fields={[[ 'final_status', 'Final HTTP status' ], ['tls_version', 'TLS version'], ['ssl_valid', 'Certificate valid'], ['issuer', 'Issuer']]} />
        </section>
      </div>
      <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Redirect chain</h2><p>Observed targets are displayed as text.</p></div><GitBranch size={18} /></div>
        {redirects.length ? <div className="workspace-table-wrap"><table className="workspace-table">
          <thead><tr><th>Step</th><th>Observed URL</th><th>Status</th><th>Observation</th></tr></thead>
          <tbody>{redirects.map((hop, i) => <tr key={i}><td>{hop.step || i + 1}</td><td className="technical break-all">{hop.url}</td><td>{shown(hop.status)}</td><td>{hop.reason}</td></tr>)}</tbody>
        </table></div> : <p className="workspace-muted">No redirect chain was returned.</p>}
      </section>
      <div className="workspace-overview-grid flagship-result">
        <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><h2>Page structure</h2><FileCode size={17} /></div>
          <EvidenceGrid source={result.dom_profile} fields={DOM_FIELDS} />
        </section>
        <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><h2>Script evidence</h2></div>
          <EvidenceGrid source={result.js_behavior} fields={[[ 'total_scripts', 'Scripts observed' ], ['threat_triggers_count', 'Signature matches'], ['max_inline_entropy', 'Maximum inline entropy']]} />
          {signatures.length > 0 && <p className="workspace-muted">A signature match flags a pattern for review. Keyboard shortcuts and other ordinary UI code can trigger the keyboard-listener rule.</p>}
          <div className="workspace-evidence">{signatures.map((item, i) => <details key={i}><summary>{item.pattern || item.category || 'Signature match'}</summary>
            <EvidenceGrid source={item} fields={[[item.severity ? 'severity' : 'threat', 'Severity'], ['category', 'Category'], ['mitre', 'MITRE ATT&CK'], ['script_index', 'Script index'], ['script_src', 'Script source']]} />
            {item.description && <p className="workspace-muted">{item.description}</p>}
          </details>)}</div>
          {result.html_sha256 && <p className="workspace-muted technical break-all">Captured document SHA-256 {result.html_sha256}</p>}
        </section>
      </div>
      <section className="soc-card workspace-panel flagship-result">
        <div className="workspace-panel-heading"><h2>DOM source</h2><FileCode size={17} /></div>
        {result.html_content ? <pre className="dynamic-dom-source" tabIndex={0} aria-label="Captured DOM HTML"><code>{result.html_content}</code></pre> :
          <p className="workspace-muted">This inspection did not capture HTML.</p>}
      </section>
    </> : !error && <section className="soc-card workspace-panel"><EmptyPanel icon={FileScan} title="No inspection started" text="Enter an authorized target and start inspection to collect observations." /></section>}
  </>;
}
