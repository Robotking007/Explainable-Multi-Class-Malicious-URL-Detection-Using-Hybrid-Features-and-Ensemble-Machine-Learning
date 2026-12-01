import { useState } from 'react';
import { ArrowUpRight, FileCode, FileScan, GitBranch, LockKeyhole, ScanLine } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import api from '../services/api';
import { useBackend } from '../context/BackendContext';
import { webUrl } from '../utils/webUrl';
import useRequestScope from '../utils/requestScope';

const DOM_FIELDS = [
  ['page_title', 'Page title'], ['forms_count', 'Forms'], ['password_fields', 'Password fields'],
  ['hidden_iframes', 'Hidden iframes'], ['elements_total', 'DOM elements'], ['external_scripts', 'External scripts'],
  ['form_action_external', 'External form destination'], ['page_title_brand_mismatch', 'Brand title mismatch'],
];

function shown(value) {
  if (value == null || value === '') return '—';
  return typeof value === 'boolean' ? (value ? 'Observed' : 'Not observed') : String(value);
}

function EvidenceGrid({ source, fields }) {
  return <dl className="workspace-detail-grid">{fields.map(([key, title]) => <div key={key}><dt>{title}</dt><dd>{shown(source?.[key])}</dd></div>)}</dl>;
}

function DomNode({ node, depth = 0 }) {
  const [visited, setVisited] = useState(depth === 0);
  const name = node.tag || node.name || node.nodeName || 'Element';
  const children = Array.isArray(node.children) ? node.children : [];
  return <details open={depth === 0} onToggle={event => { if (event.currentTarget.open) setVisited(true); }}><summary className="technical">{name}{node.id && '#' + node.id}</summary>
    {node.text && <p className="workspace-muted">{String(node.text).slice(0, 150)}</p>}
    {visited && depth < 8 && children.slice(0, 35).map((child, i) => <DomNode key={i} node={child} depth={depth + 1} />)}
  </details>;
}

export default function DynamicAnalysis() {
  const requestSignal = useRequestScope();
  const [params] = useSearchParams();
  const { backendMeta } = useBackend();
  const available = backendMeta?.features?.dynamic_analysis === true;
  const [value, setValue] = useState(params.get('url') || params.get('query') || '');
  const [result, setResult] = useState(null);
  const [id, setId] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const parent = params.get('scan');

  async function inspect(event) {
    event.preventDefault();
    setResult(null);
    setError(null);
    let url;
    try { url = webUrl(value); }
    catch { setError('Enter an HTTP or HTTPS URL without embedded credentials.'); return; }
    const signal = requestSignal();
    setBusy(true);
    try {
      const response = await api.post('/api/dynamic-analysis/start', { url }, { signal, headers: parent ? { 'X-CyberXAI-Investigation': parent } : undefined });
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
      description="Inspect redirects, page structure, script signatures, and TLS through the configured server-side browser workflow." />
    <section className="soc-card workspace-panel flagship-panel">
      <div className="workspace-panel-heading"><div><h2>On-demand inspection</h2><p>Dynamic observations are recorded independently of URL model predictions.</p></div><FileScan size={19} /></div>
      <form className="flagship-form" onSubmit={inspect}>
        <label>Target URL<input className="soc-input technical" value={value} onChange={event => setValue(event.target.value)} disabled={busy} readOnly={!!parent}
          placeholder="https://example.com" required maxLength={4096} /></label>
        <button className="soc-btn-primary" disabled={busy || !available}><ScanLine size={16} />{busy ? 'Inspecting…' : 'Start inspection'}</button>
      </form>
      {!available && <p className="workspace-muted">Dynamic inspection is disabled in this deployment.</p>}
      <ErrorNotice error={error} />
    </section>
    {busy ? <section className="soc-card workspace-panel"><Busy text="Waiting for the inspection result" /></section> : result ? <>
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
          {result.dom_tree?.length > 0 && <details className="workspace-refine"><summary>Explore DOM structure</summary>
            <div className="workspace-evidence dom-evidence">{result.dom_tree.slice(0, 20).map((node, i) => <DomNode key={i} node={node} />)}</div></details>}
        </section>
        <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><h2>Script and TLS evidence</h2></div>
          <EvidenceGrid source={result.js_behavior} fields={[[ 'total_scripts', 'Scripts observed' ], ['threat_triggers_count', 'Signature matches'], ['max_inline_entropy', 'Inline entropy']]} />
          <div className="workspace-evidence">{signatures.map((item, i) => <details key={i}><summary>{item.pattern || item.category || 'Signature match'}</summary>
            <p className="workspace-muted">{[item.severity, item.category, item.mitre || item.mitre_technique || item.mitre_id, item.description].filter(Boolean).join(' · ')}</p>
          </details>)}</div>
          {result.html_sha256 && <p className="workspace-muted technical break-all">Captured document SHA-256 {result.html_sha256}</p>}
        </section>
      </div>
    </> : !error && <section className="soc-card workspace-panel"><EmptyPanel icon={FileScan} title="No inspection started" text="Enter an authorized target and start inspection to collect observations." /></section>}
  </>;
}
