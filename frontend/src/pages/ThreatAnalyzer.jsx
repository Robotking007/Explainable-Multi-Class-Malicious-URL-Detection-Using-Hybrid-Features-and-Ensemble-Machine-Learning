import { useEffect, useRef, useState } from 'react';
import { ArrowRight, BrainCircuit, Copy, FileChartColumn, Fingerprint, Globe2, Network, ScanLine, ShieldAlert, StopCircle } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useScans } from '../context/ScanContext';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading, displayTime } from '../components/workspace/WorkspaceUI';
import api, { urlAnalysisTimeout } from '../services/api';
import { webUrl } from '../utils/webUrl';

const MODELS = [['auto', 'Automatic'], ['dl', 'HybridURLNet'], ['gnn', 'URLInfraGNN'], ['ensemble', 'Soft-voting ensemble']];
const MODEL_NAMES = { deep_learning: 'HybridURLNet', gnn: 'URLInfraGNN', ensemble: 'Soft-voting ensemble' };
const CLOSE_SCORE_MARGIN = 5;
const ACTIONS = {
  benign: 'Verify the destination independently before entering credentials or downloading a file.',
  phishing: 'Avoid submitting credentials. Confirm the destination through a trusted channel and share the evidence with your security team.',
  malware: 'Avoid opening downloads from the site. Share the URL and any available file hashes with your security team.',
  defacement: 'Verify the site with its operator and use a trusted alternate destination until the incident is reviewed.',
};

export default function ThreatAnalyzer({ fixedModel, embedded = false, onResult }) {
  const [params] = useSearchParams();
  const { user } = useAuth();
  const { addScan } = useScans();
  const [value, setValue] = useState(params.get('url') || params.get('query') || '');
  const [model, setModel] = useState(user.preferences?.default_model || 'auto');
  const [result, setResult] = useState(null);
  const [target, setTarget] = useState('');
  const [redacted, setRedacted] = useState(false);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState('');
  const request = useRef(null);
  useEffect(() => () => request.current?.abort(), []);

  async function submit(event) {
    event.preventDefault();
    setError(null);
    setNotice('');
    let url;
    try { url = webUrl(value); }
    catch { setError('Enter an HTTP or HTTPS URL without embedded credentials.'); return; }
    const abort = new AbortController();
    request.current = abort;
    setResult(null);
    setLoading(true);
    try {
      const requested = fixedModel || model;
      const { data, headers } = await api.post('/api/url/predict', { url, model_type: requested }, { signal: abort.signal, timeout: urlAnalysisTimeout(requested) });
      if (abort.signal.aborted) return;
      if (!data?.scan_id || headers['x-investigation-id'] !== data.scan_id || !data.model_type) {
        throw new Error('The API did not return a verified saved prediction.');
      }
      const savedUrl = new URL(url);
      setRedacted(Boolean(savedUrl.search || savedUrl.hash));
      savedUrl.search = '';
      savedUrl.hash = '';
      setTarget(savedUrl.href);
      setResult(data);
      onResult?.();
      addScan({ id: data.scan_id, url: savedUrl.href, type: 'URL', classification: data.classification, model_type: data.model_type,
        confidence: data.confidence, riskLevel: data.risk_level, timestamp: data.timestamp, top_features: data.top_features });
    } catch (failure) {
      if (!abort.signal.aborted) setError(failure);
    } finally {
      if (request.current === abort) { request.current = null; setLoading(false); }
    }
  }

  const label = result?.classification || result?.predicted_class;
  const score = result?.confidence;
  const risk = result?.risk_level;
  const actionsParam = result ? '?url=' + encodeURIComponent(target) + '&scan=' + encodeURIComponent(result.scan_id) : '';
  const probabilities = Object.entries(result?.probabilities || {})
    .filter(([, probability]) => Number.isFinite(probability) && probability >= 0 && probability <= 1)
    .sort(([, a], [, b]) => b - a);
  const [first, second] = probabilities;
  const margin = second ? (first[1] - second[1]) * 100 : null;
  const closePrediction = margin !== null && margin < CLOSE_SCORE_MARGIN;
  const modelName = result?.model_name || MODEL_NAMES[result?.model_type] || result?.model_type || 'Unavailable';
  const attention = result?.model_type === 'gnn';
  const features = (attention ? result?.graph_attributions : result?.top_features) || [];
  return <>
    {!embedded && <WorkspaceHeading label="URL intelligence" title="Threat Analyzer" description="Classify a URL and review the model evidence behind its verdict."
      actions={<Link className="soc-btn-secondary" to="/malware/memory"><Fingerprint size={16} />Investigate a file</Link>} />}
    <div className="analyzer-workbench">
    <section className="workspace-panel analyzer-input">
      <h2>URL classification</h2>
      <form className="flagship-form" onSubmit={submit}>
        <label>Target URL<input className="soc-input technical" value={value} onChange={event => setValue(event.target.value)}
          inputMode="url" spellCheck={false} onBlur={event => { event.currentTarget.scrollLeft = 0; }}
          placeholder="https://example.com" required maxLength={4096} disabled={loading} /></label>
        {!fixedModel && <label>Inference model<select className="soc-input" value={model} onChange={event => setModel(event.target.value)} disabled={loading}>
          {MODELS.map(([id, name]) => <option key={id} value={id}>{name}</option>)}</select></label>}
        <button className="soc-btn-primary" disabled={loading}><ScanLine size={16} />{loading ? 'Analyzing…' : 'Analyze URL'}</button>
        {loading && <button type="button" className="soc-btn-secondary" onClick={() => {
          request.current?.abort(); setNotice('Stopped waiting for this request. The server may finish an investigation already in progress.');
        }}><StopCircle size={16} />Cancel request</button>}
      </form>
      <ErrorNotice error={error} />
      <p className="analyzer-feedback workspace-muted" role="status">{notice}</p>
    </section>
    <div className="analyzer-output" aria-busy={loading}>
    <span className="sr-only" role="status">{result && `Model prediction: ${label || 'Unavailable'}${score == null ? '' : `, ${(score * 100).toFixed(1)}% model score`}.${closePrediction ? ' Close scores. Review recommended.' : ''}`}</span>
    {loading ? <div className="investigation-stage"><Busy text="Waiting for the selected model" /></div> : result ? <>
      <div className="analyzer-verdict">
        <section className="workspace-panel"><div className="workspace-panel-heading"><div><h2>Model prediction</h2><p className="technical break-all">{target}</p></div><ShieldAlert size={20} /></div>
          <div className="verdict-line"><span className={'classification-chip ' + String(label).toLowerCase()}>{label || 'Unavailable'}</span>
            <strong>{score == null ? '—' : (score * 100).toFixed(1) + '%'}</strong><span className="confidence-label">model score</span></div>
          {closePrediction && <div className="verdict-uncertainty">
            <strong>Close scores · review recommended</strong>
            <p>{first[0]} ({(first[1] * 100).toFixed(1)}%) and {second[0]} ({(second[1] * 100).toFixed(1)}%) are {margin.toFixed(1)} percentage points apart.</p>
          </div>}
          <dl className="workspace-detail-grid">
            <div><dt>Model served</dt><dd>{modelName}</dd></div>
            <div><dt>Recorded</dt><dd>{displayTime(result.timestamp)}</dd></div>
            {risk && <div><dt>Model risk level</dt><dd className="verdict-risk" data-severity={risk.toLowerCase()}><i aria-hidden="true" />{risk}</dd></div>}
            {result.risk_score != null && <div><dt>Risk score</dt><dd>{result.risk_score}</dd></div>}
            <div className="verdict-id"><dt>Investigation ID</dt><dd className="technical">{result.scan_id}</dd></div>
          </dl>
          <p className="workspace-muted">Verify the destination independently before treating a model prediction as a security decision.</p>
          <div className="workspace-actions">
            <Link className="soc-btn-primary" to={'/scan-history?scan=' + encodeURIComponent(result.scan_id)}><FileChartColumn size={15} />Evidence and reports</Link>
            <button className="soc-btn-secondary" onClick={async () => {
              try { await navigator.clipboard.writeText(result.scan_id); setNotice('Investigation ID copied.'); }
              catch { setNotice('Clipboard access is unavailable.'); }
            }}><Copy size={15} />Copy ID</button>
          </div>
        </section>
        <section className="workspace-panel"><div className="workspace-panel-heading"><h2>Class probabilities</h2></div>
          {probabilities.length ? <div className="probability-list">{probabilities.map(([name, probability]) =>
            <div key={name}><span>{name}</span>
              <span className="probability-meter" role="meter" aria-label={name + ' probability'} aria-valuemin={0} aria-valuemax={100}
                aria-valuenow={Number((probability * 100).toFixed(1))} style={{ '--probability': probability }}>
                <i aria-hidden="true" />
              </span>
              <strong>{(probability * 100).toFixed(1)}%</strong>
            </div>)}</div> :
            <p className="workspace-muted">This result has no class probability distribution.</p>}
        </section>
      </div>
      <div className="analyzer-followup">
        <section className="workspace-panel"><div className="workspace-panel-heading"><div><h2>{attention ? 'Infrastructure attention' : 'Recorded model evidence'}</h2><p>{result.explanation_source || (attention ? 'Model attention weights' : 'Features returned with this result')}</p></div></div>
          {features.length ? <div className="workspace-health-list">{features.slice(0, 8).map((feature, index) => <div key={(feature.feature || feature.node) + index}>
            <span>{feature.feature || feature.node}</span><strong className="technical">{feature.attention_weight ?? feature.attribution ?? feature.shap_value ?? feature.raw_value ?? '—'}</strong></div>)}</div> :
            <p className="workspace-muted">Open the explainability workbench for the serving model's supported explanation.</p>}
          {redacted && <p className="workspace-muted">URL follow-ups use the saved target with the query and fragment removed.</p>}
          <div className="workspace-actions">
            <Link className="soc-btn-secondary" to={'/explainable-ai?scan=' + encodeURIComponent(result.scan_id)}><BrainCircuit size={15} />Explain prediction</Link>
            <Link className="soc-btn-secondary" to={'/url-intelligence' + actionsParam}><Globe2 size={15} />Host intelligence</Link>
            <Link className="soc-btn-secondary" to={'/infrastructure-graph' + actionsParam}><Network size={15} />Infrastructure graph</Link>
          </div>
        </section>
        <section className="workspace-panel"><div className="workspace-panel-heading"><h2>Recommended action</h2></div>
          <p className="workspace-muted">{closePrediction ? 'Review the model evidence, compare another model, or check an independent source before acting.' :
            ACTIONS[label?.toLowerCase()] || 'Review the investigation evidence before acting.'}</p>
          <Link className="workspace-inline-link" to={'/dynamic-analysis' + actionsParam}>Open dynamic inspection <ArrowRight size={15} /></Link>
        </section>
      </div>
    </> : <div className="investigation-stage"><EmptyPanel icon={Globe2} title="Awaiting a URL verdict" text="The classification, confidence and model evidence will appear here." /></div>}
    </div>
    </div>
  </>;
}
