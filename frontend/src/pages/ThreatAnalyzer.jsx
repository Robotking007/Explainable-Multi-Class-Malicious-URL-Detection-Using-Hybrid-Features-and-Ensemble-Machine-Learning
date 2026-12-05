import { useEffect, useRef, useState } from 'react';
import { ArrowRight, BrainCircuit, Copy, FileChartColumn, Fingerprint, Globe2, Network, ScanLine, ShieldAlert, StopCircle } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useScans } from '../context/ScanContext';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading, displayTime } from '../components/workspace/WorkspaceUI';
import FalconUrlReports from '../components/workspace/FalconUrlReports';
import CloudFileAnalysis from '../components/workspace/CloudFileAnalysis';
import api, { urlAnalysisTimeout } from '../services/api';
import { webUrl } from '../utils/webUrl';

const METHODS = [['auto', 'Automatic (all three models)'], ['dl', 'HybridURLNet'], ['gnn', 'URLInfraGNN'], ['ensemble', 'Soft-voting ensemble'],
  ['falcon', 'CrowdStrike Falcon Sandbox'], ['abuse', 'abuse.ch Threat Intelligence'], ['metadefender', 'MetaDefender Cloud']];
const LOOKUPS = {
  falcon: {
    endpoint: '/api/dynamic-analysis/reports', action: 'Find Falcon reports', title: 'Falcon Sandbox reports',
    note: 'Falcon looks up existing reports using the URL without query parameters or fragments.',
  },
  abuse: {
    endpoint: '/api/url/reputation', action: 'Check URL reputation', title: 'abuse.ch URL reputation',
    note: 'Checks for an exact malware URL match. URL query parameters stay on the CyberXAI server.',
  },
  metadefender: {
    endpoint: '/api/metadefender/url', action: 'Check MetaDefender reputation', title: 'MetaDefender Cloud reputation',
    note: 'MetaDefender Cloud receives the URL without query parameters or fragments.',
  },
};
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
  const { addScan, refreshHistory } = useScans();
  const [value, setValue] = useState(params.get('url') || params.get('query') || '');
  const [model, setModel] = useState(() => {
    const method = params.get('method');
    return Object.hasOwn(LOOKUPS, method) ? method : user.preferences?.default_model || 'auto';
  });
  const [result, setResult] = useState(null);
  const [target, setTarget] = useState('');
  const [redacted, setRedacted] = useState(false);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState('');
  const lookup = !fixedModel && Object.hasOwn(LOOKUPS, model) ? LOOKUPS[model] : null;
  const request = useRef(null);
  useEffect(() => () => request.current?.abort(), []);

  async function submit(event, useLocalModel = false) {
    event.preventDefault();
    setError(null);
    setNotice('');
    setResult(null);
    let url;
    try { url = webUrl(value); }
    catch (failure) { setError(failure.message); return; }
    const abort = new AbortController();
    request.current = abort;
    setLoading(true);
    try {
      if (lookup && !useLocalModel) {
        const { data, headers } = await api.post(lookup.endpoint, { url }, { signal: abort.signal });
        if (abort.signal.aborted) return;
        const investigationId = headers['x-investigation-id'];
        const validResult = data?.status === 'success' ? !!investigationId : data?.status === 'no_matches';
        if (!validResult || (model === 'falcon' && !Array.isArray(data.reports)) ||
            (model === 'metadefender' && !Array.isArray(data.sources))) {
          throw new Error('The API did not return a verified lookup result.');
        }
        setResult({ ...data, scan_id: investigationId, lookup: model });
        if (investigationId) {
          refreshHistory();
          onResult?.();
        }
        return;
      }
      const requested = useLocalModel ? 'auto' : fixedModel || model;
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

  const label = result?.predicted_class || result?.classification;
  const score = result?.model_confidence ?? result?.confidence;
  const intelligenceMatch = result?.threat_intelligence === 'matched';
  const unresolved = result?.classification === 'unresolved';
  const comparison = result?.model_comparison;
  const modelResults = Object.values(result?.model_results || {});
  const modelsDisagree = new Set(modelResults.map(item => item.classification)).size > 1 ||
    (comparison && comparison.classification !== label);
  const risk = intelligenceMatch || unresolved || result?.dns_status === 'unavailable' ? null : result?.risk_level;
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
  if (!embedded && params.get('mode') === 'file') {
    return <>
      <WorkspaceHeading label="Threat Analyzer" title="File analysis"
        actions={<Link className="soc-btn-secondary" to="/threat-analyzer"><Globe2 size={16} />Analyze a URL</Link>} />
      <CloudFileAnalysis scanId={params.get('scan')} />
    </>;
  }
  return <>
    {!embedded && <WorkspaceHeading label="URL intelligence" title="Threat Analyzer" description="Classify a URL and review the model evidence behind its verdict."
      actions={<Link className="soc-btn-secondary" to="/threat-analyzer?mode=file"><Fingerprint size={16} />Analyze a file</Link>} />}
    <div className="analyzer-workbench">
    <section className="workspace-panel analyzer-input">
      <h2>URL classification</h2>
      <form className="flagship-form" onSubmit={submit}>
        <label>Target URL<input className="soc-input technical" value={value} onChange={event => setValue(event.target.value)}
          inputMode="url" spellCheck={false} onBlur={event => { event.currentTarget.scrollLeft = 0; }}
          placeholder="https://example.com" required maxLength={4096} disabled={loading} /></label>
        {!fixedModel && <label>Analysis method<select className="soc-input" value={model} onChange={event => setModel(event.target.value)} disabled={loading}>
          {METHODS.map(([id, name]) => <option key={id} value={id}>{name}</option>)}</select></label>}
        <button className="soc-btn-primary" disabled={loading}><ScanLine size={16} />{loading ? (lookup ? 'Looking up…' : 'Analyzing…') : lookup?.action || 'Analyze URL'}</button>
        {loading && <button type="button" className="soc-btn-secondary" onClick={() => {
          request.current?.abort(); setNotice('Stopped waiting for this request. The server may finish an investigation already in progress.');
        }}><StopCircle size={16} />Cancel request</button>}
      </form>
      {lookup && <p className="workspace-muted">{lookup.note}</p>}
      <ErrorNotice error={error} />
      <p className="analyzer-feedback workspace-muted" role="status">{notice}</p>
    </section>
    <div className="analyzer-output" aria-busy={loading}>
    <span className="sr-only" role="status">{result && !result.lookup && !unresolved && `${intelligenceMatch ? 'Threat intelligence matched. Final classification: malware. ' : ''}Model prediction: ${label || 'Unavailable'}${score == null ? '' : `, ${(score * 100).toFixed(1)}% model score`}.${closePrediction ? ' Close scores. Review recommended.' : ''}`}</span>
    {loading ? <div className="investigation-stage"><Busy text={lookup ? 'Looking up threat intelligence' : 'Waiting for the selected model'} /></div> :
      result?.lookup === 'falcon' ? <FalconUrlReports result={result} investigationId={result.scan_id} /> :
      result?.lookup === 'metadefender' ? <section className="soc-card workspace-panel flagship-result">
        <div className="workspace-panel-heading"><div><h2>MetaDefender Cloud reputation</h2>
          <p className="technical break-all">{result.url}</p></div></div>
        <p className="workspace-muted" role="status">{result.status === 'no_matches' ? 'No reputation results were available for this URL.' :
          `${result.detected_by} ${result.detected_by === 1 ? 'source flagged' : 'sources flagged'} this URL.`}</p>
        {result.sources.length > 0 && <div className="workspace-table-wrap" tabIndex={0} role="region" aria-label="MetaDefender assessments">
          <table className="workspace-table"><thead><tr><th>Source</th><th>Assessment</th></tr></thead>
            <tbody>{result.sources.map((item, index) => <tr key={item.provider + index}>
              <td>{item.provider}</td><td>{item.assessment.replaceAll('_', ' ')}</td>
            </tr>)}</tbody>
          </table>
        </div>}
        {result.scan_id && <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(result.scan_id)}>
          Open saved evidence <ArrowRight size={15} /></Link>}
      </section> :
      result?.lookup === 'abuse' ? <section className="soc-card workspace-panel flagship-result">
        <div className="workspace-panel-heading"><div><h2>abuse.ch URL reputation</h2>
          <p className="technical break-all">{result.url}</p></div>
          {intelligenceMatch && <span className="classification-chip malware">Malware</span>}
        </div>
        <p className="workspace-muted" role="status">{intelligenceMatch
          ? 'This exact URL has been reported for malware distribution.'
          : 'No exact malware URL match was found. Verify the destination independently before relying on it.'}</p>
        {result.scan_id && <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(result.scan_id)}>
          Open saved evidence <ArrowRight size={15} /></Link>}
      </section> : unresolved ? <ErrorNotice error="DNS could not resolve this hostname." /> : result ? <>
      {intelligenceMatch && <section className="workspace-panel soc-card">
        <div className="workspace-panel-heading"><div><h2>Threat intelligence match</h2>
          <p>This exact URL has been reported for malware distribution.</p></div>
          <span className="classification-chip malware">Malware</span></div>
      </section>}
      <div className="analyzer-verdict">
        <section className="workspace-panel"><div className="workspace-panel-heading"><div><h2>Model prediction</h2><p className="technical break-all">{target}</p></div><ShieldAlert size={20} /></div>
          <div className="verdict-line"><span className={'classification-chip ' + String(label).toLowerCase()}>{label || 'Unavailable'}</span>
            <strong>{score == null ? '—' : (score * 100).toFixed(1) + '%'}</strong><span className="confidence-label">{modelResults.length ? 'combined score' : 'model score'}</span></div>
          {modelsDisagree && <div className="verdict-uncertainty" role="status">
            <strong>Models disagree · review recommended</strong>
            <p>{comparison ? `${comparison.model_name} predicted ${comparison.classification} (${(comparison.confidence * 100).toFixed(1)}%).` :
              'The models returned different classes. The overall verdict uses their averaged probabilities.'}</p>
          </div>}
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
          <p className="workspace-muted">{result.dns_status === 'unavailable' && 'DNS could not be checked. '}
            {result.threat_intelligence === 'no_match' ? 'This URL had no exact threat intelligence match. ' :
            result.threat_intelligence === 'unavailable' ? 'An external threat intelligence check was unavailable for this URL. ' : ''}
            Verify the destination independently before treating a model prediction as a security decision.</p>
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
          {!!modelResults.length && <div className="flagship-result">
            <div className="workspace-panel-heading"><h3>Individual model predictions</h3></div>
            <div className="workspace-health-list">{modelResults.map(item => <div key={item.model_name}>
              <span>{item.model_name}</span><strong>{item.classification} · {(item.confidence * 100).toFixed(1)}%</strong>
            </div>)}</div>
          </div>}
        </section>
      </div>
      <div className="analyzer-followup">
        <section className="workspace-panel"><div className="workspace-panel-heading"><div><h2>{modelResults.length ? 'Combined model evidence' : attention ? 'Infrastructure attention' : 'Recorded model evidence'}</h2><p>{result.explanation_source || (attention ? 'Model attention weights' : 'Features returned with this result')}</p></div></div>
          {features.length ? <div className="workspace-health-list">{features.slice(0, 8).map((feature, index) => <div key={(feature.feature || feature.node) + index}>
            <span>{feature.feature || feature.node}</span><strong className="technical">{feature.attention_weight ?? feature.attribution ?? feature.shap_value ?? feature.raw_value ?? '—'}</strong></div>)}</div> : !modelResults.length &&
            <p className="workspace-muted">Open the explainability workbench for the serving model's supported explanation.</p>}
          {redacted && <p className="workspace-muted">URL follow-ups use the saved target with the query and fragment removed.</p>}
          <div className="workspace-actions">
            <Link className="soc-btn-secondary" to={'/explainable-ai?scan=' + encodeURIComponent(result.scan_id)}><BrainCircuit size={15} />Explain prediction</Link>
            <Link className="soc-btn-secondary" to={'/url-intelligence' + actionsParam}><Globe2 size={15} />Host intelligence</Link>
            <Link className="soc-btn-secondary" to={'/infrastructure-graph' + actionsParam}><Network size={15} />Infrastructure graph</Link>
          </div>
        </section>
        <section className="workspace-panel"><div className="workspace-panel-heading"><h2>Recommended action</h2></div>
          <p className="workspace-muted">{intelligenceMatch ? ACTIONS.malware :
            modelsDisagree || closePrediction ? 'Verify the exact URL through an independent source before acting.' :
            ACTIONS[label?.toLowerCase()] || 'Review the investigation evidence before acting.'}</p>
          <Link className="workspace-inline-link" to={'/dynamic-analysis' + actionsParam}>Open dynamic inspection <ArrowRight size={15} /></Link>
        </section>
      </div>
    </> : !error && <div className="investigation-stage"><EmptyPanel icon={Globe2}
      title={lookup?.title || 'Awaiting a URL verdict'}
      text={lookup ? undefined : 'The classification, confidence and model evidence will appear here.'} /></div>}
      {result?.lookup && !loading && <button type="button" className="soc-btn-secondary" onClick={event => {
        setModel('auto');
        submit(event, true);
      }}>Run local URL classification</button>}
    </div>
    </div>
  </>;
}
