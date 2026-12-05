import { useEffect, useMemo, useState } from 'react';
import { ArrowUpRight, BrainCircuit, Info } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { Bar, BarChart, CartesianGrid, Cell, Rectangle, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import api, { urlAnalysisTimeout } from '../services/api';
import useRequestScope from '../utils/requestScope';
import { webUrl } from '../utils/webUrl';

const METHOD = {
  attention: 'Graph attention shows how the GNN weights infrastructure nodes or edges. Attention weights describe the model’s representation and cannot establish causal importance.',
  shap: 'Feature attributions measure how features contribute to the model output relative to its explanation baseline. The chart shows the contributions returned by the model.',
};

function AttributionBar({ x, y, width, height, fill, opacity, payload }) {
  return <Rectangle x={x} y={y} width={width} height={height} radius={2} fill={fill}
    className="attribution-bar" data-negative={payload?.impact < 0} style={{ opacity }} />;
}

export default function ExplainableAI() {
  const requestSignal = useRequestScope();
  const [params] = useSearchParams();
  const saved = params.get('scan');
  const [target, setTarget] = useState(params.get('url') || '');
  const [model, setModel] = useState('auto');
  const [explanation, setExplanation] = useState(null);
  const [ordering, setOrdering] = useState('impact');
  const [selected, setSelected] = useState(null);
  const [preview, setPreview] = useState(null);
  const [revealBars, setRevealBars] = useState(true);
  const [loading, setLoading] = useState(!!saved);
  const [error, setError] = useState(null);
  const [id, setId] = useState(saved);

  useEffect(() => {
    if (!saved) return undefined;
    const abort = new AbortController();
    api.get('/api/explainability/' + encodeURIComponent(saved), { signal: abort.signal })
      .then(({ data }) => { if (abort.signal.aborted) return; setExplanation(data); setId(data.scan_id || saved); setRevealBars(true); })
      .catch(failure => { if (!abort.signal.aborted) setError(failure); })
      .finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [saved]);

  async function explain(event) {
    event.preventDefault();
    setError(null);
    setExplanation(null);
    setId(null);
    setSelected(null);
    setPreview(null);
    let url;
    try { url = webUrl(target); }
    catch { setError('Enter an HTTP or HTTPS URL.'); return; }
    const signal = requestSignal();
    setLoading(true);
    try {
      const { data, headers } = await api.post('/api/xai/url', { url, model }, { signal, timeout: urlAnalysisTimeout(model) });
      if (signal.aborted) return;
      setExplanation(data);
      setRevealBars(true);
      setId(headers['x-investigation-id']);
    } catch (failure) { if (!signal.aborted) { setError(failure); setExplanation(null); } }
    finally { if (!signal.aborted) setLoading(false); }
  }

  const attention = Boolean(explanation?.method?.toLowerCase().includes('attention'));
  const rows = useMemo(() => (explanation?.top_features || [])
    .filter(item => Number.isFinite(item.impact))
    .map(item => ({ ...item, name: item.feature }))
    .sort((a, b) => ordering === 'name' ? a.name.localeCompare(b.name) : Math.abs(b.impact) - Math.abs(a.impact)), [explanation, ordering]);
  const probabilities = Object.entries(explanation?.probabilities || {});
  const activeFeature = preview || selected;

  function toggleFeature(name) {
    if (name) setSelected(current => current === name ? null : name);
  }

  const modelResults = Object.values(explanation?.model_results || {});
  return <>
    <WorkspaceHeading label="Intelligence" title="Explainable AI" description="Inspect the evidence associated with an individual model prediction."
      actions={<Link className="soc-btn-secondary" to="/research/models">View model evaluations</Link>} />
    <section className="workspace-panel flagship-panel investigation-toolbar">
      <form className="flagship-form" onSubmit={explain}>
        <label>Target URL<input className="soc-input technical" required value={target} maxLength={4096}
          onChange={event => setTarget(event.target.value)} placeholder="https://example.com" /></label>
        <label>Inference model<select className="soc-input" value={model} onChange={event => setModel(event.target.value)}>
          <option value="auto">Automatic (all three models)</option><option value="dl">HybridURLNet</option><option value="gnn">URLInfraGNN</option><option value="ensemble">Soft-voting ensemble</option></select></label>
        <button className="soc-btn-primary" disabled={loading}><BrainCircuit size={16} />Explain prediction</button>
      </form>
      <ErrorNotice error={error} />
    </section>
    <div className="explain-results" aria-busy={loading}>
    {loading ? <div className="investigation-stage"><Busy text="Loading attribution evidence" /></div> : explanation ? <div className="explain-layout">
      {modelResults.length ? <section className="workspace-panel explain-chart-panel" aria-label="Individual model predictions">
        <h2>Individual model predictions</h2>
        <div className="workspace-health-list">{modelResults.map(item => <div key={item.model_name}>
          <span>{item.model_name}</span><strong>{item.classification} · {(item.confidence * 100).toFixed(1)}%</strong>
        </div>)}</div>
      </section> : <section className="workspace-panel explain-chart-panel" aria-label="Attribution evidence">
        <div className="workspace-panel-heading"><div><h2>{attention ? 'Graph attention weights' : 'Feature contributions'}</h2>
          <p>{attention ? 'Reported model weights' : 'Signed contributions for the predicted class from the explanation source'}</p></div>
          <select className="soc-input" aria-label="Sort explanations" value={ordering} onChange={event => { setRevealBars(false); setPreview(null); setOrdering(event.target.value); }}>
            <option value="impact">By magnitude</option><option value="name">By name</option>
          </select></div>
        {rows.length ? <><ul className="attribution-key" aria-label="Chart legend">
          {attention ? <li><i /> Attention weight</li> : <><li><i /> Positive contribution</li><li><i className="negative" /> Negative contribution</li></>}
        </ul><div className="workspace-chart attribution-chart" data-reveal={revealBars} onAnimationEnd={event => {
          if (event.animationName === 'evidence-fill') setRevealBars(false);
        }} style={{ height: Math.max(220, rows.length * 30 + 34) }} role="img" aria-label={attention ? 'Graph attention weights' : 'Signed attribution values'}>
          <ResponsiveContainer><BarChart data={rows} layout="vertical" margin={{ left: 0, right: 16, bottom: 5 }}>
            <CartesianGrid stroke="var(--workspace-border-soft)" horizontal={false} /><XAxis type="number" tick={{ fill: 'var(--workspace-muted)', fontSize: 11 }} tickLine={false} tickCount={5} />
            <YAxis type="category" dataKey="name" width={128} tickLine={false} tick={({ x, y, payload }) => {
              const name = payload.value;
              return <text x={x} y={y} textAnchor="end" dominantBaseline="middle" fill="var(--workspace-text)" fontSize={11}>
                <title>{name}</title>{name.length > 18 ? name.slice(0, 16) + '…' : name}
              </text>;
            }} />
            <Tooltip cursor={{ fill: 'var(--workspace-border-soft)', opacity: .48 }} contentStyle={{ background: 'var(--workspace-elevated)', borderColor: 'var(--workspace-border)' }}
              labelStyle={{ color: 'var(--workspace-text)' }} itemStyle={{ color: 'var(--workspace-muted)' }} formatter={value => [Number(value).toFixed(5), attention ? 'Attention' : 'Contribution']} />
            <ReferenceLine x={0} stroke="#8298c1" />
            <Bar isAnimationActive={false} shape={AttributionBar} dataKey="impact" maxBarSize={13}
              onMouseEnter={item => setPreview(item.payload.name)} onMouseLeave={() => setPreview(null)}
              onClick={item => toggleFeature(item.payload.name)}>
              {rows.map(item => <Cell key={item.name} fill={!attention && item.impact < 0 ? 'var(--attribution-negative)' : 'var(--attribution-positive)'}
                opacity={!activeFeature || activeFeature === item.name ? 1 : 0.5} />)}
            </Bar>
          </BarChart></ResponsiveContainer>
        </div><div className="workspace-evidence">{rows.map(item =>
          <details key={item.name} open={selected === item.name} data-preview={preview === item.name}>
            <summary onPointerEnter={event => { if (event.pointerType === 'mouse') setPreview(item.name); }} onPointerLeave={() => setPreview(null)}
              onFocus={event => { if (event.currentTarget.matches(':focus-visible')) setPreview(item.name); }} onBlur={() => setPreview(null)}
              onClick={event => { event.preventDefault(); toggleFeature(item.name); }}>
              {item.name} <strong className="technical">{item.impact.toFixed(5)}</strong>
            </summary>
            <p className="workspace-muted">{item.description}</p>
          </details>)}</div></> :
          <p className="workspace-muted">No quantitative attribution was returned for this prediction.</p>}
      </section>}
      <aside className="explain-context" aria-label="Prediction context">
        <section className="workspace-panel"><div className="workspace-panel-heading"><div><h2>Prediction context</h2><p>{explanation.summary}</p></div><BrainCircuit size={19} /></div>
          {explanation.target_url && <p className="workspace-muted technical">{explanation.target_url}</p>}
          <dl className="workspace-detail-grid"><div><dt>Prediction model</dt><dd>{explanation.model_name || explanation.model_type}</dd></div>
            <div><dt>Method</dt><dd>{explanation.method || 'Unavailable'}</dd></div>
            {explanation.explanation_source && <div><dt>Explanation source</dt><dd>{explanation.explanation_source}</dd></div>}<div><dt>Prediction</dt><dd>{explanation.prediction || 'Unavailable'}</dd></div>
            {explanation.base_value != null && <div><dt>Explanation baseline</dt><dd>{Number(explanation.base_value).toFixed(4)}</dd></div>}</dl>
          {id && <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(id)}>Open investigation and reports <ArrowUpRight size={15} /></Link>}
        </section>
        <section className="workspace-panel"><div className="workspace-panel-heading"><div><h2>How to read this evidence</h2><p>Local explanation for the selected prediction</p></div><Info size={18} /></div>
          <p className="workspace-muted">{modelResults.length ? 'The overall class probabilities are the equally weighted averages of the three models.' : attention ? METHOD.attention : METHOD.shap}</p>
          {!!probabilities.length && <div className="probability-list">{probabilities.map(([label, value]) => <div key={label}>
            <span>{label}</span><meter min="0" max="1" value={value} aria-label={label + ' probability'} /><strong>{(value * 100).toFixed(1)}%</strong></div>)}</div>}
        </section>
      </aside>
    </div> : !error && <div className="investigation-stage"><EmptyPanel icon={BrainCircuit} title="Awaiting attribution evidence" text="Submit a URL or reopen a saved investigation to inspect its explanation." /></div>}
    </div>
  </>;
}
