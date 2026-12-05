import { useState } from 'react';
import { Bug, FileWarning, Fish, ShieldCheck } from 'lucide-react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { Busy, ErrorNotice, WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import ScopedHistory from '../components/workspace/ScopedHistory';
import { useResource } from '../services/workspace';
import NotFound from './NotFound';

const classes = {
  benign: { name: 'Benign', icon: ShieldCheck, color: '#54d7af', description: 'URLs the model classified as legitimate.', action: 'Confirm the destination independently before entering credentials or downloading a file. A benign model prediction cannot guarantee safety.' },
  phishing: { name: 'Phishing', icon: Fish, color: '#ffc471', description: 'URLs the model associated with deceptive credential or information requests.', action: 'Avoid submitting information and confirm the destination using a known channel. Preserve the URL and observed evidence for review.' },
  malware: { name: 'Malware URLs', icon: Bug, color: '#ff899a', description: 'URLs the model associated with potentially harmful downloads or delivery infrastructure.', action: 'Avoid opening downloads. Preserve the URL and correlate already-known hashes in the file investigation workspace.' },
  defacement: { name: 'Defacement', icon: FileWarning, color: '#b5a0ff', description: 'Review URL scans classified as possible website defacement.', action: 'The URL model estimates defacement risk from URL and infrastructure signals. Confirm suspected content changes with the site operator.' },
};

function Evidence({ id, category }) {
  const { data, loading, error } = useResource('/api/investigations/' + encodeURIComponent(id));
  if (loading) return <Busy text="Loading recorded evidence" />;
  if (error) return <ErrorNotice error={error} />;
  if (data?.kind !== 'url' || data.classification?.toLowerCase() !== category) return null;
  const attribution = data.evidence?.top_features || data.evidence?.graph_attributions || [];
  return <section className="soc-card workspace-panel class-evidence">
    <div className="workspace-panel-heading"><div><h2>Selected investigation</h2><p className="technical break-all">{data.url}</p></div></div>
    {(data.evidence?.model_name || data.model_type) && <p className="workspace-muted">{data.evidence?.model_name || data.model_type}</p>}
    {data.evidence?.explanation_source && <p className="workspace-muted">{data.evidence.explanation_source}</p>}
    {attribution.length ? <ul>{attribution.slice(0, 6).map((item, i) => <li key={i}>
      <span>{item.feature || item.node}</span><code>{Number(item.attribution ?? item.shap_value ?? item.attention_weight).toFixed(5)}</code></li>)}</ul> :
      <p className="workspace-muted">No feature attributions or attention weights were saved with this result.</p>}
    <div className="workspace-actions">
      <Link className="soc-btn-secondary" to={'/explainable-ai?scan=' + id}>Open saved explanation</Link>
      <Link className="soc-btn-secondary" to={'/scan-history?scan=' + id}>Individual report</Link>
    </div>
  </section>;
}

export default function ThreatClass() {
  const { category } = useParams();
  const { pathname } = useLocation();
  const [selected, setSelected] = useState(null);
  const evaluations = useResource('/api/research/evaluations');
  const item = Object.hasOwn(classes, category) ? classes[category] : null;
  if (!item) return <NotFound />;
  const Icon = item.icon;
  const scores = [['HybridURLNet', evaluations.data?.url_dl], ['URLInfraGNN', evaluations.data?.url_gnn], ['Voting ensemble', evaluations.data?.url_module_b]]
    .map(([name, report]) => [name, (report?.classification_report || report)?.[category]]).filter(([, score]) => Number.isFinite(score?.['f1-score']));
  return <div className="class-workspace" style={{ '--module-accent': item.color }}>
    <div className="domain-banner">
      <span className="domain-symbol"><Icon size={28} /></span>
      <WorkspaceHeading label="Threat classifications" title={item.name} description={item.description}
        actions={<Link to="/threat-analyzer" className="soc-btn-primary">Analyze a URL</Link>} />
    </div>
    <div className="class-guide">
      <section><h2>Analyst response</h2><p>{item.action}</p></section>
      <section><h2>Class performance</h2><p>Per-class metrics from saved model evaluations.</p>
        {evaluations.loading ? <Busy text="Loading evaluation" /> : scores.length ?
          <div className="workspace-table-wrap"><table className="workspace-table class-scores"><thead><tr><th>Model</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead><tbody>{scores.map(([name, score]) => <tr key={name}><td>{name}</td><td>{score.precision?.toFixed(3) ?? '—'}</td><td>{score.recall?.toFixed(3) ?? '—'}</td><td>{score['f1-score'].toFixed(3)}</td></tr>)}</tbody></table></div> :
          <p>Class performance is unavailable in this deployment.</p>}</section>
    </div>
    <ScopedHistory key={category} scope={{ kind: 'url', classification: category }}
      title={item.name + ' classification history'}
      emptyMessage={category === 'defacement' ? 'No saved URL scans were classified as Defacement for these dates. Run a URL model in Threat Analyzer to add new scans.' : undefined}
      onSelect={setSelected} returnPath={pathname} />
    {selected && <Evidence id={selected} category={category} />}
  </div>;
}
