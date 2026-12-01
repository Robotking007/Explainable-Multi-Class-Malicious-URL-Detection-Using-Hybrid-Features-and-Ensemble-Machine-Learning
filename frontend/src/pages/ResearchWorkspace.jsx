import { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ArrowRight, ArrowUpRight, Beaker, Database, FileScan, GitFork, Network, ScanLine, ShieldCheck } from 'lucide-react';
import datasetCatalog from 'virtual:cyberxai-dataset-catalog';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import NetworkArt from '../components/workspace/NetworkArt';
import { useResource } from '../services/workspace';
import useReducedMotion from '../utils/motion';

const CLASS_METRICS = [
  ['precision', 'Precision', '#719bff'], ['recall', 'Recall', '#53ceb7'], ['f1', 'F1', '#a698ff'],
];

const TITLES = {
  url_dl: 'HybridURLNet', url_gnn: 'URLInfraGNN', url_module_b: 'Soft-voting ensemble',
  malware_module_a_dynamic: 'CIC-MalMem-2022', malware_module_a_static: 'BODMAS + EMBER',
  malware_api_sequence: 'MalAPI2019', whois_ablation: 'WHOIS ablation',
};

function format(value) {
  return typeof value === 'number' ? (Number.isInteger(value) ? value.toLocaleString() : value.toFixed(4)) : String(value ?? '—');
}

function classRows(report) {
  const classification = report?.classification_report || report;
  if (!classification) return [];
  return Object.entries(classification).filter(([key, value]) => !key.endsWith(' avg') && value && typeof value === 'object' && 'f1-score' in value)
    .map(([name, values]) => ({ name, precision: values.precision, recall: values.recall, f1: values['f1-score'], support: values.support }));
}

function MetricEvidence({ report }) {
  return <div className="workspace-evidence">{Object.entries(report).filter(([, value]) => value && typeof value === 'object').map(([key, value]) => (
    <details key={key}><summary>{key.replaceAll('_', ' ')}</summary><pre>{JSON.stringify(value, null, 2)}</pre></details>
  ))}</div>;
}

export function ModelResearch() {
  const reducedMotion = useReducedMotion();
  const { data, loading, error } = useResource('/api/research/evaluations');
  const [params] = useSearchParams();
  const modelParam = params.get('model');
  const [model, setModel] = useState(Object.hasOwn(TITLES, modelParam) ? modelParam : 'url_dl');
  const [split, setSplit] = useState('');
  const selected = data?.[model];
  const variants = selected && ['binary_benign_vs_malware', 'multiclass_family', 'internal_holdout', 'external_ember_test', 'without_whois', 'with_whois']
    .filter(key => selected[key] && typeof selected[key] === 'object');
  const selectedSplit = variants?.includes(split) ? split : variants?.[0];
  const report = selectedSplit ? selected[selectedSplit] : selected;
  const byClass = classRows(report);
  const scalars = Object.entries(report || {}).filter(([, value]) => typeof value === 'number');
  const comparable = [
    ['Accuracy', report?.accuracy], ['Macro precision', report?.macro_precision ?? report?.['macro avg']?.precision],
    ['Macro recall', report?.macro_recall ?? report?.['macro avg']?.recall], ['Macro F1', report?.macro_f1 ?? report?.['macro avg']?.['f1-score']],
    ['ROC-AUC', report?.macro_roc_auc ?? report?.roc_auc],
  ];
  return <>
    <WorkspaceHeading label="Research" title="Model Performance" description="Saved evaluation reports by model, dataset, and evaluation split." />
    <ErrorNotice error={error} />
    <section className="soc-card workspace-panel">
      <div className="workspace-filters"><label>Evaluation report<select className="soc-input" value={model} onChange={event => { setModel(event.target.value); setSplit(''); }}>
        {Object.entries(TITLES).map(([key, name]) => <option value={key} key={key}>{name}{data && !data[key] ? ' · unavailable' : ''}</option>)}
      </select></label>
        {!!variants?.length && <label>Evaluation split<select className="soc-input" value={selectedSplit} onChange={event => setSplit(event.target.value)}>
          {variants.map(key => <option key={key} value={key}>{key.replaceAll('_', ' ')}</option>)}
        </select></label>}
      </div>
      {loading && !data ? <Busy text="Loading evaluation reports" /> : !report ? <EmptyPanel icon={Beaker} title="Report unavailable"
        text="This deployment has no saved evaluation report for this selection." /> : <>
        <p className="workspace-muted">Each report reflects its own holdout or ablation split. Cross-model comparisons require a common benchmark.</p>
        <div className="workspace-metrics compact">{comparable.map(([label, value]) => <article className="workspace-metric evaluation-metric" key={label}>
          <p>{label}</p><strong>{value == null ? '—' : (value * 100).toFixed(2) + '%'}</strong></article>)}</div>
        {byClass.length > 0 && <>
          <div className="workspace-panel-heading"><div><h2>Class-wise performance</h2><p>Precision, recall and F1 from the selected split</p></div></div>
          <ul className="attribution-key" aria-label="Chart legend">{CLASS_METRICS.map(([key, label, color]) =>
            <li key={key}><i style={{ backgroundColor: color }} />{label}</li>)}</ul>
          <div className="workspace-chart" role="img" aria-label="Classification performance by class"><ResponsiveContainer><BarChart data={byClass}>
            <CartesianGrid stroke="#26364f" vertical={false} /><XAxis dataKey="name" tick={{ fill: '#9aa9c1', fontSize: 11 }} />
            <YAxis domain={[0, 1]} tick={{ fill: '#9aa9c1', fontSize: 11 }} /><Tooltip contentStyle={{ background: '#111d31', borderColor: '#334464' }} labelStyle={{ color: 'var(--workspace-text)' }} />
            {CLASS_METRICS.map(([key, label, color]) => <Bar key={key} isAnimationActive={!reducedMotion} animationDuration={260} dataKey={key} name={label} fill={color} />)}
          </BarChart></ResponsiveContainer></div>
          <div className="workspace-table-wrap"><table className="workspace-table"><thead><tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr></thead>
            <tbody>{byClass.map(row => <tr key={row.name}><td>{row.name}</td><td>{format(row.precision)}</td><td>{format(row.recall)}</td><td>{format(row.f1)}</td><td>{format(row.support)}</td></tr>)}</tbody>
          </table></div></>}
        {model === 'whois_ablation' && selected.without_whois && selected.with_whois && <div className="workspace-table-wrap">
          <table className="workspace-table"><thead><tr><th>Configuration</th><th>Accuracy</th><th>Macro F1</th></tr></thead><tbody>
            {['without_whois', 'with_whois'].map(key => <tr key={key}><td>{key.replaceAll('_', ' ')}</td><td>{format(selected[key].accuracy)}</td><td>{format(selected[key].macro_f1)}</td></tr>)}
          </tbody></table></div>}
        <details className="workspace-refine"><summary>Report details</summary>
          <dl className="workspace-detail-grid">{scalars.map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{format(value)}</dd></div>)}</dl>
          <MetricEvidence report={report} />
        </details>
      </>}
    </section>
  </>;
}

function DatasetValue({ value }) {
  const parts = value.split(/(\[[^\]]+\]\(https?:\/\/[^)]+\))/);
  return parts.map((part, i) => {
    const link = part.match(/^\[([^\]]+)\]\((https?:\/\/[^)]+)\)$/);
    return link ? <a key={i} className="workspace-inline-link" href={link[2]} target="_blank" rel="noopener noreferrer">{link[1].replaceAll('\u0060', '')}<ArrowUpRight size={12} /></a> :
      <span key={i}>{part.replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/[*\u0060]/g, '').replaceAll('<br>', ' ')}</span>;
  });
}

export function DatasetResearch() {
  const [search, setSearch] = useState('');
  const tables = useMemo(() => {
    return datasetCatalog.split(/(?=^#{3,4} )/m).flatMap(block => {
      const title = block.split(/\r?\n/)[0]?.replace(/^#+\s+(\d+\.\s+)?/, '');
      const rows = block.split(/\r?\n/).filter(line => line.startsWith('|')).map(line => line.split('|').slice(1, -1).map(value => value.trim()));
      return rows.length > 2 ? [{ title, columns: rows[0], rows: rows.slice(2) }] : [];
    });
  }, []);
  const merged = tables.flatMap(table => table.rows).find(row => row[0]?.includes('merged_clean_urls.csv'));
  const distribution = Array.from((merged?.[2] || '').matchAll(/(?:benign|phishing|defacement|malware)`:\s*([\d,]+)/g), match => ({
    label: match[0].split('`')[0], count: Number(match[1].replaceAll(',', '')),
  }));
  const total = distribution.reduce((sum, entry) => sum + entry.count, 0);
  const filtered = tables.map(table => ({ ...table, rows: table.rows.filter(row => row.join(' ').toLowerCase().includes(search.toLowerCase())) })).filter(table => table.rows.length);
  return <>
    <WorkspaceHeading label="Research" title="Dataset Intelligence" description="Review source datasets, recorded sample counts, and acquisition links from the project catalog." />
    {!!total && !search && <section className="soc-card workspace-panel">
      <div className="workspace-panel-heading"><div><h2>Merged URL corpus</h2><p>{total.toLocaleString()} deduplicated records in the catalog snapshot</p></div><Database size={17} /></div>
      <div className="probability-list">{distribution.map(({ label, count }) => <div key={label}>
        <span>{label}</span><meter min="0" max={total} value={count} aria-label={label + ' records in merged corpus'} /><strong>{count.toLocaleString()}</strong>
      </div>)}</div>
    </section>}
    <div className="soc-card workspace-panel"><label className="workspace-form">Find a dataset<input className="soc-input" value={search} onChange={event => setSearch(event.target.value)}
      placeholder="Search by name, scope, or source" /></label></div>
    {!filtered.length ? <EmptyPanel icon={Database} title="No datasets match" text="Try another dataset, filename, or provider." /> :
      filtered.map(table => <section className="soc-card workspace-panel" key={table.title}><div className="workspace-panel-heading"><h2>{table.title}</h2><Database size={17} /></div>
        <div className="workspace-table-wrap" tabIndex={0} role="region" aria-label={table.title}><table className="workspace-table dataset-table"><thead><tr>{table.columns.map(column => <th key={column}>{column}</th>)}</tr></thead>
          <tbody>{table.rows.map((row, i) => <tr key={i}>{row.map((value, j) => <td key={j}><DatasetValue value={value} /></td>)}</tr>)}</tbody></table></div>
      </section>)}
  </>;
}

const NODES = [
  [ScanLine, 'Inputs', 'A URL, a file for SHA-256 identification, or a prepared dataset row.'],
  [GitFork, 'Models', 'HybridURLNet, URLInfraGNN, and a soft-voting ensemble classify URLs. Prepared malware features use separate models.'],
  [Network, 'Evidence', 'Model attributions, observed infrastructure, and optional dynamic inspection provide separate evidence.'],
  [FileScan, 'Investigations', 'Authenticated accounts keep evidence, activity, and reports in relational storage.'],
];

export function ArchitectureResearch() {
  const [active, setActive] = useState(0);
  return <>
    <WorkspaceHeading label="Research" title="System Architecture" description="Explore how CyberXAI turns inputs into recorded investigation evidence." />
    <section className="soc-card workspace-panel architecture-panel">
      <NetworkArt />
      <div><h2>Investigation pipeline</h2><div className="architecture-nodes">
        {NODES.map(([Icon, label], index) => <button key={label} className={active === index ? 'selected' : ''} onClick={() => setActive(index)} aria-pressed={active === index}>
          <Icon size={16} />{label}{index < NODES.length - 1 && <ArrowRight size={14} />}</button>)}
      </div><p className="workspace-muted" aria-live="polite">{NODES[active][2]}</p></div>
    </section>
    <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Training and deployment</h2>
      <p>Airflow coordinates validation, feature extraction, training, evaluation, and model synchronization. Kaggle scripts support separate research training runs. The FastAPI service loads matching model and preprocessing artifacts for inference.</p></div><ShieldCheck size={20} /></div></section>
  </>;
}
