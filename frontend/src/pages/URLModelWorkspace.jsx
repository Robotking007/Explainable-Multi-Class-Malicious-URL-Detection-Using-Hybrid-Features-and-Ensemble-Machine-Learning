import { useState } from 'react';
import { ChartNoAxesCombined, Layers3, Network } from 'lucide-react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { useBackend } from '../context/BackendContext';
import { useResource } from '../services/workspace';
import ScopedHistory from '../components/workspace/ScopedHistory';
import { WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import ThreatAnalyzer from './ThreatAnalyzer';
import NotFound from './NotFound';

const models = {
  'hybrid-urlnet': {
    name: 'HybridURLNet', choice: 'dl', saved: 'deep_learning', report: 'url_dl', artifact: 'url_dl_model',
    icon: Layers3, color: '#8da7ff', stages: ['URL feature vector', 'Residual dense blocks', 'Four-class probabilities'],
    description: 'A residual neural network over engineered URL features.', explanation: 'GradientSHAP assigns signed contributions to the predicted class.',
  },
  'url-infra-gnn': {
    name: 'URLInfraGNN', choice: 'gnn', saved: 'gnn', report: 'url_gnn', artifact: 'url_gnn_model',
    icon: Network, color: '#58d7c7', stages: ['URL and domain', 'IP and ASN context', 'Graph attention', 'Four-class probabilities'],
    description: 'Graph attention over the URL and its surrounding infrastructure.', explanation: 'Attention weights describe how the model combines entities. They do not establish causation.',
  },
  'voting-ensemble': {
    name: 'Voting Ensemble', choice: 'ensemble', saved: 'ensemble', report: 'url_module_b', artifact: 'url_voting_classifier',
    icon: ChartNoAxesCombined, color: '#f5ba76', stages: ['Engineered and lexical features', 'RF · XGBoost · LR · Gaussian NB', 'Soft voting'],
    description: 'A classical ensemble that combines probabilities from four estimators.', explanation: 'TreeSHAP explains the fitted Random Forest component for the class selected by the voting ensemble.',
  },
};

export default function URLModelWorkspace() {
  const { model } = useParams();
  const { pathname } = useLocation();
  const { backendMeta, status } = useBackend();
  const { data } = useResource('/api/research/evaluations');
  const [revision, setRevision] = useState(0);
  const config = Object.hasOwn(models, model) ? models[model] : null;
  if (!config) return <NotFound />;
  const Icon = config.icon;
  const report = data?.[config.report];
  const accuracy = report?.accuracy;
  const f1 = report?.macro_f1 ?? report?.['macro avg']?.['f1-score'];
  const artifact = backendMeta?.models_present?.[config.artifact];
  return <div className={'model-workspace model-' + config.choice} style={{ '--module-accent': config.color }}>
    <div className="domain-banner">
      <span className="domain-symbol"><Icon size={28} /></span>
      <WorkspaceHeading label="URL intelligence" title={config.name} description={config.description}
        actions={<span className="workspace-label">{status !== 'online' || artifact == null ? 'Checkpoint status unknown' : artifact ? 'Local checkpoint present' : 'No local checkpoint'}</span>} />
    </div>
    <div className="model-workbench">
      <div className="model-console"><ThreatAnalyzer fixedModel={config.choice} embedded onResult={() => setRevision(value => value + 1)} /></div>
      <aside className="model-reference soc-card workspace-panel">
        <h2>Model architecture</h2>
        <ol>{config.stages.map(stage => <li key={stage}>{stage}</li>)}</ol>
        <h3>Explanation method</h3><p>{config.explanation}</p>
        <h3>Recorded evaluation</h3>
        <dl><div><dt>Accuracy</dt><dd>{accuracy == null ? '—' : (accuracy * 100).toFixed(2) + '%'}</dd></div>
          <div><dt>Macro F1</dt><dd>{f1 == null ? '—' : Number(f1).toFixed(4)}</dd></div></dl>
        <Link className="workspace-inline-link" to={'/research/models?model=' + config.report}>View evaluation report</Link>
      </aside>
    </div>
    <ScopedHistory scope={{ kind: 'url', model: config.saved }} title={config.name + ' history'} returnPath={pathname} revision={revision} />
  </div>;
}
