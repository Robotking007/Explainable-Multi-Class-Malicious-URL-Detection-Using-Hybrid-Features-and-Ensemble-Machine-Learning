import { useState } from 'react';
import { Binary, Cpu, Fingerprint } from 'lucide-react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { useResource } from '../services/workspace';
import { WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import ScopedHistory from '../components/workspace/ScopedHistory';
import MalwareSamples from '../components/workspace/MalwareSamples';
import FileIdentification from '../components/workspace/FileIdentification';
import NotFound from './NotFound';

const workspaces = {
  memory: { module: 'cic-malmem-2022', icon: Cpu, name: 'Memory Forensics', color: '#ad9bff',
    dataset: 'CIC-MalMem-2022', method: 'Volatility-derived process, DLL, handle, and memory features. The classifier supports binary detection and family classification on prepared rows.',
    report: 'malware_module_a_dynamic', split: 'multiclass_family' },
  'static-pe': { module: 'bodmas-ember', icon: Fingerprint, name: 'Static PE Analysis', color: '#70d4d5',
    dataset: 'BODMAS and EMBER 2018', method: 'A Random Forest and XGBoost score prepared PE features. Local TreeSHAP describes the XGBoost component.',
    report: 'malware_module_a_static', split: 'external_ember_test' },
  'api-sequence': { module: 'malapi-2019', icon: Binary, name: 'API Sequence Analysis', color: '#f3b979',
    dataset: 'MalAPI2019', method: 'Numeric call IDs are converted into word-level TF-IDF features over 1–3 call n-grams. The model averages Random Forest and XGBoost probabilities across eight malware families. The benchmark has no benign class.',
    report: 'malware_api_sequence' },
};

export default function ForensicsWorkspace() {
  const { module } = useParams();
  const { pathname } = useLocation();
  const { data } = useResource('/api/research/evaluations');
  const [revision, setRevision] = useState(0);
  const config = Object.hasOwn(workspaces, module) ? workspaces[module] : null;
  if (!config) return <NotFound />;
  const Icon = config.icon;
  const benchmark = data?.[config.report];
  const summary = config.split ? benchmark?.[config.split] : benchmark;
  const f1 = summary?.macro_f1 ?? summary?.['macro avg']?.['f1-score'];
  const isApiSequence = module === 'api-sequence';
  return <div className={'forensics-workspace forensics-' + module} style={{ '--module-accent': config.color }}>
    <div className="domain-banner">
      <span className="domain-symbol"><Icon size={28} /></span>
      <WorkspaceHeading label="Malware forensics" title={config.name} description={config.dataset} />
    </div>
    <div className="forensics-method">
      <section><h2>Analysis method</h2><p>{config.method}</p></section>
      <section>
        <h2>{isApiSequence ? 'Historical benchmark · MalAPI2019 (deployed)' : 'Saved benchmark'}</h2>
        <div className="forensics-score"><strong>{summary?.accuracy == null ? '—' : (summary.accuracy * 100).toFixed(2) + '%'}</strong> Accuracy
          {f1 != null && <><strong>{Number(f1).toFixed(3)}</strong> Macro F1</>}</div>
        {isApiSequence && <p>The original test split included API-call sequences also present in training.</p>}
        {benchmark?.binary_benign_vs_malware?.accuracy != null && <p>Binary accuracy {(benchmark.binary_benign_vs_malware.accuracy * 100).toFixed(2)}%</p>}
        <Link className="workspace-inline-link" to={'/research/models?model=' + config.report}>
          {isApiSequence ? 'Open MalAPI2019 evaluation' : 'Open full evaluation'}
        </Link>
      </section>
    </div>
    <div className="forensics-console">
      <MalwareSamples fixedModule={config.module} onResult={() => setRevision(n => n + 1)} />
      <FileIdentification module={config.module} onResult={() => setRevision(n => n + 1)} />
    </div>
    <ScopedHistory scope={{ module: config.module }} title={config.name + ' history'} returnPath={pathname} revision={revision} />
  </div>;
}
