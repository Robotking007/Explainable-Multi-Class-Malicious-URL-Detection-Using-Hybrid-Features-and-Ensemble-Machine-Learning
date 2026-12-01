import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import ScopedHistory from '../components/workspace/ScopedHistory';
import FalconEvidence from './FalconEvidence';

export default function FalconWorkspace() {
  const [revision, setRevision] = useState(0);
  return <div className="falcon-workspace" style={{ '--module-accent': '#8db1ff' }}>
    <div className="domain-banner">
      <span className="domain-symbol"><ShieldCheck size={28} /></span>
      <WorkspaceHeading label="Malware forensics" title="Falcon Sandbox" description="Review external sandbox reports and look up known SHA-256 identifiers." />
    </div>
    <p className="falcon-disclosure">A lookup transmits the SHA-256 identifier to the configured Hybrid Analysis service. This integration supports feed and report retrieval. File submission and submission tracking are unavailable.</p>
    <FalconEvidence onResult={() => setRevision(n => n + 1)} />
    <ScopedHistory scope={{ kind: 'sandbox_lookup' }} title="Falcon lookup history" returnPath="/malware/falcon" revision={revision} />
  </div>;
}
