import { ArrowUpRight, FileScan } from 'lucide-react';
import { Link } from 'react-router-dom';

export default function FalconUrlReports({ result, investigationId }) {
  return <section className="soc-card workspace-panel flagship-result">
    <div className="workspace-panel-heading"><div><h2>Falcon Sandbox reports</h2>
      <p className="technical break-all">{result.url}</p></div><FileScan size={18} /></div>
    {result.reports.length ? <div className="workspace-table-wrap" tabIndex={0} role="region" aria-label="Falcon Sandbox reports">
      <table className="workspace-table"><thead><tr><th>Recorded</th><th>Environment</th><th>Verdict</th><th>Threat score</th><th>Report</th></tr></thead>
        <tbody>{result.reports.map((item, index) => <tr key={item.job_id || item.sha256 + index}>
          <td>{item.analysis_start_time || 'Unavailable'}</td><td>{item.environment_description || 'Unavailable'}</td>
          <td>{item.verdict || 'Unavailable'}</td><td>{item.threat_score ?? 'Unavailable'}</td>
          <td><a className="workspace-inline-link" href={'https://www.hybrid-analysis.com/sample/' + encodeURIComponent(item.sha256)} target="_blank" rel="noreferrer">Open in Falcon <ArrowUpRight size={14} /></a></td>
        </tr>)}</tbody>
      </table>
    </div> : <p className="workspace-muted" role="status">Falcon Sandbox returned no existing reports for this URL.</p>}
    {investigationId && <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(investigationId)}>Open saved evidence <ArrowUpRight size={15} /></Link>}
  </section>;
}
