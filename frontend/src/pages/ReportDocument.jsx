import { useState } from 'react';
import { ArrowLeft, Download, FileText } from 'lucide-react';
import { Link, useParams } from 'react-router-dom';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading, displayTime } from '../components/workspace/WorkspaceUI';
import { downloadFile, useResource } from '../services/workspace';

function Evidence({ value, depth = 0 }) {
  if (value == null) return null;
  if (typeof value !== 'object') return <span>{typeof value === 'boolean' ? (value ? 'Yes' : 'No') : value}</span>;
  const records = Object.entries(value);
  if (!records.length) return null;
  if (Array.isArray(value)) return <ol className="document-list">{records.map(([index, record]) => <li key={index}><Evidence value={record} depth={depth + 1} /></li>)}</ol>;
  return <dl className={'document-data level-' + depth}>{records.filter(([, record]) => record != null).map(([key, record]) =>
    <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd><Evidence value={record} depth={depth + 1} /></dd></div>)}</dl>;
}

export default function ReportDocument() {
  const { id } = useParams();
  const endpoint = '/api/reports/' + encodeURIComponent(id);
  const { data, error, loading } = useResource(endpoint);
  const [downloadError, setDownloadError] = useState(null);
  const [pending, setPending] = useState(false);
  const [notice, setNotice] = useState('');
  async function download() {
    setPending(true); setDownloadError(null); setNotice('');
    try { await downloadFile(endpoint + '/download'); setNotice('Download started.'); }
    catch (failure) { setDownloadError(failure); }
    finally { setPending(false); }
  }
  return <>
    <WorkspaceHeading label="Activity & reports" title="Report Preview" actions={<>
      <Link className="soc-btn-secondary" to="/reports"><ArrowLeft size={15} />Reports Center</Link>
      {data && <button className="soc-btn-primary" onClick={download} disabled={pending}><Download size={15} />{pending ? 'Downloading…' : 'Download report'}</button>}
    </>} />
    <ErrorNotice error={error || downloadError} />
    {notice && <p className="workspace-muted" role="status">{notice}</p>}
    {loading ? <Busy text="Loading report" /> : data ? <article className="report-document">
      <header><span className="document-brand"><FileText size={18} /> CyberXAI</span>
        <span className="technical">{displayTime(data.created_at)}</span><h2>{data.title}</h2><p>{data.summary}</p></header>
      <dl className="document-meta"><div><dt>Report ID</dt><dd>{data.id}</dd></div><div><dt>Prepared for</dt><dd>{data.account}</dd></div>
        {data.scan_id && <div><dt>Investigation</dt><dd><Link to={'/scan-history?scan=' + data.scan_id}>{data.scan_id}</Link></dd></div>}</dl>
      {Object.entries(data.sections || {}).map(([title, value]) => <section key={title}><h3>{title}</h3><Evidence value={value} /></section>)}
      {data.methodology && <footer><h3>Methodology and limitations</h3><p>{data.methodology}</p></footer>}
    </article> : !error && <EmptyPanel icon={FileText} title="Report unavailable" text="Open a report from your Reports Center." to="/reports" action="View reports" />}
  </>;
}
