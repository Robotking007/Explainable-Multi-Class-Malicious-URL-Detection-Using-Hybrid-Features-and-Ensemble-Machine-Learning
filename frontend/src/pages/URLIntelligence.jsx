import { useState } from 'react';
import { ArrowUpRight, Copy, Globe2, Network, Search, Server } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import api from '../services/api';
import { webUrl } from '../utils/webUrl';
import useRequestScope from '../utils/requestScope';

const values = { entropy: 'Path entropy', length: 'URL length', protocol: 'Protocol', subdomains: 'Subdomain count', hasIpInHost: 'IP as hostname' };

function Facts({ entries }) {
  return <dl className="workspace-detail-grid">{entries.map(([label, value]) => <div key={label}>
    <dt>{label}</dt><dd>{value == null ? 'Unavailable' : typeof value === 'boolean' ? (value ? 'Yes' : 'No') : String(value)}</dd>
  </div>)}</dl>;
}

export default function URLIntelligence() {
  const requestSignal = useRequestScope();
  const [params] = useSearchParams();
  const parent = params.get('scan');
  const [url, setUrl] = useState(params.get('url') || '');
  const [result, setResult] = useState(null);
  const [id, setId] = useState(null);
  const [error, setError] = useState(null);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  async function query(event) {
    event.preventDefault();
    setError(null);
    setMessage('');
    setResult(null);
    let target;
    try { target = webUrl(url); }
    catch { setError('Enter an HTTP or HTTPS URL or domain.'); return; }
    const signal = requestSignal();
    setBusy(true);
    try {
      const response = await api.post('/api/intelligence/url', { url: target },
        { signal, headers: parent ? { 'X-CyberXAI-Investigation': parent } : undefined });
      if (signal.aborted) return;
      setResult(response.data);
      setId(response.headers['x-investigation-id']);
    } catch (failure) { if (signal.aborted) return; setError(failure); setResult(null); }
    finally { if (!signal.aborted) setBusy(false); }
  }

  return <>
    <WorkspaceHeading label="Investigation" title="Host Intelligence" description="Review observed DNS, ASN routing, and available registration metadata." />
    <section className="soc-card workspace-panel flagship-panel">
      <form className="flagship-form" onSubmit={query}>
        <label>Target URL or domain<input className="soc-input technical" value={url} onChange={event => setUrl(event.target.value)}
          placeholder="https://example.com" readOnly={!!parent} disabled={busy} required maxLength={4096} /></label>
        <button className="soc-btn-primary" disabled={busy}><Search size={16} />{busy ? 'Looking up…' : 'Look up host'}</button>
      </form><ErrorNotice error={error} />
    </section>
    {busy ? <section className="soc-card workspace-panel"><Busy text="Waiting for host and network lookups" /></section> : result ? <>
      <div className="workspace-overview-grid flagship-result">
        <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>{result.domain}</h2><p>{result.notes}</p></div><Globe2 size={18} /></div>
          <Facts entries={[['IPv4 address', result.network?.ip], ['ASN', result.network?.asn], ['BGP prefix', result.network?.prefix],
            ['ASN country', result.network?.geo?.country], ['WHOIS domain age (days)', result.domain_age_days],
            ['WHOIS provider', result.whois?.source], ['Registrar', result.whois?.registrar],
            ['Registered on', result.whois?.created_at], ['Expires on', result.whois?.expires_at]]} />
          <div className="workspace-actions">{id && <Link className="soc-btn-secondary" to={'/scan-history?scan=' + id}>Open saved record <ArrowUpRight size={14} /></Link>}
            {result.network?.ip && <button className="soc-btn-secondary" onClick={async () => {
              try { await navigator.clipboard.writeText(result.network.ip); setMessage('IP address copied.'); }
              catch { setMessage('Clipboard access is unavailable.'); }
            }}><Copy size={15} />Copy IP</button>}</div>
          {message && <p className="workspace-muted" role="status">{message}</p>}
        </section>
        <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>URL features</h2><p>Properties extracted from the submitted URL</p></div><Network size={18} /></div>
          <Facts entries={Object.entries(values).map(([key, label]) => [label, result.features?.[key]])} />
          <Link className="workspace-inline-link" to={'/infrastructure-graph?' + new URLSearchParams(
            parent ? { url, scan: parent } : { url: result.domain },
          )}>View infrastructure graph</Link>
        </section>
      </div>
      <section className="soc-card workspace-panel"><div className="workspace-panel-heading"><div><h2>Observed DNS records</h2><p>Records returned by the lookup</p></div><Server size={18} /></div>
        {result.dns_records?.length ? <div className="workspace-table-wrap"><table className="workspace-table"><thead><tr><th>Type</th><th>Value</th></tr></thead>
          <tbody>{result.dns_records.map((record, i) => <tr key={i}><td>{record.type}</td><td className="technical">{record.value}</td></tr>)}</tbody></table></div> :
          <p className="workspace-muted">No DNS records were returned for this target.</p>}
      </section>
    </> : !error && <section className="soc-card workspace-panel"><EmptyPanel icon={Globe2} title="No host evidence loaded" text="Submit a URL or domain to begin a lookup." /></section>}
  </>;
}
