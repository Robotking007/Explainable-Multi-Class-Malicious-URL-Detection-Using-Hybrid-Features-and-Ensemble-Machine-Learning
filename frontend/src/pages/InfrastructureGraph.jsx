import { useEffect, useMemo, useState } from 'react';
import ReactFlow, { Background, BaseEdge, Controls, EdgeText, Handle, Position, applyNodeChanges, getBezierPath } from 'reactflow';
import 'reactflow/dist/style.css';
import { ArrowUpRight, Expand, GitFork, Network, Shrink } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { Busy, EmptyPanel, ErrorNotice, WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import api from '../services/api';
import { webUrl } from '../utils/webUrl';
import useRequestScope from '../utils/requestScope';

const TYPES = {
  urlNode: ['URL', '#82a5ff'], domainNode: ['Hostname', '#ad96ff'],
  ipNode: ['IP address', '#53ceb7'], asnNode: ['ASN', '#eac372'], certNode: ['Certificate', '#ec9aab'],
};

function InfrastructureNode({ data, type, selected }) {
  return <div className={'infrastructure-node' + (selected ? ' selected' : '')} style={{ '--entity-color': TYPES[type]?.[1] || '#82a5ff' }}>
    <Handle type="target" position={Position.Top} isConnectable={false} />
    <small>{data.category || TYPES[type]?.[0]}</small><strong title={data.label}>{data.label}</strong>
    <Handle type="source" position={Position.Bottom} isConnectable={false} />
  </div>;
}

const nodeTypes = Object.fromEntries(Object.keys(TYPES).map(type => [type, InfrastructureNode]));

const EDGE_STROKE = { stroke: '#71809d', strokeWidth: 1.5 };
const EDGE_LABEL = { fill: '#b8c5da', fontSize: 12, fontWeight: 600 };
const EDGE_LABEL_BACKGROUND = { fill: '#1a2231', fillOpacity: 1 };
const EDGE_LABEL_PADDING = [6, 4];

function InfrastructureEdge({ label, data, ...edge }) {
  const [path, labelX, labelY] = getBezierPath(edge);
  return <g className="infrastructure-edge" data-muted={data.muted}>
    <BaseEdge {...edge} path={path} style={EDGE_STROKE} />
    {data.highlighted && <path className="infrastructure-trace" d={path} pathLength="1" aria-hidden="true" />}
    {label && <EdgeText x={labelX} y={labelY} label={label} labelStyle={EDGE_LABEL}
      labelBgStyle={EDGE_LABEL_BACKGROUND} labelBgPadding={EDGE_LABEL_PADDING} labelBgBorderRadius={3} />}
  </g>;
}

const edgeTypes = { infrastructure: InfrastructureEdge };

export default function InfrastructureGraph() {
  const requestSignal = useRequestScope();
  const [params] = useSearchParams();
  const parent = params.get('scan');
  const [target, setTarget] = useState(params.get('url') || '');
  const [nodes, setNodes] = useState([]);
  const [graph, setGraph] = useState(null);
  const [hidden, setHidden] = useState([]);
  const [expanded, setExpanded] = useState(false);
  const [instance, setInstance] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const shown = nodes.filter(node => !hidden.includes(node.type));
  const selected = shown.find(node => node.selected);
  const selectedId = selected?.id;
  const dnsSource = graph?.edges.find(edge => edge.target === selectedId && edge.label === 'A_RECORD')?.source;
  const resolvedHostname = nodes.find(node => node.id === dnsSource)?.data.label;
  const graphTarget = nodes.find(node => node.type === 'urlNode')?.data.label;
  const edges = useMemo(() => {
    if (!graph) return [];
    const shownIds = new Set(graph.nodes.filter(node => !hidden.includes(node.type)).map(node => node.id));
    return graph.edges.filter(edge => shownIds.has(edge.source) && shownIds.has(edge.target)).map(edge => {
      const highlighted = edge.source === selectedId || edge.target === selectedId;
      return {
        ...edge,
        type: 'infrastructure',
        data: { highlighted, muted: Boolean(selectedId && !highlighted) },
        label: edge.label?.replaceAll('_', ' ').toLowerCase(),
      };
    });
  }, [graph, hidden, selectedId]);

  useEffect(() => {
    if (!instance) return;
    const frame = window.requestAnimationFrame(() => instance.fitView({ padding: 0.23 }));
    return () => window.cancelAnimationFrame(frame);
  }, [instance, graph, hidden, expanded]);

  useEffect(() => {
    if (!expanded) return undefined;
    function closeOnEscape(event) {
      if (event.key === 'Escape' && !event.defaultPrevented) setExpanded(false);
    }
    window.addEventListener('keydown', closeOnEscape);
    return () => window.removeEventListener('keydown', closeOnEscape);
  }, [expanded]);

  async function load(event) {
    event.preventDefault();
    setError(null);
    setNodes([]);
    setGraph(null);
    let url;
    try { url = webUrl(target); }
    catch { setError('Enter an HTTP or HTTPS URL or domain.'); return; }
    const signal = requestSignal();
    setBusy(true);
    try {
      const { data, headers } = await api.post('/api/graph/infrastructure', { target: url },
        { signal, headers: parent ? { 'X-CyberXAI-Investigation': parent } : undefined });
      if (signal.aborted) return;
      setGraph({ ...data, id: headers['x-investigation-id'] });
      setNodes(data.nodes);
      setHidden([]);
    } catch (failure) { if (signal.aborted) return; setError(failure); setNodes([]); setGraph(null); }
    finally { if (!signal.aborted) setBusy(false); }
  }

  return <>
    <WorkspaceHeading label="Investigation" title="Infrastructure Graph"
      description="Explore observed URL, hostname, DNS, and ASN relationships." />
    <section className="workspace-panel flagship-panel investigation-toolbar">
      <form className="flagship-form" onSubmit={load}>
        <label>Target URL or domain<input className="soc-input technical" required value={target}
          onChange={event => setTarget(event.target.value)} readOnly={!!parent} disabled={busy} maxLength={4096} placeholder="https://example.com" /></label>
        <button className="soc-btn-primary" disabled={busy}><Network size={16} />{busy ? 'Loading…' : 'Build graph'}</button>
      </form>
      <ErrorNotice error={error} />
    </section>
    <div className="graph-results" aria-busy={busy}>
    {busy ? <div className="investigation-stage graph-stage"><Busy text="Retrieving infrastructure relationships" /></div> : graph ?
      <section className={'soc-card workspace-panel infrastructure-panel' + (expanded ? ' expanded' : '')}>
        <div className="workspace-panel-heading"><div><h2>Observed topology</h2><p>{shown.length} of {nodes.length} entities · {edges.length} relationships in view</p></div>
          <div className="workspace-actions">
            {graph.id && <Link className="workspace-inline-link" to={'/scan-history?scan=' + graph.id}>Saved evidence <ArrowUpRight size={14} /></Link>}
            <button className="workspace-icon-button" aria-label={expanded ? 'Exit fullscreen' : 'Fullscreen graph'} onClick={() => setExpanded(!expanded)}>
              {expanded ? <Shrink size={18} /> : <Expand size={18} />}
            </button>
          </div>
        </div>
        <div className="workspace-actions infrastructure-filters" role="group" aria-label="Visible entity types">
          {Object.entries(TYPES).filter(([type]) => nodes.some(node => node.type === type)).map(([type, [name, color]]) =>
            <label key={type}><input type="checkbox" checked={!hidden.includes(type)} onChange={() => {
              if (!hidden.includes(type) && selected?.type === type) {
                setNodes(current => current.map(node => node.id === selectedId ? { ...node, selected: false } : node));
              }
              setHidden(old => old.includes(type) ? old.filter(item => item !== type) : [...old, type]);
            }} /><i aria-hidden="true" style={{ background: color }} />{name}</label>)}
        </div>
        <div className="infrastructure-layout">
          <div className="infrastructure-canvas">
            <ReactFlow nodes={shown} edges={edges} nodeTypes={nodeTypes} edgeTypes={edgeTypes} onInit={setInstance}
              onNodesChange={changes => setNodes(current => applyNodeChanges(changes.filter(change => change.type !== 'remove'), current))}
              fitView zoomOnScroll={false} nodesConnectable={false} deleteKeyCode={null} minZoom={0.2} maxZoom={2.5}>
              <Background color="#344054" gap={20} size={1} /><Controls showInteractive={false} />
            </ReactFlow>
          </div>
          <aside className="infrastructure-inspector">
            <h3>{selected ? 'Entity details' : 'Investigation context'}</h3>
            {selected ? <dl className="infrastructure-entity-details" key={selected.id}>{Object.entries(selected.data || {}).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{String(value ?? '—')}</dd></div>)}</dl> :
              <p className="workspace-muted">Select a node to inspect its attributes and highlight its relationships.</p>}
            {selected?.type === 'ipNode' && resolvedHostname && resolvedHostname !== selected.data.label && (
              <>
                <p className="workspace-muted">DNS resolved <strong>{resolvedHostname}</strong> to this address. Shared hosting and CDN servers can return “unknown domain” when a request uses the IP address alone.</p>
                {graphTarget && <dl className="infrastructure-entity-details"><div><dt>Website URL</dt><dd>{graphTarget}</dd></div></dl>}
              </>
            )}
            <h3 className="infrastructure-model">URL classification</h3>
            {graph.meta?.source_scan_id ? <>
              <p className="workspace-muted">{graph.meta.model_name}</p>
              <p className="technical">{graph.meta.verdict || 'Unavailable'} {graph.meta.confidence == null ? '' : (graph.meta.confidence * 100).toFixed(1) + '%'}</p>
              {graph.meta.model_prediction && <p className="workspace-muted">
                Model prediction {graph.meta.model_prediction.verdict} {(graph.meta.model_prediction.confidence * 100).toFixed(1)}%
              </p>}
              <Link className="workspace-inline-link" to={'/scan-history?scan=' + encodeURIComponent(graph.meta.source_scan_id)}>Open source URL scan</Link>
            </> : <Link className="workspace-inline-link" to={'/threat-analyzer?url=' + encodeURIComponent(graphTarget || target)}>Analyze this URL in Threat Analyzer</Link>}
            {!!graph.meta?.attention?.length && <h3 className="infrastructure-model">{graph.meta.gnnModel} attention weights</h3>}
            {Array.isArray(graph.meta?.attention) && graph.meta.attention.map((item, index) =>
              <div className="infrastructure-attention" key={index}><span>{item.node}</span><strong>{Number(item.attention_weight).toFixed(3)}</strong></div>)}
          </aside>
        </div>
      </section> : !error && <div className="investigation-stage graph-stage"><EmptyPanel icon={GitFork} title="Awaiting infrastructure evidence" text="Build a graph to inspect the host and its observed network relationships." /></div>}
    </div>
  </>;
}
