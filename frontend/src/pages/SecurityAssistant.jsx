import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, Bot, Copy, Send, ShieldCheck, Trash2 } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { useScans } from '../context/ScanContext';
import { Busy, ErrorNotice, WorkspaceHeading } from '../components/workspace/WorkspaceUI';
import chatbotService from '../services/chatbotService';
import useRequestScope from '../utils/requestScope';
import { useResource } from '../services/workspace';

const PROMPTS = ['Summarize this investigation', 'Explain the top contributing features', 'What should I verify next?', 'What do ASN and DNS tell me?'];

function Inline({ value }) {
  return value.split(/(\u0060[^\u0060]+\u0060|\*\*[^*]+\*\*)/g).map((text, index) => {
    if (text.startsWith('\u0060') && text.endsWith('\u0060')) return <code key={index}>{text.slice(1, -1)}</code>;
    if (text.startsWith('**') && text.endsWith('**')) return <strong key={index}>{text.slice(2, -2)}</strong>;
    return <span key={index}>{text}</span>;
  });
}

function MessageContent({ value }) {
  const fence = '\u0060'.repeat(3);
  return value.split(fence).map((block, index) => {
    if (index % 2) return <pre key={index}><code>{block.replace(/^[a-z\d_+-]*\r?\n/i, '')}</code></pre>;
    return block.trim().split(/\r?\n/).filter(Boolean).map((line, lineIndex) => {
      const heading = line.match(/^#{1,5}\s+(.+)/);
      if (heading) return <h3 key={index + '-' + lineIndex}><Inline value={heading[1]} /></h3>;
      const list = line.match(/^\s*(?:[-*]|\d+\.)\s+(.+)/);
      if (list) return <p className="copilot-bullet" key={index + '-' + lineIndex}><Inline value={list[1]} /></p>;
      return <p key={index + '-' + lineIndex}><Inline value={line} /></p>;
    });
  });
}

export default function SecurityAssistant() {
  const requestSignal = useRequestScope();
  const [params] = useSearchParams();
  const { activeScan } = useScans();
  const { data, loading: loadingEvidence, error: evidenceError, refresh } = useResource('/api/history');
  const [scan, setScan] = useState(params.get('scan') || activeScan?.id || '');
  const [messages, setMessages] = useState([]);
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [feedback, setFeedback] = useState('');
  const windowRef = useRef(null);
  const selected = data?.find(item => item.id === scan);
  useEffect(() => {
    const container = windowRef.current;
    if (container) container.scrollTop = container.scrollHeight;
  }, [messages, busy]);

  async function ask(question) {
    const text = question.trim();
    if (!text || busy) return;
    setBusy(true);
    setError(null);
    setFeedback('');
    const item = { id: crypto.randomUUID(), role: 'user', text, timestamp: new Date().toISOString() };
    setMessages(old => [...old, item]);
    setValue('');
    const signal = requestSignal();
    try {
      const response = await chatbotService.sendMessage(text, messages.map(({ role, text }) => ({ role, content: text })), scan || null, signal);
      if (signal.aborted) return;
      setMessages(old => [...old, { id: crypto.randomUUID(), role: 'assistant', text: response.content,
        provider: response.provider, model: response.model, timestamp: new Date().toISOString() }]);
    } catch (failure) {
      if (signal.aborted) return;
      setError(failure);
      setMessages(old => old.filter(message => message.id !== item.id));
      setValue(current => current || text);
    } finally { if (!signal.aborted) setBusy(false); }
  }

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); setFeedback('Response copied.'); }
    catch { setFeedback('Clipboard access is unavailable.'); }
  }

  return <>
    <WorkspaceHeading label="Intelligence" title="SOC Analyst Copilot" description="Ask Gemini to interpret model output and suggest defensive investigation steps."
      actions={<button className="soc-btn-secondary" disabled={busy || !messages.length} onClick={() => { setMessages([]); setError(null); setFeedback(''); }}>
        <Trash2 size={15} />Clear conversation</button>} />
    <div className="copilot-layout">
      <section className="soc-card workspace-panel copilot-chat">
        <div className="workspace-panel-heading"><h2>Conversation</h2><p>AI-generated interpretation</p></div>
        <div className="copilot-messages" ref={windowRef} role="log" aria-label="Investigation conversation">
          {!messages.length && <div className="copilot-start"><span><Bot size={21} /></span><h3>What would you like to investigate?</h3>
            <div className="copilot-prompts">{PROMPTS.map(question => <button key={question} onClick={() => ask(question)} disabled={busy}>{question}<ArrowUpRight size={14} /></button>)}</div></div>}
          {messages.map(item => <article className={'copilot-message ' + item.role} key={item.id}>
            <header><strong>{item.role === 'assistant' ? 'CyberXAI Copilot' : 'You'}</strong><time dateTime={item.timestamp}>{new Date(item.timestamp).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}</time>
              {item.role === 'assistant' && <button className="workspace-icon-button" onClick={() => copy(item.text)} aria-label="Copy response"><Copy size={14} /></button>}</header>
            {item.role === 'assistant' ? <MessageContent value={item.text} /> : <p>{item.text}</p>}
            {item.model && <small>{item.provider} · {item.model}</small>}
          </article>)}
          {busy && <Busy text="Waiting for Gemini" />}
        </div>
        <ErrorNotice error={error} />
        <p className="workspace-muted copilot-feedback" role="status">{feedback}</p>
        <form className="copilot-form" onSubmit={event => { event.preventDefault(); ask(value); }}>
          <label className="sr-only" htmlFor="copilot-question">Investigation question</label>
          <textarea id="copilot-question" className="soc-input" rows={2} required maxLength={3000} placeholder="Ask about the evidence…" value={value} onChange={event => setValue(event.target.value)} />
          <button className="soc-btn-primary" disabled={busy || !value.trim()}><Send size={16} />Send</button>
        </form>
      </section>
      <aside className="workspace-panel copilot-context">
        <div className="workspace-panel-heading"><h2>Investigation context</h2><ShieldCheck size={17} /></div>
        <label className="workspace-form">Saved investigation<select className="soc-input" value={scan} disabled={busy || loadingEvidence} onChange={event => { setScan(event.target.value); setMessages([]); setError(null); }}>
          <option value="">{loadingEvidence ? 'Loading investigations…' : 'General question'}</option>{data?.map(item => <option value={item.id} key={item.id}>{(item.url || item.fileName || item.kind).slice(0, 85)}</option>)}
        </select></label>
        {evidenceError && <ErrorNotice error={evidenceError} onRetry={refresh} />}
        {selected && <><dl className="workspace-detail-grid"><div><dt>Classification</dt><dd>{selected.status === 'hash_only' ? 'Hash only' : selected.classification || 'Unavailable'}</dd></div>
          <div><dt>Analysis status</dt><dd>{selected.status}</dd></div></dl>
          <Link className="workspace-inline-link" to={'/scan-history?scan=' + selected.id}>Open evidence record</Link></>}
        <p className="workspace-copilot-evidence">The selected investigation context is sent to the configured assistant. Dialogue stays in this tab.</p>
      </aside>
    </div>
  </>;
}
