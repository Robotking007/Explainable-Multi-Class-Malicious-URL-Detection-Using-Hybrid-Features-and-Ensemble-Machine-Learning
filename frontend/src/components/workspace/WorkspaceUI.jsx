import { useEffect, useRef } from 'react';
import { ArrowUpRight, ChevronLeft, ChevronRight, LoaderCircle, ShieldCheck, X } from 'lucide-react';
import { Link } from 'react-router-dom';

export function Brand({ to = '/' }) {
  return <Link className="workspace-brand" to={to} aria-label="CyberXAI home">
    <span className="workspace-brand-icon"><ShieldCheck size={19} strokeWidth={1.8} /></span>
    <span>Cyber<span className="brand-accent">XAI</span></span>
  </Link>;
}

export function WorkspaceHeading({ label, title, description, actions }) {
  return <header className="workspace-heading">
    <div>{label && <p className="workspace-kicker">{label}</p>}<h1>{title}</h1>{description && <p>{description}</p>}</div>
    {actions && <div className="workspace-heading-actions">{actions}</div>}
  </header>;
}

export function EmptyPanel({ icon: Icon, title, text, to, action }) {
  return <div className="workspace-empty">
    {Icon && <span><Icon size={20} /></span>}<h3>{title}</h3><p>{text}</p>
    {to && <Link to={to} className="soc-btn-primary">{action}<ArrowUpRight size={15} /></Link>}
  </div>;
}

export function ErrorNotice({ error, onRetry }) {
  return error ? <div role="alert" className="workspace-error">{error.message || error}
    {onRetry && <button type="button" className="workspace-inline-link" onClick={onRetry}>Retry</button>}
  </div> : null;
}

export function Busy({ text = 'Loading workspace' }) {
  return <div className="workspace-busy" role="status"><LoaderCircle size={17} className="animate-spin" />{text}</div>;
}

export function WorkspaceNotice({ message, onDismiss }) {
  useEffect(() => {
    if (!message) return undefined;
    const timer = window.setTimeout(onDismiss, 5500);
    return () => window.clearTimeout(timer);
  }, [message, onDismiss]);

  if (!message) return null;
  return <div className="workspace-notice" role="status"><span>{message}</span>
    <button type="button" className="workspace-icon-button" aria-label="Dismiss notification" onClick={onDismiss}><X size={15} /></button>
  </div>;
}

export function Dialog({ title, onClose, children, wide = false }) {
  const ref = useRef(null);
  useEffect(() => {
    const dialog = ref.current;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return <dialog ref={ref} className={wide ? 'workspace-dialog wide' : 'workspace-dialog'}
    aria-label={title} onCancel={event => { event.preventDefault(); onClose(); }}>
    <div className="workspace-dialog-header"><h2>{title}</h2><button type="button" className="workspace-icon-button" onClick={onClose} aria-label="Close"><X size={18} /></button></div>
    {children}
  </dialog>;
}

export function Pagination({ page, size, total, onChange }) {
  if (total <= size) return null;
  return <div className="workspace-pagination">
    <span>{(page - 1) * size + 1}–{Math.min(page * size, total)} of {total.toLocaleString()}</span>
    <button className="workspace-icon-button" disabled={page <= 1} onClick={() => onChange(page - 1)} aria-label="Previous page"><ChevronLeft size={17} /></button>
    <button className="workspace-icon-button" disabled={page * size >= total} onClick={() => onChange(page + 1)} aria-label="Next page"><ChevronRight size={17} /></button>
  </div>;
}

export function DateInputs({ start, end, onChange }) {
  return <div className="workspace-dates">
    <label>From<input className="soc-input" type="date" value={start} max={end || undefined} onChange={event => onChange('start', event.target.value)} /></label>
    <label>To<input className="soc-input" type="date" value={end} min={start || undefined} onChange={event => onChange('end', event.target.value)} /></label>
  </div>;
}

export function displayTime(value) {
  return value ? new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—';
}
