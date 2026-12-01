import { useId, useState } from 'react';

const NODES = [
  [105, 131, 'URL classification'], [229, 83, 'Host intelligence'], [419, 112, 'Infrastructure graph'],
  [489, 215, 'Dynamic inspection'], [388, 306, 'Explainable AI'], [174, 298, 'Malware evidence'],
  [80, 234, 'Scan history'],
];

export default function NetworkArt({ interactive = true }) {
  const id = useId();
  const [selection, setSelection] = useState(null);
  return <div className="network-art">
    <svg viewBox="0 0 560 380" role={interactive ? undefined : 'img'} aria-label="CyberXAI investigation model">
      <defs>
        <pattern id={id + 'grid'} width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#627fbd" opacity=".24" /></pattern>
        <radialGradient id={id + 'light'}><stop stopColor="#4e84ff" stopOpacity=".32" /><stop offset="1" stopColor="#1c2b69" stopOpacity="0" /></radialGradient>
        <linearGradient id={id + 'shield'} x2="1" y2="1"><stop stopColor="#253f83" /><stop offset="1" stopColor="#0e1a36" /></linearGradient>
      </defs>
      <rect width="560" height="380" fill={'url(#' + id + 'grid)'} />
      <circle className="network-light" cx="280" cy="192" r="172" fill={'url(#' + id + 'light)'} />
      {[74, 119, 168].map(radius => <circle key={radius} cx="280" cy="192" r={radius} fill="none" stroke="#7292da" opacity=".18" strokeDasharray={radius === 119 ? '2 5' : undefined} />)}
      <g strokeWidth="1.3" fill="none">
        {NODES.map(([x, y, label], index) => {
          const path = `M280 192 L${x < 280 ? x + 42 : x - 42} ${y} L${x} ${y}`;
          return <g key={label} className="network-connection">
            <path className={selection === index ? 'network-line active' : 'network-line'} d={path} />
            {selection === index && <path className="network-trace" d={path} pathLength="1" />}
          </g>;
        })}
      </g>
      <path className="network-shield" d="M280 140 326 159V191C326 217 305 236 280 247 255 236 234 217 234 191V159Z" fill={'url(#' + id + 'shield)'} stroke="#84a8ff" strokeWidth="1.5" />
      <path className="network-check" d="M259 192l14 14 29-30" fill="none" stroke="#a9c6ff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      {NODES.map(([x, y, label], index) => <g key={label} className={'network-node' + (selection === index ? ' selected' : '')}
        {...(interactive ? { role: 'button', tabIndex: 0, 'aria-label': label, 'aria-pressed': selection === index, onClick: () => setSelection(index),
          onKeyDown: event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelection(index); } } } : {})}>
        <circle cx={x} cy={y} r="17" />
        {selection === index && <circle className="network-node-ring" cx={x} cy={y} r="18" aria-hidden="true" />}<circle cx={x} cy={y} r="4" className="network-dot" /><title>{label}</title>
      </g>)}
    </svg>
    {interactive && <p className="network-caption" aria-live="polite"><span key={selection}>{selection === null ? 'Select a node to explore the workspace' : NODES[selection][2]}</span></p>}
  </div>;
}
