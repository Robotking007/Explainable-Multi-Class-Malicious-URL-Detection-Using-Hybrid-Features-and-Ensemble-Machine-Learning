import { Suspense, lazy, useEffect, useRef, useState } from 'react';
import {
  Activity, ArrowRight, Bell, Binary, BrainCircuit, Bug, ChartNoAxesCombined, ChevronRight, ChevronsLeft, Cpu, Database,
  FileWarning, Fish, Layers3,
  FileChartColumn, FileScan, Fingerprint, GitFork, Globe2, History, LayoutDashboard, LogOut, Menu,
  Network, ScanLine, Search, Settings, ShieldCheck, Sparkles, UserRound, X,
} from 'lucide-react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { useBackend } from '../../context/BackendContext';
import { Brand, Busy, Dialog, ErrorNotice } from './WorkspaceUI';

const NotificationsDrawer = lazy(() => import('../layout/NotificationsDrawer'));
const FloatingChatWidget = lazy(() => import('../chatbot/FloatingChatWidget'));

const routeInputs = {
  '/threat-analyzer': ['url', 'query'],
  '/url-intelligence': ['url', 'scan'],
  '/infrastructure-graph': ['url', 'scan'],
  '/dynamic-analysis': ['url', 'query', 'scan'],
  '/explainable-ai': ['url', 'scan'],
  '/security-assistant': ['scan'],
  '/research/models': ['model'],
  '/malware/falcon': ['hash', 'scan'],
};

const groups = [
  ['Overview', [['/workspace', 'Command Center', LayoutDashboard]]],
  ['URL intelligence', [
    ['/threat-analyzer', 'Threat Analyzer', ScanLine], ['/url-models/hybrid-urlnet', 'HybridURLNet', Layers3],
    ['/url-models/url-infra-gnn', 'URLInfraGNN', Network], ['/url-models/voting-ensemble', 'Voting Ensemble', ChartNoAxesCombined],
  ]],
  ['Threat classifications', [
    ['/threats/benign', 'Benign', ShieldCheck], ['/threats/phishing', 'Phishing', Fish],
    ['/threats/malware', 'Malware URLs', Bug], ['/threats/defacement', 'Defacement', FileWarning],
  ]],
  ['Malware forensics', [
    ['/malware/memory', 'Memory Forensics', Cpu], ['/malware/static-pe', 'Static PE Analysis', Fingerprint],
    ['/malware/api-sequence', 'API Sequence Analysis', Binary], ['/malware/falcon', 'Falcon Sandbox', ShieldCheck],
  ]],
  ['Investigation', [
    ['/dynamic-analysis', 'Dynamic Analysis', FileScan], ['/infrastructure-graph', 'Infrastructure Graph', Network],
    ['/url-intelligence', 'Host Intelligence', Globe2],
  ]],
  ['AI intelligence', [
    ['/explainable-ai', 'Explainable AI', BrainCircuit], ['/security-assistant', 'SOC Analyst Copilot', Sparkles],
  ]],
  ['Research', [
    ['/research/models', 'Model Performance', ChartNoAxesCombined], ['/research/datasets', 'Dataset Intelligence', Database],
    ['/research/architecture', 'System Architecture', GitFork],
  ]],
  ['Activity & reports', [
    ['/scan-history', 'Scan History', History], ['/activity', 'Activity Timeline', Activity], ['/reports', 'Reports Center', FileChartColumn],
  ]],
  ['Account', [
    ['/profile', 'My Profile', UserRound], ['/profile/security', 'Security', ShieldCheck], ['/profile/preferences', 'Preferences', Settings],
  ]],
];

export default function WorkspaceShell() {
  const [collapsed, setCollapsed] = useState(false);
  const [groupState, setGroupState] = useState({});
  const [mobile, setMobile] = useState(false);
  const mobileToggle = useRef(null);
  const mobileClose = useRef(null);
  const [palette, setPalette] = useState(false);
  const [notifications, setNotifications] = useState(false);
  const [query, setQuery] = useState('');
  const [error, setError] = useState(null);
  const { user, signOut } = useAuth();
  const { status, latency, backendMeta } = useBackend();
  const location = useLocation();
  const navigate = useNavigate();
  const routeParams = new URLSearchParams(location.search);
  const inputs = routeInputs[location.pathname] || (location.pathname.startsWith('/url-models/') ? routeInputs['/threat-analyzer'] : []);
  const routeKey = JSON.stringify([location.pathname, ...inputs.map(input => routeParams.get(input))]);
  const matchingPath = location.pathname.startsWith('/reports/') ? '/reports' : location.pathname === '/settings' ? '/profile/preferences' : location.pathname;
  const current = groups.find(([, links]) => links.some(([path]) => path === matchingPath));
  const currentTitle = location.pathname.startsWith('/reports/') ? 'Report Preview' : location.pathname === '/settings' ? 'System Settings' :
    current?.[1].find(([path]) => path === matchingPath)?.[1] || 'Workspace';
  const modelCount = Object.values(backendMeta?.models_present || {}).filter(Boolean).length;
  const initials = user.name.trim().split(/\s+/).slice(0, 2).map(word => word[0]?.toUpperCase()).join('');

  useEffect(() => {
    const onKey = event => {
      if (event.key === 'Escape') setMobile(false);
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPalette(open => !open);
        setQuery('');
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [location.pathname]);

  useEffect(() => {
    if (!mobile) return undefined;
    const desktop = window.matchMedia('(min-width: 781px)');
    const closeOnDesktop = event => { if (event.matches) setMobile(false); };
    desktop.addEventListener('change', closeOnDesktop);
    const trigger = mobileToggle.current;
    const deadline = performance.now() + 400;
    let focusFrame;
    function focusDrawer() {
      const button = mobileClose.current;
      if (!button) return;
      if (button.checkVisibility({ visibilityProperty: true })) {
        button.focus({ preventScroll: true });
        if (document.activeElement === button) return;
      }
      if (performance.now() < deadline) focusFrame = window.requestAnimationFrame(focusDrawer);
    }
    focusFrame = window.requestAnimationFrame(focusDrawer);
    return () => {
      window.cancelAnimationFrame(focusFrame);
      desktop.removeEventListener('change', closeOnDesktop);
      if (!desktop.matches) trigger?.focus();
    };
  }, [mobile]);

  async function logout() {
    try { await signOut(); navigate('/sign-in', { replace: true }); }
    catch (failure) { setError(failure); }
  }

  function jump(path) {
    setPalette(false);
    setMobile(false);
    setQuery('');
    navigate(path);
  }

  const matches = groups.flatMap(([, links]) => links)
    .filter(([, title]) => title.toLowerCase().includes(query.trim().toLowerCase()));

  return <div className={'workspace-shell' + (collapsed ? ' nav-collapsed' : '')} data-theme={user.preferences?.theme || 'dark'}>
    <a href="#workspace-main" className="skip-link">Skip to content</a>
    {mobile && <button className="workspace-overlay" aria-hidden="true" tabIndex={-1} onClick={() => setMobile(false)} />}
    <aside id="workspace-sidebar" className={'workspace-sidebar' + (mobile ? ' mobile-open' : '')}>
      <div className="workspace-sidebar-brand"><Brand to="/workspace" />
        <button className="workspace-icon-button desktop-collapse" onClick={() => setCollapsed(!collapsed)} aria-expanded={!collapsed} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}><ChevronsLeft size={18} /></button>
        <button className="workspace-icon-button mobile-close" ref={mobileClose} onClick={() => setMobile(false)} aria-label="Close navigation"><X size={18} /></button>
      </div>
      <nav className="workspace-nav" aria-label="Workspace">
        {groups.map(([label, links], index) => {
          const active = current?.[0] === label;
          const open = groupState[location.pathname]?.[label] ?? active;
          const GroupIcon = links[0][2];
          return <div key={label} className={'workspace-nav-group' + (active ? ' active-group' : '')}>
            <button type="button" className="workspace-group-toggle" title={label} aria-expanded={open && (!collapsed || mobile)}
              aria-controls={'workspace-group-' + index} onClick={() => {
                if (collapsed && !mobile) setCollapsed(false);
                setGroupState(old => ({ [location.pathname]: { ...old[location.pathname], [label]: collapsed && !mobile ? true : !open } }));
              }}><GroupIcon size={16} className="workspace-group-icon" /><span>{label}</span><ChevronRight size={13} className={open ? 'expanded' : ''} /></button>
            <div id={'workspace-group-' + index} hidden={!open || (collapsed && !mobile)}>
              {links.map(([path, title, Icon]) => <NavLink key={path} to={path} end title={title}
                className={({ isActive }) => isActive || path === matchingPath ? 'active' : undefined}
                onClick={() => setMobile(false)}><Icon size={16} strokeWidth={1.7} /><span>{title}</span></NavLink>)}
            </div>
          </div>;
        })}
      </nav>
      <div className="workspace-account">
        <Link to="/profile" title={user.name}><span className="workspace-avatar">{initials}</span>
          <span className="workspace-account-copy"><strong>{user.name}</strong><small>{user.role === 'admin' ? 'Administrator' : 'Analyst'}</small></span></Link>
        <button className="workspace-icon-button" onClick={logout} aria-label="Sign out"><LogOut size={17} /></button>
      </div>
    </aside>
    <div className="workspace-body" inert={mobile || undefined}>
      <header className="workspace-topbar">
        <button className="workspace-icon-button mobile-menu" ref={mobileToggle} onClick={() => setMobile(true)} aria-controls="workspace-sidebar" aria-expanded={mobile} aria-label="Open navigation"><Menu size={20} /></button>
        <div className="workspace-breadcrumb"><span>{current?.[0] || 'Workspace'}</span><ChevronRight size={13} /><strong>{currentTitle}</strong></div>
        <div className="workspace-top-actions">
          <span className={'workspace-health ' + status} title={latency == null ? undefined : latency + ' ms'}><i />{status === 'online' ? 'API online' : status === 'checking' ? 'Checking API' : 'API unavailable'}</span>
          <span className="workspace-model-badge">{status === 'online' ? modelCount + ' checkpoints' : 'Models unavailable'}</span>
          <button className="workspace-search" onClick={() => { setQuery(''); setPalette(true); }} aria-label="Open command palette"><Search size={16} /><span>Search workspace</span><kbd>Ctrl K</kbd></button>
          <button className="workspace-icon-button" onClick={() => setNotifications(true)} aria-label="View recent activity"><Bell size={17} /></button>
          <Suspense fallback={null}>
            {location.pathname !== '/security-assistant' && !location.pathname.startsWith('/reports/') && <FloatingChatWidget />}
          </Suspense>
        </div>
      </header>
      <main tabIndex={-1} id="workspace-main" className="workspace-content">
        <ErrorNotice error={error} />
        <div key={routeKey} className="workspace-route">
          <Suspense fallback={<Busy />}><Outlet /></Suspense>
        </div>
      </main>
    </div>
    <Suspense fallback={null}>
      {notifications && <NotificationsDrawer onClose={() => setNotifications(false)} />}
    </Suspense>
    {palette && <Dialog title="Search workspace" onClose={() => setPalette(false)}>
      <input className="soc-input workspace-command-input" autoFocus value={query} onChange={event => setQuery(event.target.value)}
        placeholder="Search pages or investigations" aria-label="Search workspace" onKeyDown={event => {
          if (event.key === 'Enter' && query.trim()) jump('/scan-history?q=' + encodeURIComponent(query.trim()));
        }} />
      <div className="workspace-commands">
        {query.trim() && <button onClick={() => jump('/scan-history?q=' + encodeURIComponent(query.trim()))}><Search size={16} />Search investigation history<ArrowRight size={15} /></button>}
        {matches.map(([path, title, Icon]) => <button key={path} onClick={() => jump(path)}><Icon size={16} />{title}<ArrowRight size={15} /></button>)}
      </div>
    </Dialog>}
  </div>;
}
