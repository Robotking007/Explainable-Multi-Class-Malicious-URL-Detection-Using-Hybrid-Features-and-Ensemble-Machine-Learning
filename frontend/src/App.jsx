import { lazy, Suspense } from 'react';
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { BackendProvider } from './context/BackendContext';
import { ScanProvider } from './context/ScanContext';
import WorkspaceShell from './components/workspace/WorkspaceShell';
import { Busy } from './components/workspace/WorkspaceUI';
import './workspace.css';

const CommandCenter = lazy(() => import('./pages/CommandCenter'));
const ThreatAnalyzer = lazy(() => import('./pages/ThreatAnalyzer'));
const URLIntelligence = lazy(() => import('./pages/URLIntelligence'));
const URLModelWorkspace = lazy(() => import('./pages/URLModelWorkspace'));
const ThreatClass = lazy(() => import('./pages/ThreatClass'));
const ForensicsWorkspace = lazy(() => import('./pages/ForensicsWorkspace'));
const FalconWorkspace = lazy(() => import('./pages/FalconWorkspace'));
const ReportDocument = lazy(() => import('./pages/ReportDocument'));
const InfrastructureGraph = lazy(() => import('./pages/InfrastructureGraph'));
const DynamicAnalysis = lazy(() => import('./pages/DynamicAnalysis'));
const ExplainableAI = lazy(() => import('./pages/ExplainableAI'));
const SecurityAssistant = lazy(() => import('./pages/SecurityAssistant'));
const Settings = lazy(() => import('./pages/Settings'));
const NotFound = lazy(() => import('./pages/NotFound'));

const Policy = lazy(() => import('./pages/PublicWorkspace').then(module => ({ default: module.Policy })));
const History = lazy(() => import('./pages/InvestigationRecords').then(module => ({ default: module.HistoryPage })));
const Reports = lazy(() => import('./pages/InvestigationRecords').then(module => ({ default: module.ReportsPage })));
const Activity = lazy(() => import('./pages/InvestigationRecords').then(module => ({ default: module.ActivityPage })));
const Profile = lazy(() => import('./pages/WorkspaceAccount').then(module => ({ default: module.ProfilePage })));
const Preferences = lazy(() => import('./pages/WorkspaceAccount').then(module => ({ default: module.PreferencesPage })));
const Models = lazy(() => import('./pages/ResearchWorkspace').then(module => ({ default: module.ModelResearch })));
const Datasets = lazy(() => import('./pages/ResearchWorkspace').then(module => ({ default: module.DatasetResearch })));
const Architecture = lazy(() => import('./pages/ResearchWorkspace').then(module => ({ default: module.ArchitectureResearch })));

const formerAccountRoutes = [
  '/sign-in', '/sign-up', '/forgot-password', '/reset-password', '/verify-email', '/resend-verification', '/session-expired',
];

function Workspace() {
  const { status, load } = useAuth();
  if (status === 'checking') return <main className="workspace-loading"><Busy text="Opening workspace" /></main>;
  if (status !== 'ready') return <main className="public-message"><div className="soc-card">
    <h1>Workspace unavailable</h1>
    <p>{status === 'restricted' ? 'This instance requires API access. Open the local workspace from a loopback address.' : 'Check that the CyberXAI API is running.'}</p>
    <button className="soc-btn-primary" onClick={load}>Retry connection</button>
  </div></main>;
  return <BackendProvider><ScanProvider><Outlet /></ScanProvider></BackendProvider>;
}

function LegacyMalwareRoute() {
  const { search } = useLocation();
  return <Navigate to={'/malware/memory' + search} replace />;
}

export default function App() {
  return <BrowserRouter><AuthProvider><Suspense fallback={<main className="workspace-loading"><Busy /></main>}>
    <Routes>
      <Route path="/" element={<Navigate to="/workspace" replace />} />
      {formerAccountRoutes.map(url => <Route path={url} key={url} element={<Navigate to="/workspace" replace />} />)}
      <Route path="/terms" element={<Policy type="terms" />} />
      <Route path="/privacy" element={<Policy type="privacy" />} />
      <Route element={<Workspace />}>
        <Route element={<WorkspaceShell />}>
          <Route path="/workspace" element={<CommandCenter />} />
          <Route path="/threat-analyzer" element={<ThreatAnalyzer />} />
          <Route path="/url-intelligence" element={<URLIntelligence />} />
          <Route path="/url-models/:model" element={<URLModelWorkspace />} />
          <Route path="/threats/:category" element={<ThreatClass />} />
          <Route path="/malware-analysis" element={<LegacyMalwareRoute />} />
          <Route path="/malware/falcon" element={<FalconWorkspace />} />
          <Route path="/malware/:module" element={<ForensicsWorkspace />} />
          <Route path="/infrastructure-graph" element={<InfrastructureGraph />} />
          <Route path="/dynamic-analysis" element={<DynamicAnalysis />} />
          <Route path="/explainable-ai" element={<ExplainableAI />} />
          <Route path="/scan-history" element={<History />} />
          <Route path="/security-assistant" element={<SecurityAssistant />} />
          <Route path="/activity" element={<Activity />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/reports/:id" element={<ReportDocument />} />
          <Route path="/profile" element={<Profile />} />
          <Route path="/profile/security" element={<Navigate to="/profile/preferences" replace />} />
          <Route path="/profile/preferences" element={<Preferences />} />
          <Route path="/research/models" element={<Models />} />
          <Route path="/research/datasets" element={<Datasets />} />
          <Route path="/research/architecture" element={<Architecture />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Route>
    </Routes>
  </Suspense></AuthProvider></BrowserRouter>;
}
