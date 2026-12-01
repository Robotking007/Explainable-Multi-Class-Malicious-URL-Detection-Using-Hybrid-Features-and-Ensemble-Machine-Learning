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

const Landing = lazy(() => import('./pages/PublicWorkspace').then(module => ({ default: module.Landing })));
const AuthPage = lazy(() => import('./pages/PublicWorkspace').then(module => ({ default: module.AuthPage })));
const AccessPage = lazy(() => import('./pages/PublicWorkspace').then(module => ({ default: module.AccessPage })));
const Policy = lazy(() => import('./pages/PublicWorkspace').then(module => ({ default: module.Policy })));
const History = lazy(() => import('./pages/InvestigationRecords').then(module => ({ default: module.HistoryPage })));
const Reports = lazy(() => import('./pages/InvestigationRecords').then(module => ({ default: module.ReportsPage })));
const Activity = lazy(() => import('./pages/InvestigationRecords').then(module => ({ default: module.ActivityPage })));
const Profile = lazy(() => import('./pages/WorkspaceAccount').then(module => ({ default: module.ProfilePage })));
const Security = lazy(() => import('./pages/WorkspaceAccount').then(module => ({ default: module.SecurityPage })));
const Preferences = lazy(() => import('./pages/WorkspaceAccount').then(module => ({ default: module.PreferencesPage })));
const Models = lazy(() => import('./pages/ResearchWorkspace').then(module => ({ default: module.ModelResearch })));
const Datasets = lazy(() => import('./pages/ResearchWorkspace').then(module => ({ default: module.DatasetResearch })));
const Architecture = lazy(() => import('./pages/ResearchWorkspace').then(module => ({ default: module.ArchitectureResearch })));

const authRoutes = [
  ['/sign-in', 'login'], ['/sign-up', 'register'], ['/forgot-password', 'forgot'], ['/reset-password', 'reset'],
  ['/verify-email', 'verify'], ['/resend-verification', 'resend'],
];

function ProtectedWorkspace() {
  const { status } = useAuth();
  const location = useLocation();
  const state = { from: location.pathname + location.search };
  if (status === 'checking') return <main className="workspace-loading"><Busy text="Checking your session" /></main>;
  if (status === 'offline') return <AccessPage kind="offline" />;
  if (status === 'expired') return <Navigate to="/session-expired" replace state={state} />;
  if (status !== 'authenticated') return <Navigate to="/sign-in" replace state={state} />;
  return <BackendProvider><ScanProvider><Outlet /></ScanProvider></BackendProvider>;
}

function LegacyMalwareRoute() {
  const { search } = useLocation();
  return <Navigate to={'/malware/memory' + search} replace />;
}

function UnavailableRoute() {
  const { status } = useAuth();
  return status === 'authenticated' ? <Navigate to="/workspace" replace /> : <AccessPage kind="offline" />;
}

export default function App() {
  return <BrowserRouter><AuthProvider><Suspense fallback={<main className="workspace-loading"><Busy /></main>}>
    <Routes>
      <Route path="/" element={<Landing />} />
      {authRoutes.map(([url, mode]) => <Route path={url} key={url} element={<AuthPage key={mode} mode={mode} />} />)}
      <Route path="/session-expired" element={<AccessPage kind="expired" />} />
      <Route path="/unauthorized" element={<AccessPage kind="unauthorized" />} />
      <Route path="/service-unavailable" element={<UnavailableRoute />} />
      <Route path="/terms" element={<Policy type="terms" />} />
      <Route path="/privacy" element={<Policy type="privacy" />} />
      <Route element={<ProtectedWorkspace />}>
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
          <Route path="/profile/security" element={<Security />} />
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
