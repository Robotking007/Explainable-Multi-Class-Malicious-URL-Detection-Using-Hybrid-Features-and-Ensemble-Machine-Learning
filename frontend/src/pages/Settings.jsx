import React, { useState, useEffect, useMemo } from 'react';
import {
  Server,
  RefreshCw,
  Shield,
  CheckCircle2,
  AlertCircle,
  Database,
  Terminal,
  ExternalLink,
  CloudDownload,
  Search,
  Flame,
  Radio
} from 'lucide-react';
import { useBackend } from '../context/BackendContext';
import { useAuth } from '../context/AuthContext';
import {
  getHfModelStatus,
  loadAllModelsFromHf,
  loadSpecificModelFromHf,
  reloadModelMemoryCache,
} from '../services/modelService';
import hybridAnalysisService from '../services/hybridAnalysisService';
import { WorkspaceHeading } from '../components/workspace/WorkspaceUI';

export const Settings = () => {
  const {
    status,
    isOnline,
    latency,
    lastChecked,
    backendMeta,
    apiUrl,
    refreshStatus
  } = useBackend();

  const { user } = useAuth();
  const canManage = user.role === 'admin';

  // Hugging Face Hub State
  const [hfData, setHfData] = useState(null);
  const [hfLoading, setHfLoading] = useState(true);
  const [hfError, setHfError] = useState(null);
  const [isSyncingAll, setIsSyncingAll] = useState(false);
  const [isWarmingCache, setIsWarmingCache] = useState(false);
  const [syncingSingle, setSyncingSingle] = useState({});
  const [syncFeedback, setSyncFeedback] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [haInfo, setHaInfo] = useState(null);

  // Fetch HF Model Status
  const fetchHfStatus = async () => {
    setHfLoading(true);
    setHfError(null);
    try {
      const data = await getHfModelStatus();
      setHfData(data);
    } catch (err) {
      console.error('Failed to query HF model status:', err);
      setHfError(err.message || 'Unable to retrieve Hugging Face model status.');
    } finally {
      setHfLoading(false);
    }
  };

  const fetchHaStatus = async () => {
    try {
      const data = await hybridAnalysisService.getStatus();
      setHaInfo(data);
    } catch (err) {
      console.error('Failed to query Hybrid Analysis status:', err);
    }
  };

  useEffect(() => {
    if (isOnline) {
      fetchHfStatus();
      fetchHaStatus();
    }
  }, [isOnline]);

  // One-Click Pull & Load All Models
  const handleSyncAll = async (forceDownload = false) => {
    if (!canManage) return;
    setIsSyncingAll(true);
    setSyncFeedback(null);
    try {
      const res = await loadAllModelsFromHf(forceDownload);
      setSyncFeedback({
        type: 'success',
        title: 'Hugging Face Synchronization Successful',
        message: res.message || `Successfully synced models from ${res.repo_id}`,
        details: res,
      });
      await fetchHfStatus();
    } catch (err) {
      setSyncFeedback({
        type: 'error',
        title: 'Hugging Face Pull Failed',
        message: err.message || 'Could not complete Hugging Face model pull.',
      });
    } finally {
      setIsSyncingAll(false);
    }
  };

  // Pull Single Model Checkpoint
  const handleSyncSingle = async (filename, forceDownload = false) => {
    if (!canManage) return;
    setSyncingSingle((prev) => ({ ...prev, [filename]: true }));
    try {
      const res = await loadSpecificModelFromHf(filename, forceDownload);
      setSyncFeedback({
        type: 'success',
        title: `Model Checkpoint Loaded: ${filename}`,
        message: res.message || `Successfully downloaded ${filename} from Hugging Face Hub.`,
        details: res,
      });
      await fetchHfStatus();
    } catch (err) {
      setSyncFeedback({
        type: 'error',
        title: `Failed to Load ${filename}`,
        message: err.message || `Failed to download ${filename} from Hugging Face.`,
      });
    } finally {
      setSyncingSingle((prev) => ({ ...prev, [filename]: false }));
    }
  };

  // Warm In-Memory RAM Cache
  const handleWarmCache = async () => {
    if (!canManage) return;
    setIsWarmingCache(true);
    try {
      const res = await reloadModelMemoryCache();
      setSyncFeedback({
        type: 'success',
        title: 'In-Memory Pipeline Cache Reloaded',
        message: res.message,
        details: res,
      });
      await fetchHfStatus();
    } catch (err) {
      setSyncFeedback({
        type: 'error',
        title: 'Cache Reload Failed',
        message: err.message || 'Failed to warm RAM caches.',
      });
    } finally {
      setIsWarmingCache(false);
    }
  };

  // Filtered Models
  const filteredModels = useMemo(() => {
    if (!hfData?.models) return [];
    return hfData.models.filter((m) => {
      const matchesCategory =
        selectedCategory === 'ALL' || m.category.toLowerCase().includes(selectedCategory.toLowerCase());
      const q = searchQuery.toLowerCase().trim();
      const matchesSearch =
        !q ||
        m.name.toLowerCase().includes(q) ||
        m.filename.toLowerCase().includes(q) ||
        m.category.toLowerCase().includes(q) ||
        m.engine.toLowerCase().includes(q) ||
        m.description.toLowerCase().includes(q);
      return matchesCategory && matchesSearch;
    });
  }, [hfData, selectedCategory, searchQuery]);

  const categories = useMemo(() => {
    if (!hfData?.categories) return ['ALL'];
    return ['ALL', ...hfData.categories];
  }, [hfData]);

  const getEngineBadgeColor = (engine) => {
    if (engine.includes('PyTorch') || engine.includes('PyG')) return 'border-orange-500/40 bg-orange-500/10 text-orange-400';
    if (engine.includes('Scikit-Learn') || engine.includes('Random Forest')) return 'border-cyan-500/40 bg-cyan-500/10 text-cyan-400';
    if (engine.includes('XGBoost')) return 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400';
    if (engine.includes('SHAP')) return 'border-violet-500/40 bg-violet-500/10 text-violet-400';
    return 'border-slate-700 bg-slate-800 text-slate-300';
  };

  return (
    <div className="space-y-6">
      <WorkspaceHeading label="Account" title="System Settings"
        description="Review API health and manage Hugging Face model checkpoints and runtime caches."
        actions={<>
          <button onClick={fetchHfStatus} disabled={hfLoading} className="soc-btn-secondary">
            <RefreshCw size={15} className={hfLoading ? 'animate-spin' : ''} />Refresh model status
          </button>
          <button onClick={refreshStatus} className="soc-btn-secondary">
            <Radio size={15} />{status === 'checking' ? 'Checking API…' : 'Check API'}
          </button>
        </>} />

      {/* Sync Feedback Alert */}
      {!canManage && <p className="workspace-muted">Model downloads and cache controls require an administrator.</p>}
      {hfError && <div role="alert" className="workspace-error">{hfError}</div>}
      {syncFeedback && (
        <div
          className={`p-4 rounded-xl border font-mono text-xs flex items-start gap-3 transition-all ${
            syncFeedback.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/40 border-rose-500/40 text-rose-300'
          }`}
        >
          {syncFeedback.type === 'success' ? (
            <CheckCircle2 className="w-5 h-5 flex-shrink-0 text-emerald-400 mt-0.5" />
          ) : (
            <AlertCircle className="w-5 h-5 flex-shrink-0 text-rose-400 mt-0.5" />
          )}
          <div className="flex-1 space-y-1">
            <p className="font-bold">{syncFeedback.title}</p>
            <p className="text-[11px] text-slate-300 font-sans">{syncFeedback.message}</p>
            {syncFeedback.details?.warmed_in_memory && (
              <div className="pt-2 flex flex-wrap gap-1.5">
                {syncFeedback.details.warmed_in_memory.map((pipe, idx) => (
                  <span
                    key={idx}
                    className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 text-[10px]"
                  >
                    Active: {pipe}
                  </span>
                ))}
              </div>
            )}
          </div>
          <button
            onClick={() => setSyncFeedback(null)}
            className="text-slate-400 hover:text-slate-100 text-xs px-2 py-1"
          >
            ✕
          </button>
        </div>
      )}

      <section className="soc-card workspace-panel settings-registry space-y-5">
        <div className="settings-registry-header">
          <div>
            <h2>Hugging Face model registry</h2>
            <p className="workspace-muted">Remote checkpoints and local cache status.</p>
            <p className="technical settings-repo">{hfData?.repo_id || 'siddudavant/cyberxai-models'}</p>
          </div>

          {/* Quick CTA Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <a
              href={hfData?.repo_url || 'https://huggingface.co/siddudavant/cyberxai-models'}
              target="_blank"
              rel="noreferrer"
              className="soc-btn-secondary text-xs px-3 py-2 font-mono flex items-center gap-1.5"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              <span>View HF Repo</span>
            </a>

            <button
              onClick={handleWarmCache}
              disabled={!canManage || isWarmingCache || isSyncingAll}
              className="soc-btn-secondary text-xs px-3 py-2 font-mono flex items-center gap-1.5"
              title="Invalidate & warm RAM neural pipelines"
            >
              <Flame className={`w-3.5 h-3.5 ${isWarmingCache ? 'text-amber-400' : ''}`} />
              <span>{isWarmingCache ? 'Warming RAM...' : 'Warm RAM Cache'}</span>
            </button>

            <button
              onClick={() => handleSyncAll(false)}
              disabled={!canManage || isSyncingAll || !isOnline}
              className="soc-btn-primary"
            >
              <CloudDownload className={`w-4 h-4 ${isSyncingAll ? 'animate-spin' : ''}`} />
              <span>{isSyncingAll ? 'Syncing models…' : 'Sync and load models'}</span>
            </button>
          </div>
        </div>

        {/* Real-time KPI Stats Bar */}
        <div className="settings-metrics grid grid-cols-2 sm:grid-cols-4 text-xs">
          <div className="p-3 space-y-1">
            <span className="text-[10px] text-slate-400 block uppercase tracking-wider">Total Checkpoints</span>
            <div className="flex items-baseline gap-2">
              <span className="text-xl font-bold text-slate-100">
                {hfData?.total_remote_models ?? '—'}
              </span>
              <span className="text-[10px] text-cyan-400">Hub Artifacts</span>
            </div>
          </div>

          <div className="p-3 space-y-1">
            <span className="text-[10px] text-slate-400 block uppercase tracking-wider">Locally Cached</span>
            <div className="flex items-baseline gap-2">
              <span className="text-xl font-bold text-emerald-400">
                {hfData?.total_cached_locally ?? '—'} / {hfData?.total_remote_models ?? '—'}
              </span>
              <span className="text-[10px] text-emerald-500 font-bold">
                {hfData?.total_remote_models
                  ? `${Math.round((hfData.total_cached_locally / hfData.total_remote_models) * 100)}%`
                  : ''}
              </span>
            </div>
          </div>

          <div className="p-3 space-y-1">
            <span className="text-[10px] text-slate-400 block uppercase tracking-wider">Active in Memory (RAM)</span>
            <div className="flex items-baseline gap-2">
              <span className="text-xl font-bold text-cyan-400">
                {hfData?.total_in_memory ?? '—'}
              </span>
              <span className="flex items-center gap-1 text-[10px] text-cyan-300">
                Hot Loaded
              </span>
            </div>
          </div>

          <div className="p-3 space-y-1">
            <span className="text-[10px] text-slate-400 block uppercase tracking-wider">Storage Footprint</span>
            <div className="flex items-baseline gap-2">
              <span className="text-xl font-bold text-violet-400">
                {hfData?.total_storage_size ?? '—'}
              </span>
              <span className="text-[10px] text-slate-400">Local Disk</span>
            </div>
          </div>
        </div>

        {/* Filter & Search Bar */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 pt-2">
          {/* Category Tabs */}
          <div className="flex items-center gap-1 overflow-x-auto pb-1 sm:pb-0 font-mono text-[11px] scrollbar-thin">
            {categories.map((cat) => (
              <button
                key={cat}
                onClick={() => setSelectedCategory(cat)}
                className={`px-3 py-1.5 rounded-lg whitespace-nowrap transition-all ${
                  selectedCategory === cat
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold'
                    : 'bg-slate-900/80 text-slate-400 hover:text-slate-200 border border-slate-800/80'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>

          {/* Search Input */}
          <div className="relative w-full min-w-0 sm:w-56">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Search checkpoints"
              placeholder="Search checkpoints…"
              className="w-full bg-[#080d19] border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-400 font-mono"
            />
          </div>
        </div>

        {/* Models Table / List */}
        <div className="overflow-x-auto rounded-xl border border-slate-800/80 bg-[#080d19]/80 font-mono text-xs" tabIndex={0} role="region" aria-label="Model checkpoints">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-900/60 text-slate-400 text-[11px]">
                <th className="py-3 px-4 font-semibold">Model Checkpoint & Artifact</th>
                <th className="py-3 px-4 font-semibold">Architecture / Engine</th>
                <th className="py-3 px-4 font-semibold">Category</th>
                <th className="py-3 px-4 font-semibold">Size</th>
                <th className="py-3 px-4 font-semibold">Cache Status</th>
                <th className="py-3 px-4 font-semibold">RAM Cache</th>
                <th className="py-3 px-4 font-semibold text-right">Hub Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {filteredModels.length > 0 ? (
                filteredModels.map((m) => {
                  const isSyncingThis = syncingSingle[m.filename];
                  return (
                    <tr key={m.filename} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 px-4">
                        <div className="flex flex-col">
                          <span className="font-bold text-slate-100 flex items-center gap-1.5">
                            {m.name}
                          </span>
                          <span className="text-[10px] text-cyan-400/80 break-all">{m.filename}</span>
                          <span className="text-[10px] text-slate-500 font-sans mt-0.5 line-clamp-1">
                            {m.description}
                          </span>
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <span
                          className={`inline-block px-2 py-0.5 rounded text-[10px] border font-semibold ${getEngineBadgeColor(
                            m.engine
                          )}`}
                        >
                          {m.engine}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <span className="text-[11px] text-slate-400">{m.category}</span>
                      </td>
                      <td className="py-3 px-4">
                        <span className="text-slate-300 font-semibold">{m.size_human}</span>
                      </td>
                      <td className="py-3 px-4">
                        {m.cached_locally ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-[10px] font-bold">
                            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                            CACHED
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/10 text-amber-400 border border-amber-500/30 text-[10px] font-bold">
                            <CloudDownload className="w-3 h-3 text-amber-400" />
                            REMOTE
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        {m.in_memory ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 text-[10px] font-bold">

                            ACTIVE
                          </span>
                        ) : (
                          <span className="text-[10px] text-slate-500">STANDBY</span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            onClick={() => handleSyncSingle(m.filename, true)}
                            disabled={!canManage || isSyncingThis || isSyncingAll}
                            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 hover:border-cyan-400/50 text-[10px] font-mono flex items-center gap-1 transition-all"
                            title={`Re-pull ${m.filename} from Hugging Face`}
                          >
                            <CloudDownload className={`w-3 h-3 ${isSyncingThis ? 'animate-spin text-cyan-400' : ''}`} />
                            <span>{isSyncingThis ? 'Pulling...' : m.cached_locally ? 'Re-pull' : 'Pull'}</span>
                          </button>
                          <a
                            href={m.hf_url}
                            target="_blank"
                            rel="noreferrer"
                            className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-cyan-300 border border-slate-700 transition-colors"
                            title="Inspect artifact on Hugging Face"
                          >
                            <ExternalLink className="w-3 h-3" />
                          </a>
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan="7" className="py-8 text-center text-slate-500">
                    {hfLoading ? (
                      <div className="flex items-center justify-center gap-2">
                        <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
                        <span>Querying Hugging Face Model Hub...</span>
                      </div>
                    ) : (
                      <span>No model checkpoints found matching your criteria.</span>
                    )}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Grid: FastAPI Connection Setup & Live Health */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Backend API Configuration */}
        <div className="soc-card p-6 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold font-mono text-slate-100">FastAPI Server Endpoint</h3>
            </div>
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                isOnline
                  ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                  : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
              }`}
            >
              {isOnline ? 'CONNECTED' : 'OFFLINE'}
            </span>
          </div>

          <p className="workspace-muted">Configured API endpoint</p>
          <p className="technical break-all text-xs">{apiUrl}</p>

          {/* Connection Diagnostics */}
          <div className="pt-3 border-t border-slate-800 space-y-2 font-mono text-xs">
            <div className="flex justify-between p-2.5 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-400">Connection Status:</span>
              <span className={isOnline ? 'text-emerald-400 font-bold' : 'text-rose-400 font-bold'}>
                {status.toUpperCase()}
              </span>
            </div>
            <div className="flex justify-between p-2.5 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-400">Round-Trip Latency (RTT):</span>
              <span className="text-slate-200">{latency !== null ? `${latency} ms` : 'N/A'}</span>
            </div>
            <div className="flex justify-between p-2.5 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-400">Last Health Probe:</span>
              <span className="text-slate-200">
                {lastChecked ? lastChecked.toLocaleTimeString() : 'Never'}
              </span>
            </div>
          </div>
        </div>

        {/* Backend Spec / Health Payload */}
        <div className="soc-card p-6 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Database className="w-4 h-4 text-violet-400" />
              <h3 className="text-sm font-bold font-mono text-slate-100">Live API Health Contract</h3>
            </div>
            <span className="text-[11px] font-mono text-slate-400">REST Contract</span>
          </div>

          <div className="bg-[#080d19] border border-slate-800 rounded-xl p-4 font-mono text-xs text-slate-300 h-52 overflow-y-auto">
            {backendMeta ? (
              <pre className="text-[11px] text-cyan-300 whitespace-pre-wrap">
                {JSON.stringify(backendMeta, null, 2)}
              </pre>
            ) : (
              <div className="flex flex-col items-center justify-center h-full text-slate-500 text-center">
                <Terminal className="w-6 h-6 mb-2" />
                <p>Waiting for successful response from {apiUrl}...</p>
                <p className="text-[10px] text-slate-600 mt-1">Start backend with: uvicorn api.main:app --reload</p>
              </div>
            )}
          </div>

          <div className="text-[11px] text-slate-400 font-sans">
            Health checks verify root <code className="text-cyan-300">/health</code> or <code className="text-cyan-300">/api/health</code> endpoint responsiveness.
          </div>
        </div>
      </div>

      {/* External Threat Intelligence & AI APIs */}
      <div className="soc-card p-6 space-y-4 font-mono text-xs">
        <div className="flex items-center justify-between pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-violet-400" />
            <h3 className="text-sm font-bold text-slate-100">External Threat Intelligence & AI Services</h3>
          </div>
          <span className="text-[11px] text-slate-400">Authenticated APIs</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Hybrid Analysis Falcon Sandbox */}
          <div className="p-4 rounded-xl bg-[#080d19] border border-violet-500/30 space-y-3">
            <div className="flex items-center justify-between">
              <span className="font-bold text-violet-300">CrowdStrike Falcon Sandbox</span>
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${haInfo?.authenticated ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30' : 'bg-amber-500/10 text-amber-400 border border-amber-500/30'}`}>
                {haInfo?.authenticated ? 'CONNECTED (v2.38.0)' : 'STANDBY'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-sans leading-relaxed">
              Provides real-time dynamic detonation telemetry, multi-engine AV scan verdicts, and global malware threat feeds.
            </p>
            <div className="space-y-1.5 pt-2 border-t border-slate-800 text-[11px]">
              <div className="flex justify-between">
                <span className="text-slate-500">Account Owner:</span>
                <span className="text-slate-200">
                  {haInfo?.authenticated
                    ? `${haInfo?.user?.name || 'Verified Account'}${haInfo?.user?.email ? ` (${haInfo.user.email})` : ''}`
                    : 'Not Connected'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">API Key Mask:</span>
                <span className="text-cyan-300">{haInfo?.api_key_masked || 'Not Configured'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Key ID:</span>
                <span className="text-slate-400">{haInfo?.key_id || '—'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Auth Level:</span>
                <span className="text-emerald-400 font-semibold">
                  {haInfo?.auth_level_name ? `${haInfo.auth_level_name} (Level ${haInfo?.auth_level ?? '—'})` : 'Pending Verification'}
                </span>
              </div>
            </div>
          </div>

          <section className="p-4 rounded-lg bg-[#080d19] border border-slate-800 space-y-2">
            <h4 className="font-semibold text-slate-100">Google Gemini</h4>
            <p className="workspace-muted">Copilot shows the configured model with each successful response. API health does not verify provider connectivity.</p>
          </section>
        </div>
      </div>

      {/* Application Meta */}
      <div className="soc-card p-6 space-y-2 font-mono text-xs">
        <h4 className="font-bold text-slate-200">Project Architecture & Metadata</h4>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2 text-slate-400">
          <div>
            <span className="block text-[10px] text-slate-500">PROJECT</span>
            <span className="text-slate-300">Explainable Multi-Class Malicious URL & Malware Platform</span>
          </div>
          <div>
            <span className="block text-[10px] text-slate-500">HUGGING FACE MODEL HUB</span>
            <span className="text-cyan-300">{hfData?.repo_id || 'siddudavant/cyberxai-models'}</span>
          </div>
          <div>
            <span className="block text-[10px] text-slate-500">TECH STACK</span>
            <span className="text-slate-300">React 19 + PyTorch DL + PyG GNN + TreeSHAP</span>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Settings;
