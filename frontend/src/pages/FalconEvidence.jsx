import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, ExternalLink, Radio, RefreshCw, Search, Shield } from 'lucide-react';
import { useSearchParams } from 'react-router-dom';
import hybridAnalysisService from '../services/hybridAnalysisService';
import { useBackend } from '../context/BackendContext';
import LoadingSpinner from '../components/common/LoadingSpinner';

const SAMPLE_HASHES = [
  { name: 'Emotet Banking Trojan', hash: '87b50340b0d0b355eab572a484279fd09a9941b8f2129443fa994567b5b28ada' },
  { name: 'RedLine Stealer Sample', hash: 'deeddaafaf37aaf1322545b6f575630c5cc3923b37747f82d19a89c06e7eb678' },
  { name: 'WannaCry Ransomware Drop', hash: 'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa' }
];

function falconReportUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && ['www.hybrid-analysis.com', 'hybrid-analysis.com'].includes(url.hostname) ? url.href : null;
  } catch { return null; }
}

export default function FalconEvidence({ onResult }) {
  const { isOnline } = useBackend();
  const [params] = useSearchParams();
  // Hybrid Analysis State
  const [haStatus, setHaStatus] = useState(null);
  const [haFeed, setHaFeed] = useState([]);
  const [feedFetchedAt, setFeedFetchedAt] = useState(null);
  const feedRequestPending = useRef(false);
  const [haLoading, setHaLoading] = useState(false);
  const [haError, setHaError] = useState(null);
  const [hashInput, setHashInput] = useState(() => params.get('hash') || '');
  const [hashLookupResult, setHashLookupResult] = useState(null);
  const [hashLoading, setHashLoading] = useState(false);
  const [hashError, setHashError] = useState(null);
  const [feedSearch, setFeedSearch] = useState('');
  const [feedFilter, setFeedFilter] = useState('ALL');

  const fetchFeed = useCallback(async () => {
    if (feedRequestPending.current) return;
    feedRequestPending.current = true;
    setHaLoading(true);
    setHaError(null);
    try {
      const result = await hybridAnalysisService.getFeed(30);
      if (result.status !== 'success' || !Array.isArray(result.data) || !Number.isFinite(Date.parse(result.fetched_at))) {
        throw new Error(result.message || 'The provider feed is unavailable.');
      }
      setHaFeed(result.data);
      setFeedFetchedAt(result.fetched_at);
    } catch (err) {
      setHaFeed([]);
      setFeedFetchedAt(null);
      setHaError(err.message || 'Unable to connect to Hybrid Analysis.');
    } finally {
      feedRequestPending.current = false;
      setHaLoading(false);
    }
  }, []);

  const fetchStatus = useCallback(async () => {
    try {
      setHaStatus(await hybridAnalysisService.getStatus());
    } catch {
      setHaStatus(null);
    }
  }, []);

  useEffect(() => {
    if (!isOnline) return;
    fetchStatus();
    fetchFeed();
    const interval = window.setInterval(() => {
      if (document.visibilityState === 'visible') fetchFeed();
    }, 60_000);
    return () => window.clearInterval(interval);
  }, [isOnline, fetchFeed, fetchStatus]);

  const handleLookupHash = async (targetHash) => {
    const query = (targetHash || hashInput).trim();
    if (!/^[a-f0-9]{64}$/i.test(query)) { setHashError('Enter a 64-character SHA-256 identifier.'); return; }

    setHashLoading(true);
    setHashError(null);
    setHashLookupResult(null);
    setHashInput(query);

    try {
      const res = await hybridAnalysisService.lookupHash(query, params.get('hash')?.toLowerCase() === query.toLowerCase() ? params.get('scan') : undefined);
      if (res.status === 'error') {
        throw new Error(res.message || 'No matching hash records located in sandbox.');
      }
      setHashLookupResult(res);
      onResult?.();
    } catch (err) {
      setHashError(err.message || `No Falcon Sandbox records found for hash: ${query}`);
    } finally {
      setHashLoading(false);
    }
  };

  const filteredFeed = haFeed.filter((item) => {
    const searchLower = feedSearch.toLowerCase();
    const matchesSearch =
      !feedSearch ||
      (item.submit_name && item.submit_name.toLowerCase().includes(searchLower)) ||
      (item.sha256 && item.sha256.toLowerCase().includes(searchLower)) ||
      (item.environment && item.environment.toLowerCase().includes(searchLower));

    if (!matchesSearch) return false;
    if (feedFilter === 'MALICIOUS') return item.threat_score >= 70;
    if (feedFilter === 'SUSPICIOUS') return item.threat_score >= 30 && item.threat_score < 70;
    if (feedFilter === 'CLEAN') return Number.isFinite(item.threat_score) && item.threat_score < 30;
    return true;
  });

  return (
        <div className="space-y-6">
          {/* Connection Status Banner */}
          <div className="p-5 rounded-2xl bg-[#090d19] border border-violet-500/30 shadow-lg">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-violet-500/10 border border-violet-500/30 flex items-center justify-center text-violet-400">
                  <Shield className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold font-mono text-slate-100">CrowdStrike Falcon Sandbox</span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                      {haStatus?.authenticated ? 'Connected' : 'Connection unavailable'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 mt-0.5 font-mono">
                    {haStatus?.authenticated
                      ? 'The configured provider account is connected.'
                      : 'Configure HYBRID_ANALYSIS_API_KEY in .env to enable live Falcon Sandbox telemetry'}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => {
                    fetchStatus();
                    fetchFeed();
                  }}
                  disabled={!isOnline || haLoading}
                  className="soc-btn-secondary px-3 py-1.5 text-xs font-mono flex items-center gap-1.5"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${haLoading ? 'animate-spin text-cyan-400' : ''}`} />
                  <span>Refresh Feed</span>
                </button>
                <a
                  href="https://www.hybrid-analysis.com"
                  target="_blank"
                  rel="noreferrer"
                  className="soc-btn-primary px-3 py-1.5 text-xs font-mono flex items-center gap-1.5"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>Falcon Portal</span>
                </a>
              </div>
            </div>

            {/* Credential summary badges */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mt-4 pt-4 border-t border-slate-800/80 font-mono text-xs">
              <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">KEY ID</span>
                <span className="text-slate-300 truncate block mt-0.5">{haStatus?.key_id || '—'}</span>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">API KEY</span>
                <span className="text-cyan-300 block mt-0.5 font-bold">{haStatus?.api_key_masked || (haStatus?.authenticated ? 'Configured' : 'Unavailable')}</span>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">SANDBOX INSTANCE</span>
                <span className="text-slate-300 block mt-0.5">{haStatus?.system_version?.sandbox || 'Pending Verification'}</span>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">QUOTA STATUS</span>
                <span className={`font-bold block mt-0.5 ${haStatus?.authenticated ? 'text-emerald-400' : 'text-amber-400'}`}>
                  {haStatus?.authenticated ? 'ACTIVE & VERIFIED' : 'STANDBY'}
                </span>
              </div>
            </div>
          </div>

          {/* Quick SHA-256 Hash Scanner Card */}
          <div className="soc-card p-6 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <Search className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-bold font-mono text-slate-100">
                  Falcon Sandbox SHA-256 Threat & Multi-AV Inspector
                </h3>
              </div>
              <span className="text-[11px] font-mono text-slate-400">Multi-Engine Scan</span>
            </div>

            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={hashInput}
                onChange={(e) => setHashInput(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleLookupHash()}
                aria-label="SHA-256 identifier"
                maxLength={64}
                placeholder="64-character SHA-256"
                className="flex-1 min-w-0 bg-[#080d19] border border-slate-700/80 rounded-xl px-4 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-400 font-mono"
              />
              <button
                onClick={() => handleLookupHash()}
                disabled={hashLoading || !hashInput.trim()}
                className="soc-btn-primary px-5 py-2.5 text-xs font-mono flex items-center gap-1.5"
              >
                {hashLoading ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Search className="w-3.5 h-3.5" />
                )}
                <span>Look up hash</span>
              </button>
            </div>

            {/* Quick Samples */}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <span className="text-[10px] font-mono text-slate-500">Quick Samples:</span>
              {SAMPLE_HASHES.map((sample) => (
                <button
                  key={sample.name}
                  onClick={() => handleLookupHash(sample.hash)}
                  className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-[10px] font-mono text-slate-300 hover:text-cyan-300 transition-colors"
                >
                  {sample.name}
                </button>
              ))}
            </div>

            {/* Hash Lookup Error */}
            {hashError && (
              <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs font-mono text-rose-300 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400 flex-shrink-0" />
                <span>{hashError}</span>
              </div>
            )}

            {/* Hash Lookup Result */}
            {hashLookupResult && (
              <div className="p-5 rounded-xl bg-slate-900/90 border border-violet-500/40 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                  <div>
                    <span className="text-[10px] font-mono text-slate-400">DETONATION VERDICT</span>
                    <h4 className="text-base font-bold font-mono text-slate-100 capitalize">
                      {hashLookupResult.verdict || 'Verdict unavailable'}
                    </h4>
                    <span className="text-[11px] font-mono text-slate-400">
                      SHA256: {hashLookupResult.sha256}
                    </span>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="text-right">
                      <span className="text-[10px] font-mono text-slate-500 block">THREAT SCORE</span>
                      <span
                        className={`text-xl font-bold font-mono ${
                          hashLookupResult.threat_score >= 70
                            ? 'text-rose-400'
                            : hashLookupResult.threat_score >= 30
                            ? 'text-amber-400'
                            : hashLookupResult.threat_score == null ? 'text-slate-400' : 'text-emerald-400'
                        }`}
                      >
                        {hashLookupResult.threat_score == null ? 'Unavailable' : hashLookupResult.threat_score + '/100'}
                      </span>
                    </div>
                    {falconReportUrl(hashLookupResult.report_url) && (
                      <a
                        href={falconReportUrl(hashLookupResult.report_url)}
                        target="_blank"
                        rel="noreferrer"
                        className="soc-btn-secondary text-xs px-3 py-1.5 font-mono flex items-center gap-1.5"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        <span>Full Report</span>
                      </a>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-xs">
                  <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800">
                    <span className="text-slate-500 text-[10px] block">MULTI-SCAN RESULT</span>
                    <span className="text-cyan-300 font-bold block mt-1">
                      {hashLookupResult.multiscan_result ?? 'Clean / Undetected'}
                    </span>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800">
                    <span className="text-slate-500 text-[10px] block">SUBMITTED AT</span>
                    <span className="text-slate-300 block mt-1">
                      {hashLookupResult.submitted_at || 'Unavailable'}
                    </span>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800">
                    <span className="text-slate-500 text-[10px] block">ANALYSIS TIMESTAMP</span>
                    <span className="text-slate-300 block mt-1">
                      {hashLookupResult.analysis_start_time || 'Unavailable'}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Real-time Global Falcon Sandbox Threat Feed */}
          <div className="soc-card p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <Radio className="w-4 h-4 text-rose-400" />
                <h3 className="text-sm font-bold font-mono text-slate-100">
                  Live Global Detonations Feed (CrowdStrike Multi-Sandbox)
                </h3>
              </div>

              {/* Feed Filters */}
              <div className="flex items-center flex-wrap gap-2 max-w-full">
                <div className="relative min-w-0 max-w-full">
                  <input
                    type="text"
                    value={feedSearch}
                    onChange={(e) => setFeedSearch(e.target.value)}
                    aria-label="Filter Falcon feed"
                    placeholder="Name, hash, or OS"
                    className="bg-[#080d19] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-400 font-mono w-56 max-w-full"
                  />
                  {feedSearch && (
                    <button
                      onClick={() => setFeedSearch('')}
                      className="absolute right-2.5 top-2 text-slate-500 hover:text-slate-300 text-xs"
                    >
                      ×
                    </button>
                  )}
                </div>

                <select
                  aria-label="Falcon threat score filter"
                  value={feedFilter}
                  onChange={(e) => setFeedFilter(e.target.value)}
                  className="bg-[#080d19] border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 focus:outline-none font-mono"
                >
                  <option value="ALL">All Scores</option>
                  <option value="MALICIOUS">Malicious (≥70)</option>
                  <option value="SUSPICIOUS">Suspicious (30-69)</option>
                  <option value="CLEAN">Clean (&lt;30)</option>
                </select>
              </div>
            </div>

            {isOnline && feedFetchedAt && (
              <p className="text-xs font-mono text-slate-400">
                Hybrid Analysis · Last fetched <time dateTime={feedFetchedAt}>{new Date(feedFetchedAt).toLocaleTimeString()}</time>
                {' · Refreshes every minute while this tab is visible'}
              </p>
            )}

            {!isOnline ? (
              <p className="text-xs font-mono text-slate-400">Connect to the CyberXAI backend to load the feed.</p>
            ) : !feedFetchedAt && !haError ? (
              <LoadingSpinner
                message="Fetching reports from Hybrid Analysis…"
              />
            ) : haError ? (
              <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs font-mono text-rose-300">
                Failed to load live threat feed: {haError}
              </div>
            ) : filteredFeed.length === 0 ? (
              <p className="text-xs font-mono text-slate-400">
                {haFeed.length ? 'No reports match your filters.' : 'Hybrid Analysis returned no recent reports.'}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-500 text-[10px] uppercase">
                      <th className="pb-2.5">Score</th>
                      <th className="pb-2.5">Artifact Name</th>
                      <th className="pb-2.5">Environment</th>
                      <th className="pb-2.5">AV Detect</th>
                      <th className="pb-2.5">Analysis Started</th>
                      <th className="pb-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {filteredFeed.map((item) => {
                      const score = item.threat_score;
                      const scoreBadge =
                        !Number.isFinite(score)
                          ? 'bg-slate-800 text-slate-400 border-slate-700'
                          : score >= 70
                          ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                          : score >= 30
                          ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                          : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';

                      return (
                        <tr key={item.job_id || item.sha256} className="hover:bg-slate-900/50 transition-colors">
                          <td className="py-3">
                            <span className={`px-2 py-0.5 rounded text-[11px] font-bold border ${scoreBadge}`}>
                              {Number.isFinite(score) ? `${score}/100` : 'Unavailable'}
                            </span>
                          </td>
                          <td className="py-3 max-w-xs">
                            <span className="font-semibold text-slate-200 block truncate" title={item.submit_name}>
                              {item.submit_name || 'Name unavailable'}
                            </span>
                            <span className="text-[10px] text-slate-500 block truncate" title={item.sha256}>
                              {item.sha256}
                            </span>
                          </td>
                          <td className="py-3 text-slate-400">
                            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px]">
                              {item.environment || 'Unavailable'}
                            </span>
                          </td>
                          <td className="py-3">
                            <span
                              className={`text-xs font-bold ${
                                item.av_detect > 0 ? 'text-rose-400' : 'text-slate-400'
                              }`}
                            >
                              {item.av_detect == null ? 'Unavailable' : item.av_detect + ' engines'}
                            </span>
                          </td>
                          <td className="py-3 text-[11px] text-slate-400">
                            {item.analysis_start_time || 'Unavailable'}
                          </td>
                          <td className="py-3 text-right">
                            <div className="flex items-center justify-end gap-2">
                              {item.sha256 && (
                                <button
                                  onClick={() => handleLookupHash(item.sha256)}
                                  className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 hover:border-cyan-500/50 text-[10px] text-cyan-300 hover:text-cyan-200 transition-colors"
                                >
                                  Inspect
                                </button>
                              )}
                              {falconReportUrl(item.report_url) && (
                                <a
                                  href={falconReportUrl(item.report_url)}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="p-1 rounded bg-slate-900 border border-slate-800 hover:text-violet-400 text-slate-400"
                                  title="View Falcon Sandbox Report"
                                >
                                  <ExternalLink className="w-3.5 h-3.5" />
                                </a>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
  );
}
