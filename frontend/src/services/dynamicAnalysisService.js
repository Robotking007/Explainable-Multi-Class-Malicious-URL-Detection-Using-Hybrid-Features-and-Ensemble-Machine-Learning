import apiClient from './api';

export const dynamicAnalysisService = {
  /**
   * Request dynamic sandbox URL inspection
   * @param {string} url - Target URL to inspect dynamically
   */
  async runDynamicAnalysis(url) {
    if (!url) throw new Error('Target URL is required for dynamic inspection.');

    const candidateEndpoints = [
      `/api/dynamic-analysis/start`,
      `/api/url/dynamic`,
      `/api/sandbox/inspect`,
      `/dynamic-analysis`
    ];

    for (const endpoint of candidateEndpoints) {
      try {
        const response = await apiClient.post(endpoint, { url });
        return normalizeDynamicResponse(response.data, url);
      } catch (err) {
        if (err.status === 404) continue;
        throw err;
      }
    }

    throw new Error('Dynamic URL Analysis sandbox endpoint is not implemented on the backend.');
  }
};

function normalizeDynamicResponse(data, targetUrl) {
  if (!data) return null;

  return {
    id: data.analysis_id || `dyn-${Date.now().toString(36)}`,
    url: data.url || targetUrl,
    timestamp: data.timestamp || new Date().toISOString(),
    stages: data.stages ?? [],
    redirectChain: data.redirect_chain ?? data.redirects ?? [],
    domProfile: {
      formsCount: data.dom_profile?.forms_count ?? data.forms_count ?? 0,
      passwordFields: data.dom_profile?.password_fields ?? data.password_fields ?? 0,
      hiddenIframes: data.dom_profile?.hidden_iframes ?? data.hidden_iframes ?? 0,
      externalScriptCount: data.dom_profile?.external_scripts ?? data.external_scripts ?? 0,
      pageTitle: data.dom_profile?.page_title ?? data.title ?? 'Untitled page',
      elementsTotal: data.dom_profile?.elements_total ?? data.elements_total ?? 0,
      formActionExternal: Boolean(data.dom_profile?.form_action_external ?? data.form_action_external),
      pageTitleBrandMismatch: Boolean(data.dom_profile?.page_title_brand_mismatch ?? data.page_title_brand_mismatch),
      jsObfuscationScore: Number(data.dom_profile?.js_obfuscation_score ?? data.js_obfuscation_score ?? 0.0),
      inlineScriptRatio: Number(data.dom_profile?.inline_script_ratio ?? data.inline_script_ratio ?? 0.0),
      popupOrRedirectOnLoad: Boolean(data.dom_profile?.popup_or_redirect_on_load ?? data.popup_or_redirect_on_load),
      tlsUsed: Boolean(data.dom_profile?.tls_used ?? data.tls_used ?? targetUrl.startsWith('https://'))
    },
    playwrightFeatures: {
      engine: data.playwright_isolated_engine || data.browser_details?.engine || 'Unavailable',
      htmlSha256: data.html_sha256 ?? null,
      jsObfuscationScore: Number(data.js_obfuscation_score ?? data.dom_profile?.js_obfuscation_score ?? 0.0),
      inlineScriptRatio: Number(data.inline_script_ratio ?? data.dom_profile?.inline_script_ratio ?? 0.0),
      formActionExternal: Boolean(data.form_action_external ?? data.dom_profile?.form_action_external),
      pageTitleBrandMismatch: Boolean(data.page_title_brand_mismatch ?? data.dom_profile?.page_title_brand_mismatch),
      popupOrRedirectOnLoad: Boolean(data.popup_or_redirect_on_load ?? data.dom_profile?.popup_or_redirect_on_load),
      tlsUsed: Boolean(data.tls_used ?? data.dom_profile?.tls_used ?? targetUrl.startsWith('https://')),
      elapsedMs: data.elapsed_ms ?? null
    },
    domTree: data.dom_tree || data.domTree || [],
    browserDetails: {
      engine: data.browser_details?.engine || data.playwright_isolated_engine || 'Unavailable',
      viewport: data.browser_details?.viewport || 'Unavailable',
      sslValid: Boolean(data.browser_details?.sslValid ?? data.browser_details?.ssl_valid ?? data.sslValid ?? data.ssl_valid),
      tlsVersion: data.browser_details?.tlsVersion || data.browser_details?.tls_version || 'Unavailable',
      issuer: data.browser_details?.issuer || 'Unavailable',
      finalStatus: data.browser_details?.final_status ?? data.browser_details?.finalStatus ?? null,
      finalUrl: data.browser_details?.final_url ?? data.browser_details?.finalUrl ?? data.final_url ?? targetUrl
    },
    agentTrajectory: data.agent_trajectory ?? [],
    agentDecisionSummary: data.agent_decision_summary || '',
    safeHtml: data.safe_html || '',
    finalUrl: data.final_url || data.url || targetUrl,
    domainChanged: Boolean(data.domain_changed),
    jsBehavior: data.js_behavior ? {
      evalUsage: Boolean(data.js_behavior.eval_detected),
      antiDebuggingDetected: Boolean(data.js_behavior.anti_debug),
      cookieAccess: Boolean(data.js_behavior.cookie_access),
      keyloggerHooks: Boolean(data.js_behavior.keylogger_hooks),
      driveByHooks: Boolean(data.js_behavior.drive_by_hooks),
      cryptominerDetected: Boolean(data.js_behavior.cryptominer_detected),
      threatTriggersCount: data.js_behavior.threat_triggers_count ?? 0,
      totalScripts: data.js_behavior.total_scripts ?? (data.js_behavior.scripts?.length || 0),
      webSocketConnections: data.js_behavior.websockets ?? 0,
      networkCallsCount: data.js_behavior.xhr_count ?? null,
      inlineEntropy: data.js_behavior.max_inline_entropy ?? data.js_behavior.inline_entropy ?? 0,
      eventListenersCount: data.js_behavior.event_listeners_count ?? null,
      detectedThreats: data.js_behavior.detected_threats || [],
      scripts: data.js_behavior.scripts || []
    } : {
      evalUsage: false,
      antiDebuggingDetected: false,
      cookieAccess: false,
      keyloggerHooks: false,
      driveByHooks: false,
      cryptominerDetected: false,
      threatTriggersCount: 0,
      totalScripts: 0,
      webSocketConnections: 0,
      networkCallsCount: null,
      inlineEntropy: 0,
      eventListenersCount: null,
      detectedThreats: [],
      scripts: []
    },
    detectedThreats: data.js_behavior?.detected_threats || [],
    scripts: data.js_behavior?.scripts || [],
    warnings: data.warnings ?? [],
    finalVerdict: data.verdict || data.classification || 'Unavailable',
    riskScore: data.risk_score ?? null
  };
}

export default dynamicAnalysisService;
