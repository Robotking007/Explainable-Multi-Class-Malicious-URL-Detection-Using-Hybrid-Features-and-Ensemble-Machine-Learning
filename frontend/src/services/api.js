import axios from 'axios';

// Use a same-origin API by default.
const BASE_URL = import.meta.env.VITE_API_BASE_URL || '';

export const apiClient = axios.create({
  baseURL: BASE_URL,
  withCredentials: true,
  timeout: 25000, // 25s timeout for AI inference & graph analysis
  headers: {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
  },
});

// Request interceptor
apiClient.interceptors.request.use(
  (config) => {
    config.headers['X-CyberXAI-CSRF'] = '1';
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Response interceptor
apiClient.interceptors.response.use(
  (response) => {
    return response;
  },
  (error) => {
    if (axios.isCancel(error)) return Promise.reject(error);
    if (error.response?.status === 401 && !['/api/account/login', '/api/account/me'].includes(error.config?.url)) {
      window.dispatchEvent(new Event('workspace:expired'));
    }
    let errorMessage = 'An unexpected network error occurred.';
    let isOffline = false;

    if (error.code === 'ECONNABORTED') {
      errorMessage = 'Request timed out. The backend model analysis took too long to respond.';
    } else if (!error.response) {
      errorMessage = 'Cannot connect to the CyberXAI API. Check the workspace backend and try again.';
      isOffline = true;
    } else if (error.response.status === 404) {
      errorMessage = error.response.data?.detail || 'The requested resource is unavailable.';
    } else if (error.response.status === 422) {
      const detail = error.response.data?.detail;
      errorMessage = Array.isArray(detail)
        ? detail.map((d) => `${d.loc ? d.loc.join('.') + ': ' : ''}${d.msg}`).join('; ')
        : detail || 'Invalid request data validation error.';
    } else if (error.response.status >= 500) {
      errorMessage = error.response.data?.detail || error.response.data?.message || 'Internal Server Error in ML pipeline.';
    } else if (error.response.data?.detail) {
      errorMessage = error.response.data.detail;
    }

    const enhancedError = new Error(typeof errorMessage === 'string' ? errorMessage : 'The API could not complete the request.');
    enhancedError.status = error.response?.status;
    enhancedError.isOffline = isOffline;
    enhancedError.originalError = error;
    enhancedError.data = error.response?.data;

    return Promise.reject(enhancedError);
  }
);

// Method to verify backend health
export const checkBackendHealth = async (signal) => {
  try {
    const endpoints = ['/api/health', '/health'];
    for (const ep of endpoints) {
      const startTime = performance.now();
      try {
        const res = await apiClient.get(ep, { timeout: 3500, signal });
        if (res.data?.online !== true || res.data?.status !== 'ok') continue;
        const latency = Math.round(performance.now() - startTime);
        return {
          online: true,
          status: res.status,
          data: res.data,
          latencyMs: latency,
          endpointUsed: ep,
          url: apiClient.defaults.baseURL,
        };
      } catch {
        if (signal?.aborted) return null;
        // Try the next health endpoint.
      }
    }
    return {
      online: false,
      message: `No response from ${apiClient.defaults.baseURL}`,
      latencyMs: null,
      url: apiClient.defaults.baseURL,
    };
  } catch {
    return {
      online: false,
      message: `Failed to connect to ${apiClient.defaults.baseURL}`,
      latencyMs: null,
      url: apiClient.defaults.baseURL,
    };
  }
};

export function urlAnalysisTimeout(model) {
  // The voting model computes exact TreeSHAP over its full Random Forest.
  return model === 'dl' || model === 'gnn' ? 45000 : 150000;
}

export const getApiBaseUrl = () => {
  return apiClient.defaults.baseURL || window.location.origin;
};

export default apiClient;
