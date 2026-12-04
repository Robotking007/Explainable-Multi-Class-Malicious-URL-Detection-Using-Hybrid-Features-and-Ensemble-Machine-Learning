import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { checkBackendHealth, getApiBaseUrl } from '../services/api';

const BackendContext = createContext(null);
const HEALTHY_POLL_MS = 30000;
const RECOVERY_POLL_MS = 5000;

export function BackendProvider({ children }) {
  const [connection, setConnection] = useState({ status: 'checking', latency: null, lastChecked: null, backendMeta: null });
  const request = useRef(null);
  const checkConnection = useCallback(async () => {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    const result = await checkBackendHealth(controller.signal);
    if (controller.signal.aborted || !result) return;
    setConnection({
      status: result.online ? 'online' : 'offline',
      latency: result.latencyMs,
      lastChecked: new Date(),
      backendMeta: result.data || null,
    });
    return result.online;
  }, []);

  useEffect(() => {
    let timer;
    let disposed = false;
    async function poll() {
      const online = await checkConnection();
      if (!disposed) timer = window.setTimeout(poll, online ? HEALTHY_POLL_MS : RECOVERY_POLL_MS);
    }
    poll();
    window.addEventListener('online', checkConnection);
    return () => {
      disposed = true;
      window.clearTimeout(timer);
      window.removeEventListener('online', checkConnection);
      request.current?.abort();
    };
  }, [checkConnection]);

  return <BackendContext.Provider value={{
    ...connection, isOnline: connection.status === 'online', apiUrl: getApiBaseUrl(), refreshStatus: checkConnection,
  }}>{children}</BackendContext.Provider>;
}

export function useBackend() {
  const context = useContext(BackendContext);
  if (!context) throw new Error('useBackend must be used within a BackendProvider');
  return context;
}

export default BackendContext;
