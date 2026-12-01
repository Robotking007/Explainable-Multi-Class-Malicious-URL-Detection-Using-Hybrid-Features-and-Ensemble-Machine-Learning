import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { checkBackendHealth, getApiBaseUrl } from '../services/api';

const BackendContext = createContext(null);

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
  }, []);

  useEffect(() => {
    checkConnection();
    const timer = window.setInterval(checkConnection, 30000);
    return () => { window.clearInterval(timer); request.current?.abort(); };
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
