import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import api from '../services/api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [session, setSession] = useState({ status: 'checking', user: null });
  const request = useRef(null);
  const load = useCallback(async () => {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setSession({ status: 'checking', user: null });
    try {
      const { data } = await api.get('/api/account/me', { signal: controller.signal });
      if (controller.signal.aborted) return;
      setSession({ status: 'ready', user: data });
    } catch (error) {
      if (controller.signal.aborted) return;
      setSession({ status: error.status === 401 || error.status === 403 ? 'restricted' : 'offline', user: null });
    }
  }, []);
  useEffect(() => {
    load();
    const expired = () => setSession(current => current.user ? { status: 'restricted', user: null } : current);
    window.addEventListener('workspace:expired', expired);
    return () => { window.removeEventListener('workspace:expired', expired); request.current?.abort(); };
  }, [load]);
  const updateUser = user => { request.current?.abort(); setSession({ status: 'ready', user }); };

  return <AuthContext.Provider value={{ ...session, load, updateUser }}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
