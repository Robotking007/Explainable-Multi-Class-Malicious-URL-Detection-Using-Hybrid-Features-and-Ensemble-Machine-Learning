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
    try {
      const { data } = await api.get('/api/account/me', { signal: controller.signal });
      if (controller.signal.aborted) return;
      setSession({ status: 'authenticated', user: data });
    } catch (error) {
      if (controller.signal.aborted) return;
      setSession({ status: error.status === 401 ? 'anonymous' : 'offline', user: null });
    }
  }, []);
  useEffect(() => {
    load();
    const expired = () => setSession(current => current.user ? { status: 'expired', user: null } : current);
    window.addEventListener('workspace:expired', expired);
    return () => { window.removeEventListener('workspace:expired', expired); request.current?.abort(); };
  }, [load]);
  const updateUser = user => { request.current?.abort(); setSession({ status: 'authenticated', user }); };
  const signIn = async payload => {
    const { data } = await api.post('/api/account/login', payload);
    updateUser(data);
  };
  const signOut = async (everywhere = false) => {
    await api.post(everywhere ? '/api/account/logout-all' : '/api/account/logout');
    clearSession();
  };
  const clearSession = () => { request.current?.abort(); setSession({ status: 'anonymous', user: null }); };

  return <AuthContext.Provider value={{ ...session, load, signIn, signOut, updateUser, clearSession }}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
