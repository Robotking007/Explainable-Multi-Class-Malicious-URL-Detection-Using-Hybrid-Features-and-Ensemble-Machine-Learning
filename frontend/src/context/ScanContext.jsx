import { createContext, useContext, useEffect, useState } from 'react';
import historyService from '../services/historyService';

const ScanContext = createContext(null);

export function ScanProvider({ children }) {
  const [history, setHistory] = useState([]);
  const [activeScan, setActiveScan] = useState(null);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [historySource, setHistorySource] = useState('backend');

  async function loadHistory() {
    setLoadingHistory(true);
    try {
      const response = await historyService.getScanHistory();
      setHistory(response.scans);
      setHistorySource(response.source);
    } catch {
      setHistorySource('unavailable');
    } finally {
      setLoadingHistory(false);
    }
  }

  useEffect(() => { loadHistory(); }, []);

  const addScan = scan => {
    setActiveScan(scan);
    return loadHistory();
  };
  const clearAllHistory = async () => {
    await historyService.clearHistory();
    setHistory([]);
    setActiveScan(null);
  };

  return <ScanContext.Provider value={{
    history, activeScan, setActiveScan, addScan, loadingHistory, historySource, refreshHistory: loadHistory, clearAllHistory,
  }}>{children}</ScanContext.Provider>;
}

export function useScans() {
  const context = useContext(ScanContext);
  if (!context) throw new Error('useScans must be used within a ScanProvider');
  return context;
}

export default ScanContext;
