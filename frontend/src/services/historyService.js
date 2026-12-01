import apiClient from './api';

const historyService = {
  async getScanHistory() {
    const response = await apiClient.get('/api/history', { timeout: 5000 });
    return { source: 'backend', scans: response.data };
  },
  async clearHistory() {
    await apiClient.delete('/api/history');
  },
};

export default historyService;
