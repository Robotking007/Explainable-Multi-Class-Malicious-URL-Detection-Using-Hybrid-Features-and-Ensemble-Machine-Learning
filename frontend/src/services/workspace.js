import { useEffect, useState } from 'react';
import api from './api';

export function useResource(path, parameters = {}, refreshKey = 0) {
  const key = JSON.stringify(parameters);
  const [request, setRequest] = useState({ data: null, error: null, key: null, query: null });
  const [revision, setRevision] = useState(0);
  const query = JSON.stringify([path, key]);
  const requestKey = JSON.stringify([query, revision, refreshKey]);
  useEffect(() => {
    const abort = new AbortController();
    api.get(path, { params: JSON.parse(key), signal: abort.signal })
      .then(response => {
        if (!abort.signal.aborted) setRequest({ data: response.data, error: null, key: requestKey, query });
      })
      .catch(error => { if (!abort.signal.aborted) setRequest({ data: null, error, key: requestKey, query }); });
    return () => abort.abort();
  }, [path, key, requestKey, query]);
  const loading = request.key !== requestKey;
  return { data: request.query === query ? request.data : null, loading, error: loading ? null : request.error, refresh: () => setRevision(value => value + 1) };
}

export async function downloadFile(path, params) {
  const response = await api.get(path, { responseType: 'blob', params });
  const href = URL.createObjectURL(response.data);
  const anchor = document.createElement('a');
  anchor.href = href;
  anchor.download = response.headers['content-disposition']?.match(/filename="([^"]+)"/)?.[1] || 'CyberXAI_Report';
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 400);
}

export function ranges(range, custom) {
  if (range === 'custom') return { start: custom.start || undefined, end: custom.end || undefined };
  const now = new Date();
  const start = new Date(now);
  start.setUTCDate(now.getUTCDate() - (range === 'today' ? 0 : Number(range) - 1));
  return { start: start.toISOString().slice(0, 10), end: now.toISOString().slice(0, 10) };
}
