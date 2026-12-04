import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const target = process.env.CYBERXAI_DEV_API || 'http://127.0.0.1:8000';
const proxy = { '/api/dynamic-analysis/preview': { target, ws: true }, '/api': target, '/health': target };
const readme = fileURLToPath(new URL('../README.md', import.meta.url));
const catalogId = 'virtual:cyberxai-dataset-catalog';

const datasetCatalog = {
  name: 'cyberxai-dataset-catalog',
  resolveId(id) {
    return id === catalogId ? '\0' + id : null;
  },
  load(id) {
    if (id !== '\0' + catalogId) return null;
    this.addWatchFile(readme);
    const source = readFileSync(readme, 'utf8');
    const text = source.split('## Dataset Corpus & Threat Feed Consolidation')[1]?.split('## Private Hugging Face')[0] || '';
    return 'export default ' + JSON.stringify(text) + ';';
  },
};

export default defineConfig({
  plugins: [react(), datasetCatalog],
  server: { proxy },
  preview: { proxy },
});
