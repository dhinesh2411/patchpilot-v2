import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const target = process.env.PATCHPILOT_API_ORIGIN || 'http://127.0.0.1:8002';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 4175,
    strictPort: true,
    proxy: {
      '/api': { target, changeOrigin: true },
      '/docs': { target, changeOrigin: true },
      '/openapi.json': { target, changeOrigin: true },
    },
  },
  preview: { host: '127.0.0.1', port: 4175 },
  build: { outDir: 'dist', sourcemap: false },
});
