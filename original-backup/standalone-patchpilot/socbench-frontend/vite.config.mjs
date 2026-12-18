import { defineConfig } from "vite";
export default defineConfig({
  server: {
    port: 4190,
    strictPort: true,
    proxy: {
      "/api": {
        target: process.env.API_ORIGIN || "http://127.0.0.1:8000",
        changeOrigin: false,
      },
    },
  },
});
