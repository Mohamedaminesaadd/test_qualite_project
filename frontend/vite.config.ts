import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Development: `npm run dev` serves the UI on 127.0.0.1:5173 and forwards /api to the
// backend published by the lab portal (127.0.0.1:8088). Production: `npm run build`
// writes dist/, which the FastAPI backend serves itself (same origin, strict CSP).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target: "http://127.0.0.1:8088", changeOrigin: false },
      // liveness and readiness probes (System Health page), served by the same backend
      "/health": { target: "http://127.0.0.1:8088", changeOrigin: false },
      "/ready": { target: "http://127.0.0.1:8088", changeOrigin: false },
    },
  },
  preview: { host: "127.0.0.1", port: 4173 },
  build: { outDir: "dist", sourcemap: false, assetsInlineLimit: 0, chunkSizeWarningLimit: 800 },
});
