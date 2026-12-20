import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The built app is served by the IntelGuard2 Python service (src/intelguard/server/web).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../src/intelguard/server/web", emptyOutDir: true, chunkSizeWarningLimit: 1200 },
  server: { proxy: { "/api": { target: "http://127.0.0.1:8765", changeOrigin: false } } },
});
