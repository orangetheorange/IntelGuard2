import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The built app is served by the Vigil Python service (src/vigil/server/web).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../src/vigil/server/web", emptyOutDir: true, chunkSizeWarningLimit: 1200 },
  server: { proxy: { "/api": { target: "http://127.0.0.1:8765", changeOrigin: false } } },
});
