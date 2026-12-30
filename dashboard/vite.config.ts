import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The Python API runs on :8765; proxy /api so the dashboard needs no CORS.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8765", "/health": "http://127.0.0.1:8765" },
  },
});
