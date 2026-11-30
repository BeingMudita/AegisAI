import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

// In development the API is proxied, so the browser talks to one origin and
// no CORS setup is needed. Production builds call VITE_API_URL directly.
// Default to 127.0.0.1 (not "localhost"): the backend binds IPv4, while on some
// systems "localhost" resolves to IPv6 (::1) first, so a localhost target can
// stall until the request times out. Override with AEGIS_API_TARGET if needed.
export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": loadEnv(mode, ".", "AEGIS_").AEGIS_API_TARGET || "http://127.0.0.1:8000",
      "/health": loadEnv(mode, ".", "AEGIS_").AEGIS_API_TARGET || "http://127.0.0.1:8000",
    },
  },
}));
