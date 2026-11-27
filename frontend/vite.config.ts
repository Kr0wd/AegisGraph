import react from "@vitejs/plugin-react";
import { loadEnv } from "vite";
import { defineConfig } from "vitest/config";

// The dev/preview server proxies /api to the FastAPI backend (no CORS setup needed). If the backend requires
// an API key, set AEGIS_API_KEY for the *dev server* (shell env or frontend/.env.local, no VITE_ prefix):
// the proxy adds the Authorization header, so the key is never bundled into browser code.
export default defineConfig(({ mode }) => {
  const key = loadEnv(mode, ".", "").AEGIS_API_KEY;
  return {
    plugins: [react()],
    server: {
      proxy: {
        "/api": {
          target: "http://localhost:8000",
          headers: key ? { Authorization: `Bearer ${key}` } : undefined,
        },
      },
    },
    test: { environment: "jsdom", setupFiles: "./src/setupTests.ts" },
  };
});