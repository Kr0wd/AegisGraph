import react from "@vitejs/plugin-react";
import { loadEnv } from "vite";
import { defineConfig } from "vitest/config";

// The dev/preview server proxies /api to the FastAPI backend (no CORS setup needed). If the backend requires
// an API key, set AEGIS_API_KEY for the *dev server* (shell env or frontend/.env.local, no VITE_ prefix):
// the proxy adds the Authorization header (only when the browser sent none, so a personal token entered in the
// UI wins), so the key is never bundled into browser code.
export default defineConfig(({ mode }) => {
  const key = loadEnv(mode, ".", "").AEGIS_API_KEY;
  return {
    plugins: [react()],
    server: {
      proxy: {
        "/api": {
          target: "http://localhost:8000",
          configure: (proxy) => {
            // ProxyServer's typings omit the event emitter API that exists at runtime.
            type Req = { getHeader(name: string): unknown; setHeader(name: string, value: string): void };
            (proxy as unknown as { on(event: "proxyReq", fn: (req: Req) => void): void }).on("proxyReq", (req) => {
              if (key && !req.getHeader("authorization")) req.setHeader("Authorization", `Bearer ${key}`);
            });
          },
        },
      },
    },
    test: { environment: "jsdom", setupFiles: "./src/setupTests.ts" },
  };
});