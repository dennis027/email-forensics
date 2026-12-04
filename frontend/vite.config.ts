import { fileURLToPath, URL } from "node:url";
import { loadEnv, type Plugin } from "vite";
import { defineConfig } from "vitest/config";
import vue from "@vitejs/plugin-vue";

/**
 * GitHub Pages cannot send headers, so the Content Security Policy travels in a <meta> tag:
 * scripts from this site only, API calls to the configured API origin only. That limits what
 * an injected script could do with the sign-in token. Reports are shown in a sandboxed iframe.
 */
function cspMeta(apiBase: string): Plugin {
  const policy = [
    "default-src 'self'", "img-src 'self' data:", "style-src 'self' 'unsafe-inline'", "script-src 'self'",
    `connect-src 'self' ${apiBase}`.trim(), "frame-src 'self' about:", "base-uri 'self'", "form-action 'none'",
    "object-src 'none'",
  ].join("; ");
  return {
    name: "csp-meta",
    transformIndexHtml: () => [{ tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: policy }, injectTo: "head-prepend" }],
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  const apiBase = (process.env.VITE_API_BASE || env.VITE_API_BASE || "").replace(/\/+$/, "");
  return {
    base: env.VITE_BASE || "/",
    plugins: [vue(), ...(mode === "development" ? [] : [cspMeta(apiBase)])],
    resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
    server: { proxy: { "/api": { target: process.env.VITE_API_TARGET ?? "http://localhost:8000", changeOrigin: false } } },
    test: { environment: "node" },
  };
});
