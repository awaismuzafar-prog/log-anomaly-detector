import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/runs": "http://127.0.0.1:8000",
      "/incidents": "http://127.0.0.1:8000",
      "/triage": "http://127.0.0.1:8000",
      "/settings": "http://127.0.0.1:8000",
      "/searches": "http://127.0.0.1:8000",
      "/maintenance": "http://127.0.0.1:8000",
      "/alerts": "http://127.0.0.1:8000",
      "/upload": "http://127.0.0.1:8000",
      "/feedback": "http://127.0.0.1:8000",
      "/health": "http://127.0.0.1:8000",
      "/metrics": "http://127.0.0.1:8000",
      "/retrain": "http://127.0.0.1:8000",
      "/ws": { target: "ws://127.0.0.1:8000", ws: true }
    }
  }
})
