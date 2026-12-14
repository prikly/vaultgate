import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5175,
    proxy: {
      "/admin": "http://127.0.0.1:4200",
      "/metrics": "http://127.0.0.1:4200",
    },
  },
});
