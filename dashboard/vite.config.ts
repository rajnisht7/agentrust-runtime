import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { viteSingleFile } from "vite-plugin-singlefile";

// One self-contained index.html: the service serves it, and it also opens
// straight from disk to check a bundle with no service at all.
export default defineConfig({
  plugins: [react(), tailwindcss(), viteSingleFile()],
  build: { outDir: "../src/agentrust_runtime/dashboard_static", emptyOutDir: true },
  test: { environment: "node" },
});
