import { defineConfig } from "vite";

// base: "./" so the built assets resolve under the Wails asset server.
export default defineConfig({
  base: "./",
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
