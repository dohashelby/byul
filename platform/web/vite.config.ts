import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// 개발 서버(npm run dev)는 /api를 FastAPI(127.0.0.1:8700)로 넘긴다. 운영에서는 FastAPI가 dist를 직접 서빙한다.
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    proxy: { "/api": "http://127.0.0.1:8700" },
    // 테스트가 ../../contracts/examples를 픽스처로 읽는다.
    fs: { allow: [".", "../../contracts"] },
  },
  // Runtime의 웹 산출물 검증 범위(index + JS + CSS 32개) 안에서 3D 엔진은 지연 로드한다.
  build: {
    outDir: "dist", sourcemap: false, chunkSizeWarningLimit: 1000,
    cssCodeSplit: false,
    rolldownOptions: {
      output: {
        codeSplitting: {
          includeDependenciesRecursively: false,
          groups: [
            { name: "runtime-views", test: /[\\/]pages[\\/]runtime[\\/][^\\/]+(?:Page|Drawer)\.tsx$/ },
            { name: "table-ui", test: /[\\/]components[\\/](?:DataTable|Pagination|Value|DetailPanel|UnknownTargetNotice)\.tsx$/ },
          ],
        },
      },
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./tests/match-media.ts"],
    include: ["tests/**/*.test.{ts,tsx}"],
    css: { modules: { classNameStrategy: "non-scoped" } },
  },
});
