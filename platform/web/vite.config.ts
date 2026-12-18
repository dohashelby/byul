import { readFileSync } from "node:fs";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Build only the public crosswalk rows into the UI. Do not serve the docs directory.
const auditRows = readFileSync(new URL("../../runtime/docs/ISMS-P_감사_대조표.md", import.meta.url), "utf8")
  .split(/\r?\n/).filter(line => /^\| \d+\./.test(line)).map(line => {
    const [, criterion, evidence, customer, paths] = line.split("|").map(field => field.trim());
    const routes = paths?.split(" · ").map(path => path.replace(/^`|`$/g, ""));
    if (!criterion || !evidence || !customer || !routes?.every(route => /^\/(runtime|update)\/[a-z/-]+$/.test(route))) {
      throw new Error("ISMS-P 감사 대조표의 항목과 조회 화면을 확인하세요.");
    }
    return { criterion, evidence, customer, routes };
  });

const criterionIds = new Set(auditRows.map(row => row.criterion.split(" ")[0]));
if (!auditRows.length || criterionIds.size !== auditRows.length) {
  throw new Error("ISMS-P 감사 대조표가 비었거나 중복된 항목이 있습니다.");
}

// 개발 서버(npm run dev)는 /api를 FastAPI(127.0.0.1:8700)로 넘긴다. 운영에서는 FastAPI가 dist를 직접 서빙한다.
export default defineConfig({
  plugins: [react()],
  define: { __AUDIT_ROWS__: JSON.stringify(auditRows) },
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
            { name: "runtime-ui", test: /[\\/]pages[\\/]runtime[\\/](?:RuntimeCheckLinks\.(?:tsx|module\.css)|ui[\\/]RuntimeChrome\.tsx)$/ },
            { name: "runtime-views", test: /[\\/]pages[\\/]runtime[\\/](?:[^\\/]+(?:Page|Drawer)\.tsx|KvTrend\.tsx|(?:kvWindow|requestStats)\.ts|KvReusePage\.module\.css)$|[\\/]lib[\\/]kvReuse\.ts$/ },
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
