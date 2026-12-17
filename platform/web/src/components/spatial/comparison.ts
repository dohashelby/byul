import type { EnvironmentRevision } from "../../api/types";
import type { Part, Signal } from "./model";
import { engineLabel } from "./protection";

type Facts = Record<string, string | number | boolean | null | undefined>;
const fields = {
  engine: "추론 엔진",
  model: "AI 모델",
  runtime: "실행 환경",
  gpu: "GPU 자원",
  deployment: "배포 설정",
};
type Key = keyof typeof fields;
function facts(doc: EnvironmentRevision | undefined, key: Key): Facts {
  if (!doc) return {};
  const {
    target: { engine, model, runtime },
    deployment,
  } = doc.document;
  const settings: Facts = {};
  if (key === "deployment")
    for (const [k, v] of Object.entries(deployment?.launch_settings ?? {})) {
      if (typeof v === "boolean" || typeof v === "string" || typeof v === "number") settings[k] = v;
    }
  switch (key) {
    case "engine":
      return {
        엔진: engineLabel(engine.name),
        판본: engine.version,
        이미지: engine.image_digest,
        커밋: engine.source_commit,
      };
    case "model":
      return {
        모델: model?.id,
        판본: model?.revision,
        토크나이저: model?.tokenizer_revision,
        목록: model?.inventory_sha256,
      };
    case "runtime":
      return {
        종류: engine.runtime_kind,
        프런트엔드: engine.frontend,
        노드: runtime?.nodes,
        "TP 그룹": runtime?.tp_groups,
        TP: runtime?.tp_size,
        PP: runtime?.pp_size,
        DP: runtime?.dp_size,
      };
    case "gpu":
      return { 기종: runtime?.gpu_model, 수량: runtime?.gpu_count, 드라이버: runtime?.driver };
    case "deployment":
      return {
        배포: deployment?.kind,
        네임스페이스: deployment?.namespace,
        컨테이너: deployment?.engine_container,
        "엔진 포트": deployment?.engine_port,
        ...settings,
      };
  }
}

// Missing metadata is not a change. Keep both sides on identical vertical planes.
export function compareInputs(left?: EnvironmentRevision, right?: EnvironmentRevision) {
  return (["gpu", "runtime", "deployment", "engine", "model"] as const).flatMap((key) => {
    const a = facts(left, key),
      b = facts(right, key);
    const rows = [...new Set([...Object.keys(a), ...Object.keys(b)])]
      .filter((k) => a[k] != null || b[k] != null)
      .map((label) => ({
        label,
        before: a[label],
        after: b[label],
        changed: a[label] != null && b[label] != null && a[label] !== b[label],
      }));
    if (!rows.length && key !== "engine") return [];
    const changed = rows.some((r) => r.changed);
    function layer(side: "before" | "after"): Part {
      const value = rows
        .filter((r) => r[side] != null)
        .map((r) => r[side])
        .slice(0, 2)
        .join(" · ");
      const tone: Signal = !value ? "off" : changed && side === "after" ? "warn" : "blue";
      return { id: "input:" + key, title: fields[key], value: value || "미기록", tone };
    }
    return [{ key, title: fields[key], changed, rows, before: layer("before"), after: layer("after") }];
  });
}
