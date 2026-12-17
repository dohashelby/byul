// Display text only. Versions and revision numbers come from the selected document.
export const reviewRoles = { baseline: "비교 기준", candidate: "업데이트 후보", single: "검증 대상" } as const;

export function engineLabel(name?: string | null) {
  switch (name?.toLowerCase()) {
    case "vllm": return "vLLM";
    case "sglang": return "SGLang";
    case "tensorrt-llm": case "tensorrt_llm": case "tensorrtllm": return "TensorRT-LLM";
    case "mock": return "예시 엔진";
    default: return name;
  }
}

export function releaseName(target?: {name?: string | null; version?: string | null} | null) {
  if (!target) return "엔진 정보 없음";
  return [engineLabel(target.name) || "엔진 미확인", target.version || "버전 미확인"].join(" ");
}
