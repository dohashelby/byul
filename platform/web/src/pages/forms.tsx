// 계약 스키마(environment, policy)의 필드와 프레임워크 입력(framework_profile, framework_values)을 구역별 폼으로 나눈다.
// 프레임워크 입력은 선택지 위주다. 값이 없으면 미입력, null이면 '모름'으로 저장한다.
export { REGISTERED_FACTS, newEnvironment, newPolicy, factWarnings, FIXED_FACTS } from "./formShared";
export { CONDITION_FACTS, DERIVED_FACTS, deriveFact, claimSummary, environmentProgress, EnvironmentForm } from "./EnvironmentForm";
export { decisionComplete, nextPolicyVersion, PolicyForm } from "./PolicyForm";
