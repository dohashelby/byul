"""Gateway-computed request priority (service class + VTC usage + aging).

Implements the priority model from docs/plan/04_자원격리_우선순위.md (§4-1, §4-2):
- vLLM priority scheduling treats smaller integers as higher priority.
- Client-supplied ``priority`` is rejected by the validator; only the Gateway
  computes and injects ``priority``, and only when the engine launch baseline
  declares ``scheduling_policy == "priority"``.
- Formula:
      priority = max(floor, class_base + usage_penalty - aging_bonus)
  where:
      interactive -> base 0   (band 0..99,   floor 0)
      standard    -> base 100 (band 100..199, floor 0)
      batch       -> base 200 (band 200..299, floor 100)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


SERVICE_CLASS_BASE: dict[str, int] = {
    "interactive": 0,
    "standard": 100,
    "batch": 200,
}
DEFAULT_SERVICE_CLASS = "standard"
MAX_USAGE_PENALTY = 99
DEFAULT_AGING_POINTS_PER_SECOND = 10.0


@dataclass(frozen=True)
class PriorityDecision:
    priority: int
    service_class: str
    class_base: int
    usage_penalty: int
    aging_bonus: int
    waited_s: float

    def record(self) -> dict[str, object]:
        return {
            "value": self.priority,
            "service_class": self.service_class,
            "class_base": self.class_base,
            "usage_penalty": self.usage_penalty,
            "aging_bonus": self.aging_bonus,
            "waited_ms": round(self.waited_s * 1000.0, 2),
        }


def compute_request_priority(
    service_class: str | None,
    flow_id: str | None,
    vtc_counters: Mapping[str, int] | None = None,
    waited_s: float = 0.0,
    *,
    aging_points_per_second: float = DEFAULT_AGING_POINTS_PER_SECOND,
) -> PriorityDecision:
    """Compute a bounded integer vLLM priority (smaller = higher priority)."""

    cls = service_class if service_class in SERVICE_CLASS_BASE else DEFAULT_SERVICE_CLASS
    base = SERVICE_CLASS_BASE[cls]
    floor = max(0, base - 100)

    usage_penalty = 0
    if vtc_counters and flow_id and flow_id in vtc_counters and len(vtc_counters) >= 2:
        values = list(vtc_counters.values())
        min_c = min(values)
        max_c = max(values)
        if max_c > min_c:
            ratio = (vtc_counters[flow_id] - min_c) / (max_c - min_c)
            usage_penalty = min(MAX_USAGE_PENALTY, max(0, int(round(ratio * MAX_USAGE_PENALTY))))

    clamped_wait = max(0.0, float(waited_s))
    raw_aging = int(clamped_wait * max(0.0, float(aging_points_per_second)))
    raw_priority = base + usage_penalty - raw_aging
    effective_priority = max(floor, raw_priority)
    effective_aging = max(0, (base + usage_penalty) - effective_priority)

    return PriorityDecision(
        priority=effective_priority,
        service_class=cls,
        class_base=base,
        usage_penalty=usage_penalty,
        aging_bonus=effective_aging,
        waited_s=clamped_wait,
    )
