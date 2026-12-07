import { expect, test } from "vitest";
import { eventRequestAttribution } from "../src/lib/tetragonAttribution";

test.each([["sole", "sole"], ["candidate_set", "candidate"], ["unknown", "unknown"]] as const)(
  "renders viewer-safe %s state and coverage", (input, state) => {
    const result = eventRequestAttribution({ attribution_state: input, coverage: { state: "degraded" } });
    expect(result).toMatchObject({ state, coverage: "degraded", ids: [] });
  },
);
