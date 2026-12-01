import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getJson, postJson } from "./client";
import type { components } from "./schema";

type S = components["schemas"];
export type MeasurementSettings = S["MeasurementSettings"];
export type MeasurementDispatch = S["MeasurementDispatch"];

const key = ["update", "measurement"];
export const useMeasurementSettings = () => useQuery({
  queryKey: key, queryFn: () => getJson<MeasurementSettings>("/api/update/measurement"), retry: false,
});

export function useStartMeasurement() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (confirmed: string) => postJson<MeasurementDispatch>("/api/update/measurement",
      { confirmed_estimate_usd: confirmed }),
    onSettled: () => void client.invalidateQueries({ queryKey: key }),
  });
}
