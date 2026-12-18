import type { components } from "../../api/schema";

export type WindowData = components["schemas"]["KvReuseWindow"];
export type Item = components["schemas"]["KvReuseItem"];

const timestamp = (row: Item) => Date.parse(row.recorded_at);
const cross = (row: Item) => (row.cross_principal_blocks ?? 0) > 0;
const hasCounts = (row: Item) => row.same_principal_blocks != null &&
  row.cross_principal_blocks != null && row.source_unknown_blocks != null;
const totalBlocks = (row: Item) => (row.same_principal_blocks ?? 0) +
  (row.cross_principal_blocks ?? 0) + (row.source_unknown_blocks ?? 0);

function totals(rows: Item[], partial: boolean) {
  const measured = rows.filter(hasCounts);
  const shared = measured.filter(cross);
  const isolated = measured.filter(r => r.cache_isolation_applied === true);
  const uncertain = partial || measured.length !== rows.length || measured.some(r => r.source_unknown_blocks !== 0);
  return {
    requests: rows.length,
    unknown: measured.reduce((s, r) => s + (r.source_unknown_blocks ?? 0), 0),
    blocks: measured.reduce((s, r) => s + totalBlocks(r), 0),
    reused: measured.filter(r => totalBlocks(r) > 0).length,
    shared: shared.length,
    accounts: new Set(shared.map(row => row.principal_id)).size,
    last: shared.at(0)?.recorded_at,
    isolated: isolated.length,
    isolatedCross: isolated.filter(cross).length,
    uncertain,
    isolationUnknown: uncertain || measured.some(r => r.cache_isolation_applied == null),
  };
}

export function summarize(data: WindowData) {
  const rows = [...data.items].sort((a, b) => timestamp(b) - timestamp(a));
  const partial = data.truncated || data.incomplete;
  const groups = new Map<string | null, Item[]>();
  const start = Date.parse(data.since), end = Date.parse(data.until);
  const bins = Array.from({ length: Math.ceil((end - start) / 60000) }, () => [] as Item[]);
  for (const row of rows) {
    const department = row.department ?? null;
    if (!groups.has(department)) groups.set(department, []);
    groups.get(department)!.push(row);
    const index = Math.min(bins.length - 1, Math.floor((timestamp(row) - start) / 60000));
    bins[index].push(row);
  }
  const points = bins.map((items, index) => {
    const bin = totals(items, partial);
    const present = (n: number) => items.length && (!bin.uncertain || n > 0) ? n : null;
    return { start: start + index * 60000, blocks: present(bin.blocks), shared: present(bin.shared) };
  });
  return {
    ...totals(rows, partial), partial, points,
    departments: Array.from(groups, ([name, items]) => ({ name, ...totals(items, partial) })),
    history: rows.filter(row => hasCounts(row) && cross(row)),
  };
}
