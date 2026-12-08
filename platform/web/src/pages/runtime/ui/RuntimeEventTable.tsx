import { Table } from "@mantine/core";
import { useEffect, useMemo, useRef, useState } from "react";
import { Pagination, usePagination } from "../../../components/Pagination";
import type { Column } from "../../../components/DataTable";
import shared from "../../../components/ui.module.css";
import s from "./mantine-runtime.module.css";

type Props<T> = {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedKey?: string | null;
  initialSort?: { id: string; dir: "asc" | "desc" };
  storageKey?: string;
};

function readHidden(key: string | undefined, fallback: string[]): string[] {
  if (!key) return fallback;
  try {
    const raw = localStorage.getItem(`cols:${key}`);
    return raw ? (JSON.parse(raw) as string[]) : fallback;
  } catch {
    return fallback;
  }
}

/** 정렬·열 숨기기·페이지 크기·페이지 이동을 지원하는 표. */
export function RuntimeEventTable<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  selectedKey,
  initialSort,
  storageKey,
}: Props<T>) {
  const [sort, setSort] = useState(initialSort ?? null);
  const [hidden, setHidden] = useState<string[]>(() =>
    readHidden(storageKey, columns.filter((c) => c.hidden).map((c) => c.id)),
  );
  const [menu, setMenu] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!storageKey) return;
    try {
      localStorage.setItem(`cols:${storageKey}`, JSON.stringify(hidden));
    } catch {
      /* 저장 못 해도 화면은 동작한다 */
    }
  }, [hidden, storageKey]);

  useEffect(() => {
    if (!menu) return;
    const close = (e: MouseEvent) => {
      if (!menuRef.current?.contains(e.target as Node)) setMenu(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [menu]);

  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.id === sort.id);
    if (!col?.sort) return rows;
    const get = col.sort;
    const dir = sort.dir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      const x = get(a);
      const y = get(b);
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return x < y ? -dir : x > y ? dir : 0;
    });
  }, [rows, sort, columns]);

  const pagination = usePagination(sorted.length, "page");
  const visible = sorted.slice(pagination.start, pagination.end);
  const shown = columns.filter((c) => !hidden.includes(c.id));

  const toggleSort = (c: Column<T>) => {
    if (!c.sort) return;
    setSort((prev) => (prev?.id === c.id ? { id: c.id, dir: prev.dir === "asc" ? "desc" : "asc" } : { id: c.id, dir: "desc" }));
    pagination.setPage(1);
  };

  return (
    <div className={s.section}>
      <div className="row">
        <div className={`${shared.colMenu} ${s.columnControls}`} ref={menuRef}>
          <button className="btn btn-small" type="button" onClick={() => setMenu((m) => !m)} aria-expanded={menu}>
            열 {shown.length}/{columns.length}
          </button>
          {menu && (
            <div className={shared.colMenuList} role="menu">
              {columns.map((c) => (
                <label key={c.id}>
                  <input
                    type="checkbox"
                    checked={!hidden.includes(c.id)}
                    onChange={(e) => setHidden((h) => (e.target.checked ? h.filter((x) => x !== c.id) : [...h, c.id]))}
                  />
                  {c.header}
                </label>
              ))}
            </div>
          )}
        </div>
      </div>
      <div className={shared.tableWrap}>
        <Table withTableBorder highlightOnHover verticalSpacing="xs" horizontalSpacing="sm" className={s.table} aria-label="사건 목록">
          <Table.Thead>
            <Table.Tr>
              {shown.map((c) => (
                <Table.Th key={c.id} aria-sort={sort?.id === c.id ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}>
                  {c.sort ? (
                    <button type="button" onClick={() => toggleSort(c)}>
                      {c.header}
                      {sort?.id === c.id ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}
                    </button>
                  ) : (
                    c.header
                  )}
                </Table.Th>
              ))}
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {visible.length === 0 ? (
              <Table.Tr>
                <Table.Td colSpan={shown.length || 1}><span className="muted">항목 없음</span></Table.Td>
              </Table.Tr>
            ) : (
              visible.map((row) => {
                const key = rowKey(row);
                return (
                  <Table.Tr
                    key={key}
                    className={selectedKey === key ? s.tableSelected : onRowClick ? s.clickable : undefined}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    tabIndex={onRowClick ? 0 : undefined}
                    onKeyDown={onRowClick ? (e) => e.key === "Enter" && onRowClick(row) : undefined}
                  >
                    {shown.map((c) => (
                      <Table.Td key={c.id}>{c.cell(row)}</Table.Td>
                    ))}
                  </Table.Tr>
                );
              })
            )}
          </Table.Tbody>
        </Table>
      </div>
      <Pagination state={pagination} />
    </div>
  );
}
