import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useMatch } from "react-router-dom";
import { Pagination, usePagination } from "./Pagination";
import s from "./ui.module.css";

export type Column<T> = {
  id: string;
  header: string;
  cell: (row: T) => ReactNode;
  /** 정렬 값. 없으면 이 열은 정렬하지 않는다. null은 항상 뒤로 간다. */
  sort?: (row: T) => string | number | boolean | null | undefined;
  hidden?: boolean;
  numeric?: boolean;
};

type Props<T> = {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedKey?: string | null;
  initialSort?: { id: string; dir: "asc" | "desc" };
  pageParam?: string;
  storageKey?: string;
  empty?: ReactNode;
  toolbar?: ReactNode;
  rowDetail?: (row: T) => ReactNode;
};

function readHidden(key: string | undefined, fallback: string[]): string[] {
  if (!key) return fallback;
  try {
    const raw = localStorage.getItem(`cols:${key}`);
    const value: unknown = raw && JSON.parse(raw);
    return Array.isArray(value) && value.every(id => typeof id === "string") ? value : fallback;
  } catch {
    return fallback;
  }
}

/** 정렬·열 숨기기·페이지 크기·페이지 이동을 지원하는 표. */
export function DataTable<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  selectedKey,
  initialSort,
  pageParam = "page",
  storageKey,
  empty,
  toolbar,
  rowDetail,
}: Props<T>) {
  const [sort, setSort] = useState(initialSort ?? null);
  const defaults = columns.filter(c => c.hidden).map(c => c.id);
  const [hidden, setHidden] = useState<string[]>(() => {
    const value = readHidden(storageKey, defaults);
    return columns.every(c => value.includes(c.id)) ? defaults : value;
  });
  const [menu, setMenu] = useState(false);
  const updateScreen = useMatch("/update/*");
  const menuRef = useRef<HTMLDivElement>(null);
  const toggleRef = useRef<HTMLButtonElement>(null);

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

  const pagination = usePagination(sorted.length, pageParam);
  const visible = sorted.slice(pagination.start, pagination.end);
  const shown = columns.filter((c) => !hidden.includes(c.id));

  const toggleSort = (c: Column<T>) => {
    if (!c.sort) return;
    setSort((prev) => (prev?.id === c.id ? { id: c.id, dir: prev.dir === "asc" ? "desc" : "asc" } : { id: c.id, dir: "desc" }));
    pagination.setPage(1);
  };

  return (
    <div className="stack" style={{ gap: 8, minWidth: 0 }}>
      <div className="row">
        <div className="grow row wrap">{toolbar}</div>
        <div className={s.colMenu} ref={menuRef} onKeyDown={(event) => {
          if (event.key === "Escape" && menu) {
            event.stopPropagation();
            setMenu(false);
            toggleRef.current?.focus();
          }
        }}>
          <button ref={toggleRef} className="btn btn-small" type="button" onClick={() => setMenu((m) => !m)} aria-expanded={menu}>
            {updateScreen ? `열 ${shown.length}/${columns.length}` : "열 선택"}
          </button>
          {menu && (
            <div className={s.colMenuList} role="group" aria-label="표시할 열">
              {columns.map((c) => (
                <label key={c.id}>
                  <input
                    type="checkbox"
                    disabled={shown.length === 1 && shown[0].id === c.id}
                    checked={!hidden.includes(c.id)}
                    onChange={(e) => setHidden((h) => (e.target.checked ? h.filter((x) => x !== c.id) : [...h, c.id]))}
                  />
                  {c.header}
                </label>
              ))}
              <button className="btn btn-small" type="button" onClick={() => setHidden(defaults)}>기본 열 복원</button>
            </div>
          )}
        </div>
      </div>
      <div className={s.tableWrap} tabIndex={0} role="region" aria-label="데이터 표">
        <table className={`${s.table} ${onRowClick ? s.clickable : ""}`}>
          <thead>
            <tr>
              {shown.map((c) => (
                <th key={c.id} className={c.numeric ? s.num : undefined} aria-sort={sort?.id === c.id ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}>
                  {c.sort ? (
                    <button type="button" onClick={() => toggleSort(c)}>
                      {c.header}
                      {sort?.id === c.id ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}
                    </button>
                  ) : (
                    c.header
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.length === 0 ? (
              <tr>
                <td colSpan={shown.length || 1}>{empty ?? <span className="muted">항목 없음</span>}</td>
              </tr>
            ) : (
              visible.map((row) => {
                const key = rowKey(row);
                const detail = rowDetail?.(row);
                return (
                  <Fragment key={key}>
                  <tr
                    aria-selected={onRowClick ? selectedKey === key : undefined}
                    className={selectedKey === key ? s.selected : undefined}
                    onClick={onRowClick ? (e) => {
                      if (e.target instanceof Element && e.target.closest("a,button,input,select,textarea,summary")) return;
                      onRowClick(row);
                    } : undefined}
                    tabIndex={onRowClick ? 0 : undefined}
                    onKeyDown={onRowClick ? (e) => {
                      if (e.target !== e.currentTarget || (e.key !== "Enter" && e.key !== " ")) return;
                      e.preventDefault();
                      onRowClick(row);
                    } : undefined}
                  >
                    {shown.map((c) => (
                      <td key={c.id} data-column={c.id} data-label={c.header} className={c.numeric ? s.num : undefined}>{c.cell(row)}</td>
                    ))}
                  </tr>
                    {detail != null && <tr data-row-detail="">
                      <td colSpan={shown.length || 1}>{detail}</td>
                    </tr>}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
      <Pagination state={pagination} />
    </div>
  );
}
