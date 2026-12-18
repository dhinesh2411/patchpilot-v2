import type { ReactNode } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";

export type Column<T> = {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
  sortable?: boolean;
  align?: "start" | "end";
  width?: string;
};
export type Sort = { key: string; dir: "asc" | "desc" };

/** Accessible table with sortable headers, empty/loading states and pagination. */
export function DataTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  sort,
  onSort,
  loading,
  empty,
  page,
}: {
  caption: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  sort?: Sort;
  onSort?: (s: Sort) => void;
  loading?: boolean;
  empty?: ReactNode;
  page?: { offset: number; limit: number; total: number; onPage: (offset: number) => void };
}) {
  return (
    <div className="datatable" aria-busy={loading || undefined}>
      <div className="datatable-scroll">
        <table>
          <caption className="sr-only">{caption}</caption>
          <thead>
            <tr>
              {columns.map((c) => {
                const active = sort?.key === c.key;
                const Icon = !active ? ArrowUpDown : sort?.dir === "asc" ? ArrowUp : ArrowDown;
                return (
                  <th
                    key={c.key}
                    scope="col"
                    style={c.width ? { width: c.width } : undefined}
                    data-align={c.align}
                    aria-sort={active ? (sort?.dir === "asc" ? "ascending" : "descending") : undefined}
                  >
                    {c.sortable && onSort ? (
                      <button
                        type="button"
                        className="th-sort"
                        onClick={() =>
                          onSort({ key: c.key, dir: active && sort?.dir === "desc" ? "asc" : "desc" })
                        }
                      >
                        {c.header}
                        <Icon size={13} aria-hidden="true" />
                      </button>
                    ) : (
                      c.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {loading && !rows.length
              ? Array.from({ length: 6 }, (_, i) => (
                  <tr key={i} className="row-skeleton" aria-hidden="true">
                    {columns.map((c) => (
                      <td key={c.key}>
                        <span className="skeleton" />
                      </td>
                    ))}
                  </tr>
                ))
              : rows.map((r) => (
                  <tr key={rowKey(r)}>
                    {columns.map((c) => (
                      <td key={c.key} data-align={c.align} data-label={c.header}>
                        {c.render(r)}
                      </td>
                    ))}
                  </tr>
                ))}
          </tbody>
        </table>
        {!loading && !rows.length && <div className="datatable-empty">{empty ?? "No records."}</div>}
      </div>
      {page && page.total > 0 && (
        <nav className="datatable-pager" aria-label="Pagination">
          <span>
            {page.offset + 1}–{Math.min(page.total, page.offset + page.limit)} of {page.total}
          </span>
          <button
            type="button"
            className="btn-ghost"
            disabled={page.offset === 0}
            onClick={() => page.onPage(Math.max(0, page.offset - page.limit))}
          >
            Previous
          </button>
          <button
            type="button"
            className="btn-ghost"
            disabled={page.offset + page.limit >= page.total}
            onClick={() => page.onPage(page.offset + page.limit)}
          >
            Next
          </button>
        </nav>
      )}
    </div>
  );
}
