/** Pure pagination math for console lists. No data is invented — callers pass
 *  their real filtered rows and get back the clamped slice for the page. */

export interface PageSlice<T> {
  rows: T[];
  page: number;
  pageCount: number;
  /** 1-based index of the first row on this page (0 when there are no rows). */
  start: number;
  /** 1-based index of the last row on this page (0 when there are no rows). */
  end: number;
}

export function paginate<T>(rows: readonly T[], page: number, pageSize: number): PageSlice<T> {
  const size = Math.max(1, Math.floor(pageSize) || 1);
  const total = rows.length;
  const pageCount = Math.max(1, Math.ceil(total / size));
  const safePage = Math.min(Math.max(1, Math.floor(page) || 1), pageCount);
  const offset = (safePage - 1) * size;
  const slice = rows.slice(offset, offset + size);
  return {
    rows: slice,
    page: safePage,
    pageCount,
    start: total === 0 ? 0 : offset + 1,
    end: total === 0 ? 0 : offset + slice.length,
  };
}

export type PageItem = number | 'gap';

/** Page numbers with at most one ellipsis on each side, always keeping the
 *  first, last, and current page visible and in order. */
export function pageItems(page: number, pageCount: number): PageItem[] {
  const total = Math.max(1, Math.floor(pageCount) || 1);
  const current = Math.min(Math.max(1, Math.floor(page) || 1), total);
  if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);

  const windowStart = Math.max(2, current - 1);
  const windowEnd = Math.min(total - 1, current + 1);
  const items: PageItem[] = [1];
  if (windowStart > 2) items.push('gap');
  for (let p = windowStart; p <= windowEnd; p += 1) items.push(p);
  if (windowEnd < total - 1) items.push('gap');
  items.push(total);
  return items;
}
