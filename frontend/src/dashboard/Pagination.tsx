import { ChevronLeft, ChevronRight } from 'lucide-react';
import { pageItems } from './pagination';

export interface PaginationProps {
  page: number;
  pageCount: number;
  totalItems: number;
  start: number;
  end: number;
  /** Singular noun for the displayed rows, e.g. "audit" or "finding". */
  itemName: string;
  ariaLabel: string;
  onPageChange: (page: number) => void;
}

/**
 * Page controls over real rows: the summary announces the visible range and
 * every page button is a real button with aria-current on the active page.
 */
export function Pagination({
  page,
  pageCount,
  totalItems,
  start,
  end,
  itemName,
  ariaLabel,
  onPageChange,
}: PaginationProps) {
  if (totalItems === 0) return null;
  const items = pageItems(page, pageCount);
  const safePage = Math.min(Math.max(1, page), Math.max(1, pageCount));

  return (
    <nav className="fc-pagination" aria-label={ariaLabel}>
      <p className="fc-pagination-summary" aria-live="polite">
        Showing <strong>{start}–{end}</strong> of <strong>{totalItems}</strong> {itemName}
        {totalItems === 1 ? '' : 's'}
      </p>

      <div className="fc-pagination-controls">
        <button
          type="button"
          className="fc-page-btn fc-page-step"
          onClick={() => onPageChange(Math.max(1, safePage - 1))}
          disabled={safePage <= 1}
          aria-label="Previous page"
        >
          <ChevronLeft size={15} aria-hidden="true" />
        </button>

        {items.map((item, index) =>
          item === 'gap' ? (
            <span key={`gap-${index}`} className="fc-page-gap" aria-hidden="true">
              …
            </span>
          ) : (
            <button
              key={item}
              type="button"
              className="fc-page-btn"
              aria-current={item === safePage ? 'page' : undefined}
              aria-label={`Page ${item}`}
              onClick={() => onPageChange(item)}
            >
              {item}
            </button>
          ),
        )}

        <button
          type="button"
          className="fc-page-btn fc-page-step"
          onClick={() => onPageChange(Math.min(pageCount, safePage + 1))}
          disabled={safePage >= pageCount}
          aria-label="Next page"
        >
          <ChevronRight size={15} aria-hidden="true" />
        </button>
      </div>
    </nav>
  );
}

export default Pagination;
