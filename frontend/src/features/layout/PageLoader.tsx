import { useId } from 'react';
import { BrandMark } from '../../BrandMark';

export type PageLoaderVariant = 'fullscreen' | 'inline' | 'overlay' | 'compact';

interface PageLoaderProps {
  label: string;
  variant?: PageLoaderVariant;
  showBrand?: boolean;
}

/**
 * Smooth Obsidian Blue loading indicator for route transitions, session checks,
 * OAuth handshakes, lazy modals, and async panels.
 *
 * Uses the native indeterminate `<progress>` element so assistive technologies
 * announce busy state semantically without custom ARIA spinner hacks.
 */
export function PageLoader({
  label,
  variant = 'inline',
  showBrand = variant === 'fullscreen',
}: PageLoaderProps) {
  const labelId = useId();

  if (variant === 'fullscreen') {
    return (
      <div className="shell fc-page-loader-screen">
        <div className="fc-page-loader-card" role="status" aria-live="polite">
          {showBrand && (
            <div className="fc-page-loader-brand">
              <BrandMark size={24} />
              <span>Fire Crow</span>
            </div>
          )}
          <progress className="fc-spinner" aria-labelledby={labelId} />
          <span id={labelId} className="fc-page-loader-label">
            {label}
          </span>
        </div>
      </div>
    );
  }

  if (variant === 'overlay') {
    return (
      <div className="modal-backdrop fc-page-loader-overlay" role="status" aria-live="polite">
        <div className="fc-page-loader-pill">
          <progress className="fc-spinner is-sm" aria-labelledby={labelId} />
          <span id={labelId} className="fc-page-loader-label">
            {label}
          </span>
        </div>
      </div>
    );
  }

  if (variant === 'compact') {
    return (
      <div className="fc-page-loader-compact" role="status" aria-live="polite">
        <progress className="fc-spinner is-md" aria-labelledby={labelId} />
        <span id={labelId} className="fc-page-loader-label">
          {label}
        </span>
      </div>
    );
  }

  return (
    <div className="fc-page-loader-inline" role="status" aria-live="polite">
      <progress className="fc-spinner is-md" aria-labelledby={labelId} />
      <span id={labelId} className="fc-page-loader-label">
        {label}
      </span>
    </div>
  );
}
