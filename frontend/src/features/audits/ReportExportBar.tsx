import { Download, Mail } from 'lucide-react';
import type { ReportFormat } from '../../api/client';

interface ReportExportBarProps {
  disabled: boolean;
  downloading: ReportFormat | null;
  onDownload: (format: ReportFormat) => void;
  onEmail?: () => void;
  emailBusy?: boolean;
}

export function ReportExportBar({
  disabled,
  downloading,
  onDownload,
  onEmail,
  emailBusy,
}: ReportExportBarProps) {
  return (
    <div className="sv-export-bar" data-testid="report-export-bar" data-tour="report-export">
      <button
        type="button"
        className="fc-btn fc-btn-secondary fc-btn-sm"
        disabled={disabled || downloading !== null}
        onClick={() => onDownload('sarif')}
      >
        <Download size={14} aria-hidden="true" />
        {downloading === 'sarif' ? 'Exporting…' : 'SARIF 2.1.0'}
      </button>
      <button
        type="button"
        className="fc-btn fc-btn-secondary fc-btn-sm"
        disabled={disabled || downloading !== null}
        onClick={() => onDownload('json')}
      >
        <Download size={14} aria-hidden="true" />
        {downloading === 'json' ? 'Exporting…' : 'JSON'}
      </button>
      <button
        type="button"
        className="fc-btn fc-btn-secondary fc-btn-sm"
        disabled={disabled || downloading !== null}
        onClick={() => onDownload('markdown')}
      >
        <Download size={14} aria-hidden="true" />
        {downloading === 'markdown' ? 'Exporting…' : 'Markdown'}
      </button>
      <button
        type="button"
        className="fc-btn fc-btn-secondary fc-btn-sm"
        disabled={disabled || downloading !== null}
        onClick={() => onDownload('html')}
      >
        <Download size={14} aria-hidden="true" />
        {downloading === 'html' ? 'Exporting…' : 'HTML'}
      </button>
      <button
        type="button"
        className="fc-btn fc-btn-secondary fc-btn-sm"
        disabled={disabled || downloading !== null}
        onClick={() => onDownload('sbom')}
      >
        <Download size={14} aria-hidden="true" />
        {downloading === 'sbom' ? 'Exporting…' : 'CycloneDX SBOM'}
      </button>
      {onEmail && (
        <button
          type="button"
          className="fc-btn fc-btn-secondary fc-btn-sm"
          disabled={disabled || emailBusy}
          onClick={onEmail}
        >
          <Mail size={14} aria-hidden="true" />
          {emailBusy ? 'Sending…' : 'Email report'}
        </button>
      )}
    </div>
  );
}
