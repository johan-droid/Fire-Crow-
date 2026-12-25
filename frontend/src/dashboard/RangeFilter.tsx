import type { CSSProperties } from 'react';

export interface RangeFilterProps {
  id: string;
  label: string;
  value: number;
  /** Human-readable current value, exposed to assistive tech and shown in
   *  ordinary DOM content (never generated content on the slider itself). */
  valueText: string;
  onChange: (value: number) => void;
  min?: number;
  max?: number;
  step?: number;
  className?: string;
}

/**
 * Native range input with a synced custom-property fill. Native keyboard,
 * pointer, and touch behavior stay intact; the synced `--control-value` drives
 * the WebKit/Blink active track (Firefox uses `::-moz-range-progress`).
 */
export function RangeFilter({
  id,
  label,
  value,
  valueText,
  onChange,
  min = 0,
  max = 10,
  step = 0.5,
  className = '',
}: RangeFilterProps) {
  const style = {
    '--control-value': value,
    '--attr-min': min,
    '--attr-max': max,
  } as CSSProperties;

  return (
    <div className={`fc-range-filter ${className}`.trim()}>
      <label htmlFor={id} className="fc-range-label">
        {label}
      </label>
      <input
        id={id}
        type="range"
        className="fc-range-input"
        min={min}
        max={max}
        step={step}
        value={value}
        style={style}
        onChange={(e) => onChange(Number(e.target.value))}
        aria-valuetext={valueText}
      />
      <output htmlFor={id} className="fc-range-value">
        {valueText}
      </output>
    </div>
  );
}

export default RangeFilter;
