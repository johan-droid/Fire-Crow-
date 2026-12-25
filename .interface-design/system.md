# Fire Crow Design System

## Overview
This document defines the locked design system for Fire Crow's security SaaS dashboard.
All UI components must reference CSS custom properties from `src/styles/tokens.css`.

## Spacing Rhythm
- **Base unit:** 4px
- **Scale:** 4, 8, 12, 16, 20, 24, 32, 40, 48, 64
- **Gap patterns:** `gap: 8px` (tight), `gap: 12px` (default), `gap: 20px` (loose)

## Card Geometry
- **Border:** 1px solid `var(--dash-border)`
- **Radius:** `var(--dash-radius)` (8px)
- **Padding:** 20-24px default, 12-16px compact
- **Background:** `var(--dash-card)` for primary, `var(--dash-elev)` for elevated

## Button Heights
- **Default:** 36px (padding: 8px 16px)
- **Small:** 28px (padding: 6px 12px)
- **Large:** 44px (padding: 10px 24px)
- **Icon button:** 32px × 32px

## Typography Scale
- **Display:** clamp(1.9rem, 3vw, 2.5rem) - Page titles
- **H1:** 1.5rem (24px) - Section titles
- **H2:** 1.125rem (18px) - Panel titles
- **H3:** 1rem (16px) - Card titles
- **Body:** 0.9375rem (15px) - Default text
- **Small:** 0.8125rem (13px) - Secondary text
- **Micro:** 0.75rem (12px) - Labels, badges
- **Mono:** `var(--font-mono)` for file paths, hashes, call-graph symbols

## Numeric Display
- **Metrics:** `font-variant-numeric: tabular-nums` for all numbers
- **Timestamps:** `tabular-nums` + relative time format
- **File paths:** `font-family: var(--font-mono)`, truncated with ellipsis

## Color Tokens (Semantic)
### Surfaces
- `--dash-bg`: Canvas background (#0a0e14)
- `--dash-surface`: Default surface (#111620)
- `--dash-card`: Card background (#111620)
- `--dash-elev`: Elevated surface (#18202c)
- `--dash-border`: Default border (#1e2632)

### Text
- `--dash-text`: Primary text (#f1f5f9)
- `--dash-text-2`: Secondary text (#94a3b8)
- `--dash-text-3`: Muted text (#64748b)

### Severity Colors
- `--sev-critical`: #EF4444 (Critical findings)
- `--sev-high`: #FF7849 (High findings)
- `--sev-medium`: #F59E0B (Medium findings)
- `--sev-low`: #38BDF8 (Low findings)

### Status Colors
- `--status-reachable`: #EF4444 (Reachable finding)
- `--status-unreachable`: #64748b (Unreachable finding)
- `--dash-health`: #10b981 (Success/healthy)
- `--dash-warn`: #eab308 (Warning)
- `--dash-crit`: #ef4444 (Error/critical)
- `--dash-info`: #38bdf8 (Info/running)

### Brand
- `--dash-accent`: #ea580c (Primary action)
- `--dash-accent-hover`: #f59e0b (Hover state)

## Z-Index Layers
- Base content: 0
- Dropdowns: 100
- Modals: 200
- Toast stack: 300
- Tour overlay: 400

## Responsive Breakpoints
- Desktop: ≥961px (with left rail)
- Tablet: 601-960px (top nav)
- Mobile: ≤600px (stacked layout)

## Accessibility
- Focus ring: 3px solid `var(--dash-accent)`, offset 2px
- Color contrast: AA minimum (4.5:1 for text)
- Interactive elements: minimum 44px touch target
- Reduced motion: respect `prefers-reduced-motion`

## Chart Styling
- Use Recharts with custom dark theme
- Tooltip background: `var(--dash-elev)`
- Grid lines: `rgba(255, 255, 255, 0.06)`
- Axis text: `var(--dash-text-3)`
- Series colors: severity palette

## Graph Visualization (@xyflow/react)
- Node background: `var(--dash-card)`
- Node border: `var(--dash-border)`
- Selected node: `var(--dash-accent)` border
- Edge color: `var(--dash-text-3)`
- Active edge: `var(--dash-accent)`
