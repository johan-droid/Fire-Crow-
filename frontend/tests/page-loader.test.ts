import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const loaderSrc = readFileSync(resolve(root, 'src/features/layout/PageLoader.tsx'), 'utf8');
const loaderCss = readFileSync(resolve(root, 'src/styles/page-loader.css'), 'utf8');
const indexCss = readFileSync(resolve(root, 'src/index.css'), 'utf8');
const appSrc = readFileSync(resolve(root, 'src/App.tsx'), 'utf8');
const overviewSrc = readFileSync(resolve(root, 'src/features/overview/OverviewView.tsx'), 'utf8');

describe('PageLoader component & styles', () => {
  it('uses native indeterminate <progress> without a value attribute', () => {
    assert.ok(loaderSrc.includes('<progress'), 'expected native <progress> element');
    assert.ok(!/progress[^>]*value=/.test(loaderSrc), 'indeterminate spinner must omit value=');
    assert.ok(loaderSrc.includes('aria-labelledby={labelId}'), 'spinner must reference visible label');
  });

  it('supports fullscreen, inline, overlay, and compact variants', () => {
    for (const v of ['fullscreen', 'inline', 'overlay', 'compact']) {
      assert.ok(loaderSrc.includes(`'${v}'`), `missing variant ${v}`);
    }
  });

  it('imports page-loader.css globally from index.css', () => {
    assert.ok(indexCss.includes("@import './styles/page-loader.css';"));
  });

  it('follows Obsidian Blue tokens, reduced-motion, forced-colors, and border-area fallback', () => {
    assert.ok(loaderCss.includes('@property --arc-start'), 'missing @property --arc-start');
    assert.ok(loaderCss.includes('background-clip: border-area'), 'missing border-area ring clip');
    assert.ok(
      loaderCss.includes('@supports not (background-clip: border-area)'),
      'missing mask-image fallback for border-area',
    );
    assert.ok(loaderCss.includes('@media (forced-colors: active)'), 'missing forced-colors mode');
    assert.ok(loaderCss.includes('@media (prefers-reduced-motion: reduce)'), 'missing reduced-motion rule');
    assert.ok(loaderCss.includes('@media (prefers-reduced-motion: no-preference)'), 'missing opt-in entrance');
    assert.ok(loaderCss.includes('var(--dash-accent'), 'must use Obsidian Blue accent token');
  });

  it('guards skeleton shimmer behind prefers-reduced-motion: no-preference', () => {
    const skelIdx = indexCss.indexOf('.skeleton-row {');
    assert.ok(skelIdx >= 0, 'missing .skeleton-row');
    const block = indexCss.slice(skelIdx, skelIdx + 600);
    assert.ok(block.includes('@media (prefers-reduced-motion: no-preference)'));
  });

  it('wires PageLoader into App auth, shell, route, and modal loading states', () => {
    assert.ok(appSrc.includes('Completing sign-in…'));
    assert.ok(appSrc.includes('Checking session…'));
    assert.ok(appSrc.includes('Loading console…'));
    assert.ok(appSrc.includes('Loading workspace…'));
    assert.ok(appSrc.includes('<PageLoader variant="overlay"'));
  });

  it('wires compact PageLoader into Overview chart suspense and telemetry loading', () => {
    assert.ok(overviewSrc.includes('<PageLoader variant="compact" label="Loading chart…"'));
    assert.ok(overviewSrc.includes('<PageLoader variant="compact" label="Loading history…"'));
    assert.ok(overviewSrc.includes('<PageLoader variant="compact" label="Loading findings…"'));
    assert.ok(overviewSrc.includes('<PageLoader variant="compact" label="Loading scanner runs…"'));
  });
});
