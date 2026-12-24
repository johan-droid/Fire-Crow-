import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readAppCorpus } from './source-corpus.js';

// Static a11y guards for the refactored console inspector & findings explorer.
const app = readAppCorpus();

describe('inspector modal keyboard support', () => {
  it('exposes a dialog with an Escape handler and an autofocused close', () => {
    assert.ok(app.includes('role="dialog"'), 'dialog role missing');
    assert.ok(app.includes("e.key === 'Escape'"), 'Escape handler missing');
    assert.ok(app.includes('autoFocus'), 'autofocused Close missing');
  });
  it('traps Tab within the open dialog and hands focus back on close', () => {
    assert.ok(app.includes("e.key !== 'Tab'"), 'Tab handler missing');
    assert.ok(
      app.includes('[role="dialog"][aria-modal="true"]'),
      'open-dialog resolution missing',
    );
    assert.ok(app.includes('lastOutsideFocusRef'), 'focus restore on close missing');
  });
  it('announces async errors as alerts', () => {
    const alerts = (app.match(/className="error-box" role="alert"/g) ?? []).length;
    assert.ok(alerts >= 3, `expected modal/report/narrative alerts, found ${alerts}`);
  });
  it('labels the explorer controls', () => {
    assert.ok(app.includes('aria-label="Search findings"'), 'search label missing');
    assert.ok(
      app.includes('aria-label="Filter by severity"') || app.includes('triggerLabel="Filter by severity"'),
      'filter label missing',
    );
  });
});
