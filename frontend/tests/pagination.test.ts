import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { pageItems, paginate } from '../src/dashboard/pagination.js';

describe('paginate', () => {
  const rows = Array.from({ length: 23 }, (_, i) => i + 1);

  it('slices real rows into 1-based pages with honest ranges', () => {
    const first = paginate(rows, 1, 10);
    assert.deepEqual(first.rows, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert.equal(first.page, 1);
    assert.equal(first.pageCount, 3);
    assert.equal(first.start, 1);
    assert.equal(first.end, 10);

    const last = paginate(rows, 3, 10);
    assert.deepEqual(last.rows, [21, 22, 23]);
    assert.equal(last.start, 21);
    assert.equal(last.end, 23);
  });

  it('clamps out-of-range pages instead of rendering an empty slice', () => {
    assert.equal(paginate(rows, 99, 10).page, 3);
    assert.equal(paginate(rows, 0, 10).page, 1);
    assert.equal(paginate(rows, -4, 10).page, 1);
  });

  it('handles empty and single-page lists', () => {
    const empty = paginate([], 4, 10);
    assert.deepEqual(empty.rows, []);
    assert.equal(empty.page, 1);
    assert.equal(empty.pageCount, 1);
    assert.equal(empty.start, 0);
    assert.equal(empty.end, 0);

    const small = paginate(rows.slice(0, 3), 2, 10);
    assert.deepEqual(small.rows, [1, 2, 3]);
    assert.equal(small.page, 1);
    assert.equal(small.pageCount, 1);
    assert.equal(small.start, 1);
    assert.equal(small.end, 3);
  });
});

describe('pageItems', () => {
  it('returns every number for short page ranges', () => {
    assert.deepEqual(pageItems(1, 1), [1]);
    assert.deepEqual(pageItems(3, 7), [1, 2, 3, 4, 5, 6, 7]);
  });

  it('keeps first, last, and current neighbors with gaps for long ranges', () => {
    assert.deepEqual(pageItems(1, 12), [1, 2, 'gap', 12]);
    assert.deepEqual(pageItems(6, 12), [1, 'gap', 5, 6, 7, 'gap', 12]);
    assert.deepEqual(pageItems(12, 12), [1, 'gap', 11, 12]);
  });
});
