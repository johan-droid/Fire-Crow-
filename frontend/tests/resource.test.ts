import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { failedResource, loadingResource, readyResource, resourceData } from '../src/api/resource.js';

describe('remote resource state', () => {
  it('keeps loading and a successful empty collection distinct', () => {
    const loading = loadingResource<string[]>();
    const empty = readyResource<string[]>([]);

    assert.equal(loading.status, 'loading');
    assert.equal(resourceData(loading), undefined);
    assert.equal(empty.status, 'ready');
    assert.deepEqual(resourceData(empty), []);
  });

  it('retains the last valid response when a refresh fails', () => {
    const current = readyResource(['org/repo']);
    const failed = failedResource(current, 'GitHub is temporarily unavailable.');

    assert.deepEqual(failed, {
      status: 'error',
      message: 'GitHub is temporarily unavailable.',
      previous: ['org/repo'],
    });
    assert.deepEqual(resourceData(failed), ['org/repo']);
  });

  it('does not manufacture an empty result when the first request fails', () => {
    const failed = failedResource(loadingResource<string[]>(), 'Request failed.');

    assert.deepEqual(failed, { status: 'error', message: 'Request failed.' });
    assert.equal(resourceData(failed), undefined);
  });
});
