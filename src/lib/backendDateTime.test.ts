import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { toIsoString } from './backendDateTime';

describe('backend datetime normalization', () => {
  it('treats timezone-less backend ISO timestamps as UTC', () => {
    assert.equal(toIsoString('2026-08-28T03:38:03.703071'), '2026-08-28T03:38:03.703Z');
  });

  it('preserves timestamps that already carry an explicit offset', () => {
    assert.equal(toIsoString('2026-08-28T05:38:03.703+02:00'), '2026-08-28T03:38:03.703Z');
  });
});
