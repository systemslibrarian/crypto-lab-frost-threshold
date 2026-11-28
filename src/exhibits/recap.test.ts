import { describe, expect, it } from 'vitest';
import { FrostStateManager } from '../ui/state';
import { renderRecap } from './recap';

describe('signing recap scope', () => {
  it('distinguishes the normal protocol from the browser dealer and records', () => {
    const html = renderRecap(new FrostStateManager().value);
    expect(html).toContain('signing and aggregation steps do not reconstruct');
    expect(html).toContain('gives all shares to one page');
    expect(html).toContain('signature has no signer list');
    expect(html).toContain('signing transcripts can still identify participants');
  });
});
