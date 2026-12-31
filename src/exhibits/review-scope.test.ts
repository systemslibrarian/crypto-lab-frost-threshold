import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { FrostStateManager } from '../ui/state';
import { renderAggregateExhibit } from './aggregate';
import { renderAttacksExhibit } from './attacks-view';

describe('student-accuracy review boundaries', () => {
  it('scopes encoding compatibility without claiming full signer privacy', () => {
    const html = renderAggregateExhibit(new FrostStateManager().value, false, false, null);
    expect(html).toContain('same 64-byte encoding and verifier interface');
    expect(html).toContain('does not prove a formal privacy game');
    expect(html).not.toContain('nobody can tell a group was involved');
    expect(html).not.toContain('No verifier can tell a group was involved');
  });

  it('separates complete pair reuse from partial reuse and message capacity', () => {
    const html = renderAttacksExhibit(null, null, false, false);
    expect(html).toContain('complete hiding/binding nonce pair');
    expect(html).toContain('Reusing only one component');
    expect(html).toContain('(k+1)-for-k message-capacity construction');
    expect(html).toContain('k-for-k message-capacity generalization is insecure even for k = 2');
    expect(html).toContain('proves a (k+1)-for-k message-capacity construction secure');
    expect(html).toContain('implements neither construction');
    expect(html).not.toContain('forgeable');
  });

  it('qualifies the normal-path non-reconstruction claim', () => {
    const threatModel = readFileSync(new URL('../../THREAT_MODEL.md', import.meta.url), 'utf8');
    expect(threatModel).toContain('normal RFC 9591 signing and aggregation path');
    expect(threatModel).toContain('single browser page holding at least `t` shares');
    expect(threatModel).toContain('deliberate nonce-pair-reuse exhibit');
    expect(threatModel).not.toContain('group private key is never reconstructed —');
  });
});
