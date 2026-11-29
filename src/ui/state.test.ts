import { describe, expect, it } from 'vitest';
import { FrostStateManager, type ParticipantShare } from './state';

const share = (identifier: string): ParticipantShare => ({
  identifier,
  secret: identifier,
  commitment: [],
  verifyingShare: identifier,
});

describe('participant selection', () => {
  it('accepts a signing set larger than the threshold', () => {
    const state = new FrostStateManager();
    state.setKeygenResult('group', ['1', '2', '3', '4', '5'].map(share));
    for (const identifier of ['1', '2', '3', '4']) state.toggleParticipant(identifier);
    expect(state.value.selectedParticipants).toEqual(['1', '2', '3', '4']);
  });
});
