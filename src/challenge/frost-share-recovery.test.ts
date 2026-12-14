import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/recovery.json';
import {
  ED25519_ORDER,
  SESSION_COUNT,
  buildRecoveryInstance,
  createFrostShareRecoveryChallenge,
  determinant3,
  leBytesToScalar,
  recoveredShareMatches,
  scalarToLe32,
  type ChallengeEntropy,
  type RecoveryInfo,
} from './frost-share-recovery';

const hex = (value: Uint8Array): string => Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('');

function fixtureEntropy(): ChallengeEntropy {
  const values = fixture.entropy_scalars.map(BigInt);
  let cursor = 0;
  return {
    scalar() {
      const value = values[cursor];
      if (value === undefined) throw new Error('fixture entropy exhausted');
      cursor += 1;
      return value;
    },
    index(limit) {
      expect(limit).toBe(5);
      return fixture.target_index;
    },
  };
}

function infoOracle(game: Awaited<ReturnType<typeof createFrostShareRecoveryChallenge>>) {
  const info = game.oracles.info;
  if (!info) throw new Error('info oracle missing');
  return info;
}

describe('FROST three-session share recovery contract', () => {
  it('independently reproduces the Python fixture transcript', async () => {
    const instance = await buildRecoveryInstance(fixtureEntropy());
    expect(instance.info.target_id).toBe(fixture.expected.target_id);
    expect(instance.info.signing_set).toEqual(fixture.expected.signing_set);
    expect(hex(instance.info.order)).toBe(hex(scalarToLe32(ED25519_ORDER)));
    expect(hex(instance.info.verification_share)).toBe(fixture.expected.verification_share);
    expect(instance.info.sessions.map((session) => ({
      rho: hex(session.rho),
      challenge: hex(session.challenge),
      response: hex(session.response),
    }))).toEqual(fixture.expected.sessions);
  });

  it('accepts the independently derived share and rejects a zero control', async () => {
    const winning = await createFrostShareRecoveryChallenge(fixtureEntropy());
    const publicInfo = await infoOracle(winning)(null) as unknown as RecoveryInfo;
    expect(publicInfo.sessions).toHaveLength(3);
    const answer = winning.parseResult(scalarToLe32(BigInt(fixture.expected.share)));
    await expect(winning.finish(answer)).resolves.toMatchObject({ won: true });

    const control = await createFrostShareRecoveryChallenge(fixtureEntropy());
    await infoOracle(control)(null);
    await expect(control.finish(control.parseResult(new Uint8Array(32)))).resolves.toMatchObject({ won: false });
  });

  it('checks every win condition fail closed', async () => {
    const instance = await buildRecoveryInstance(fixtureEntropy());
    const share = BigInt(fixture.expected.share);
    expect(recoveredShareMatches(share, instance.verificationShare)).toBe(true);
    expect(recoveredShareMatches(0n, instance.verificationShare)).toBe(false);
    expect(recoveredShareMatches(ED25519_ORDER, instance.verificationShare)).toBe(false);
    expect(recoveredShareMatches(share + 1n, instance.verificationShare)).toBe(false);
  });

  it('publishes exactly three distinct non-singular equations for a target inside the quorum', async () => {
    const { info } = await buildRecoveryInstance(fixtureEntropy());
    expect(SESSION_COUNT).toBe(3);
    expect(info.sessions).toHaveLength(3);
    expect(leBytesToScalar(info.order)).toBe(ED25519_ORDER);
    expect(new Set(info.sessions.map((session) => hex(session.message))).size).toBe(3);
    expect(info.signing_set).toContain(info.target_id);
    const rows = info.sessions.map((session) => [
      1n,
      leBytesToScalar(session.rho),
      leBytesToScalar(session.challenge),
    ] as const);
    expect(determinant3(rows as [typeof rows[0], typeof rows[0], typeof rows[0]])).not.toBe(0n);
    expect(determinant3([[1n, 2n, 3n], [1n, 2n, 3n], [1n, 4n, 5n]])).toBe(0n);
  });

  it('exposes public transcript fields without a signing share or nonce scalar', async () => {
    const { info } = await buildRecoveryInstance(fixtureEntropy());
    expect(info.curve).toBe('Ed25519');
    const keys: string[] = [];
    const visit = (value: unknown): void => {
      if (!value || typeof value !== 'object' || value instanceof Uint8Array) return;
      for (const [key, child] of Object.entries(value)) {
        keys.push(key);
        visit(child);
      }
    };
    visit(info);
    expect(keys).not.toContain('secret');
    expect(keys).not.toContain('secret_share');
    expect(keys).not.toContain('d');
    expect(keys).not.toContain('e');
    expect(keys).not.toContain('hiding_nonce');
    expect(keys).not.toContain('binding_nonce');
  });

  it('rejects wrong return shapes and a repeated public-info call', async () => {
    const pythonBridge = await createFrostShareRecoveryChallenge(fixtureEntropy());
    await infoOracle(pythonBridge)([]);
    const invalid = await createFrostShareRecoveryChallenge(fixtureEntropy());
    await expect(infoOracle(invalid)([0])).rejects.toThrow(/no argument/);
    const game = await createFrostShareRecoveryChallenge(fixtureEntropy());
    const info = infoOracle(game);
    await info(undefined);
    await expect(info(null)).rejects.toThrow(/at most 1 calls/);
    expect(() => game.parseResult(new Uint8Array(31))).toThrow(/exactly 32 bytes/);
    expect(() => game.parseResult('87')).toThrow(/must return bytes/);
  });
});
