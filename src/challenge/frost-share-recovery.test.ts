import { afterEach, describe, expect, it, vi } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';

import fixture from '../../python/fixtures/recovery.json';
import messages from '../../python/fixtures/messages.json';
import {
  ED25519_ORDER,
  INFO_CALLS,
  SESSION_COUNT,
  SHARE_BYTES,
  buildRecoveryInstance,
  createFrostShareRecoveryChallenge,
  determinant3,
  explainRecovery,
  leBytesToScalar,
  recoveredShareMatches,
  scalarToLe32,
  webEntropy,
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

const L = ED25519_ORDER;
const modL = (value: bigint): bigint => ((value % L) + L) % L;
function power(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let square = modL(base);
  for (let rest = exponent; rest > 0n; rest >>= 1n) {
    if (rest & 1n) result = modL(result * square);
    square = modL(square * square);
  }
  return result;
}
const inverse = (value: bigint): bigint => power(value, L - 2n);
function lagrange(info: RecoveryInfo): bigint {
  const i = BigInt(info.target_id);
  return info.signing_set
    .map(BigInt)
    .filter((j) => j !== i)
    .reduce((product, j) => modL(product * j * inverse(j - i)), 1n);
}
const numbers = (info: RecoveryInfo) => info.sessions.map((session) => ({
  rho: leBytesToScalar(session.rho),
  c: leBytesToScalar(session.challenge),
  z: leBytesToScalar(session.response),
}));

/** The worked solution's idea, written again here: three equations in d, e and lambda * x (Cramer's rule). */
function threeSessionSolution(info: RecoveryInfo): bigint {
  const rows = numbers(info);
  type Row = readonly [bigint, bigint, bigint];
  const matrix = rows.map(({ rho, c }) => [1n, rho, c] as Row) as unknown as [Row, Row, Row];
  const replaced = rows.map(({ rho, z }) => [1n, rho, z] as Row) as unknown as [Row, Row, Row];
  const weighted = modL(determinant3(replaced) * inverse(determinant3(matrix)));
  return modL(weighted * inverse(lagrange(info)));
}

/** The control: plain Schnorr nonce reuse on two sessions, which forgets the binding nonce e. */
function twoSessionControl(info: RecoveryInfo): bigint {
  const [first, second] = numbers(info) as unknown as [{ c: bigint; z: bigint }, { c: bigint; z: bigint }];
  return modL((first.z - second.z) * inverse((first.c - second.c) * lagrange(info)));
}

afterEach(() => {
  vi.restoreAllMocks();
});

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
    // No published value is the share (87), the reused nonce pair (14, 15) or lambda times the share.
    const lambda = 3n * 4n * power((3n - 2n) * (4n - 2n), L - 2n);
    const secrets = new Set([87n, 14n, 15n, modL(lambda * 87n)].map((value) => hex(scalarToLe32(value))));
    const published = [info.order, info.verification_share, ...info.sessions.flatMap((session) => [session.rho, session.challenge, session.response])];
    expect(published.map(hex).filter((value) => secrets.has(value))).toEqual([]);
  });

  it('rejects wrong return shapes and a repeated public-info call', async () => {
    const pythonBridge = await createFrostShareRecoveryChallenge(fixtureEntropy());
    await infoOracle(pythonBridge)([]);
    const invalid = await createFrostShareRecoveryChallenge(fixtureEntropy());
    await expect(infoOracle(invalid)([0])).rejects.toThrow(/no argument/);
    const game = await createFrostShareRecoveryChallenge(fixtureEntropy());
    const info = infoOracle(game);
    await info(undefined);
    await expect(info(null)).rejects.toThrow(messages.info_once);
    expect(INFO_CALLS).toBe(1);
    await expect(game.finish(new Uint8Array(32))).rejects.toThrow(/has ended/);
    expect(() => game.parseResult(new Uint8Array(31))).toThrow(/exactly 32 bytes/);
    expect(() => game.parseResult('87')).toThrow(/must return bytes/);
    expect(SHARE_BYTES).toBe(32);
    for (const length of [0, 31, 33]) {
      expect(() => game.parseResult(new Uint8Array(length))).toThrow(messages.wrong_length.replace('{length}', String(length)));
    }
    // A Python list of 32 numbers arrives as an array, not as bytes: the kit refuses it too.
    expect(() => game.parseResult(Array.from({ length: 32 }, () => 0))).toThrow(messages.not_bytes);
    expect(() => game.parseResult(87)).toThrow(messages.not_bytes);
    expect(() => game.parseResult({ share: new Uint8Array(32) })).toThrow(messages.not_bytes);
    const copy = new Uint8Array(32).fill(7);
    const parsed = game.parseResult(copy);
    copy[0] = 0;
    expect(parsed[0]).toBe(7);
  });

  it('accepts oracle.info() as [], null or undefined only', async () => {
    for (const argument of [[], null, undefined]) {
      const game = await createFrostShareRecoveryChallenge(fixtureEntropy());
      await expect(infoOracle(game)(argument)).resolves.toMatchObject({ target_id: fixture.expected.target_id });
    }
    for (const argument of [0, 1, 'x', [0], [null], {}]) {
      const game = await createFrostShareRecoveryChallenge(fixtureEntropy());
      await expect(infoOracle(game)(argument)).rejects.toThrow(messages.info_argument);
      await expect(game.finish(new Uint8Array(32))).rejects.toThrow(/has ended/);
    }
  });

  it('solution logic wins fresh games; the two-session control and the fixed version lose', async () => {
    for (let index = 0; index < 3; index += 1) {
      const { info, verificationShare } = await buildRecoveryInstance();
      expect(recoveredShareMatches(threeSessionSolution(info), verificationShare)).toBe(true);
      expect(recoveredShareMatches(twoSessionControl(info), verificationShare)).toBe(false);
    }
    // The fixed version that RFC 9591 requires: a fresh nonce pair in every session.
    // The same three equations then have seven unknowns, and the solution fails.
    for (let index = 0; index < 2; index += 1) {
      const fixed = await buildRecoveryInstance(webEntropy, { reuseTargetNonces: false });
      expect(fixed.info.sessions).toHaveLength(3);
      expect(recoveredShareMatches(threeSessionSolution(fixed.info), fixed.verificationShare)).toBe(false);
    }
    // And on the fixture: the solution finds share 87, the control does not.
    const { info } = await buildRecoveryInstance(fixtureEntropy());
    expect(threeSessionSolution(info)).toBe(BigInt(fixture.expected.share));
    expect(twoSessionControl(info)).not.toBe(BigInt(fixture.expected.share));
  });

  it('draws every secret with crypto.getRandomValues and gives every game fresh values', async () => {
    const draws = vi.spyOn(globalThis.crypto, 'getRandomValues');
    const first = await buildRecoveryInstance();
    // 3 coefficients, the reused pair and two peers' pairs in three sessions: at least 17 scalars
    // of 32 bytes, and one byte for the target. (Other code also draws 16-byte values.)
    const sizes = draws.mock.calls.map(([array]) => (array as Uint8Array).length);
    expect(sizes.filter((size) => size === 32).length).toBeGreaterThanOrEqual(17);
    expect(sizes.filter((size) => size === 1).length).toBeGreaterThanOrEqual(1);
    const second = await buildRecoveryInstance();
    expect(hex(first.verificationShare)).not.toBe(hex(second.verificationShare));
    expect(hex(first.info.sessions[0]!.response)).not.toBe(hex(second.info.sessions[0]!.response));
    draws.mockRestore();
    const targets = new Set<number>();
    for (let index = 0; index < 40; index += 1) targets.add(webEntropy.index(5));
    expect(targets.size).toBeGreaterThan(1);
  });

  it('rejects biased or non-canonical entropy', async () => {
    // 255 lies above the last whole multiple of 5 below 256 and must be drawn again.
    const bytes = [255, 7];
    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(<T extends ArrayBufferView | null>(array: T): T => {
      (array as unknown as Uint8Array).fill(bytes.shift() ?? 0);
      return array;
    });
    expect(webEntropy.index(5)).toBe(2);
    vi.restoreAllMocks();
    for (const bad of [0n, ED25519_ORDER, ED25519_ORDER + 5n]) {
      const entropy: ChallengeEntropy = { scalar: () => bad, index: () => 0 };
      await expect(buildRecoveryInstance(entropy)).rejects.toThrow(/non-canonical scalar/);
    }
    await expect(buildRecoveryInstance({ scalar: () => 11n, index: () => 5 })).rejects.toThrow(/participant index/);
    expect(() => webEntropy.index(0)).toThrow(RangeError);
    expect(() => webEntropy.index(257)).toThrow(RangeError);
  });

  it('explains each broken win rule with the shared texts and keeps a record', async () => {
    const { verificationShare } = await buildRecoveryInstance(fixtureEntropy());
    const share = BigInt(fixture.expected.share);
    const cases: [bigint, keyof typeof messages.results][] = [
      [share, 'won'],
      [0n, 'zero'],
      [ED25519_ORDER, 'not_reduced'],
      [share + ED25519_ORDER, 'not_reduced'],
      [(1n << 256n) - 1n, 'not_reduced'],
      [share + 1n, 'no_match'],
      [ED25519_ORDER - share, 'no_match'],
    ];
    for (const [value, key] of cases) {
      expect(explainRecovery(value, verificationShare)).toEqual({ won: key === 'won', ...messages.results[key] });
      const game = await createFrostShareRecoveryChallenge(fixtureEntropy());
      await infoOracle(game)([]);
      const outcome = await game.finish(game.parseResult(scalarToLe32(value)));
      expect(outcome).toMatchObject({ won: key === 'won', ...messages.results[key] });
      expect(outcome.record).toEqual({ targetId: 2, sessions: 3, infoCalls: 1, answerBytes: 32 });
    }
    // The page's verification share is the real public point of share 87, computed here with noble directly.
    expect(hex(verificationShare)).toBe(hex(ed25519.Point.BASE.multiply(share).toBytes()));
  });
});
