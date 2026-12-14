/**
 * Student Challenge: recover one FROST signing share after a signer reuses its
 * complete hiding/binding nonce pair in three distinct signing sessions.
 *
 * For the target signer, every public response has the form
 *
 *   z_j = d + rho_j e + c_j lambda_i x_i (mod L).
 *
 * Three non-singular rows determine the three unknowns d, e and lambda_i x_i.
 * The checker never compares against x_i: it multiplies the submitted scalar
 * by the Ed25519 base point and compares that point with the public verification
 * share sampled before the student program runs.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import {
  createBudgetedGame,
  readBytes,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';
import { frostSign, type FrostGroup, type Signer } from '../exhibits/attacks';

export const ED25519_ORDER = ed25519.Point.Fn.ORDER;
export const SESSION_COUNT = 3;
export const SIGNING_THRESHOLD = 3;
export const PARTICIPANT_COUNT = 5;

const BASE = ed25519.Point.BASE;
const mod = (value: bigint): bigint => ((value % ED25519_ORDER) + ED25519_ORDER) % ED25519_ORDER;

export interface ChallengeEntropy {
  scalar(): bigint;
  index(limit: number): number;
}

export interface RecoverySession {
  readonly message: Uint8Array;
  readonly rho: Uint8Array;
  readonly challenge: Uint8Array;
  readonly response: Uint8Array;
}

export interface RecoveryInfo {
  readonly curve: string;
  readonly order: Uint8Array;
  readonly target_id: number;
  readonly signing_set: readonly number[];
  readonly verification_share: Uint8Array;
  readonly sessions: readonly RecoverySession[];
}

export interface RecoveryInstance {
  readonly info: RecoveryInfo;
  readonly verificationShare: Uint8Array;
}

export function scalarToLe32(value: bigint): Uint8Array {
  if (value < 0n || value >= (1n << 256n)) throw new RangeError('Value does not fit in 32 bytes.');
  const output = new Uint8Array(32);
  let remaining = value;
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return output;
}

export function leBytesToScalar(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let index = bytes.length - 1; index >= 0; index -= 1) {
    value = (value << 8n) | BigInt(bytes[index]!);
  }
  return value;
}

function randomScalar(): bigint {
  for (;;) {
    const candidate = leBytesToScalar(crypto.getRandomValues(new Uint8Array(32)));
    if (candidate > 0n && candidate < ED25519_ORDER) return candidate;
  }
}

const webEntropy: ChallengeEntropy = {
  scalar: randomScalar,
  index(limit: number): number {
    if (!Number.isInteger(limit) || limit < 1 || limit > 256) throw new RangeError('Invalid random index limit.');
    const ceiling = Math.floor(256 / limit) * limit;
    for (;;) {
      const candidate = crypto.getRandomValues(new Uint8Array(1))[0]!;
      if (candidate < ceiling) return candidate % limit;
    }
  },
};

function checkedScalar(entropy: ChallengeEntropy): bigint {
  const value = entropy.scalar();
  if (value <= 0n || value >= ED25519_ORDER) throw new Error('Challenge entropy returned a non-canonical scalar.');
  return value;
}

function polynomialShare(coefficients: readonly bigint[], identifier: bigint): bigint {
  let result = 0n;
  let power = 1n;
  for (const coefficient of coefficients) {
    result = mod(result + coefficient * power);
    power = mod(power * identifier);
  }
  return result;
}

type Row3 = readonly [bigint, bigint, bigint];

export function determinant3(rows: readonly [Row3, Row3, Row3]): bigint {
  const [a, b, c] = rows;
  return mod(
    a[0] * mod(b[1] * c[2] - b[2] * c[1])
      - a[1] * mod(b[0] * c[2] - b[2] * c[0])
      + a[2] * mod(b[0] * c[1] - b[1] * c[0]),
  );
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index]! ^ right[index]!;
  return difference === 0;
}

export function recoveredShareMatches(candidate: bigint, verificationShare: Uint8Array): boolean {
  if (candidate <= 0n) return false;
  if (candidate >= ED25519_ORDER) return false;
  return bytesEqual(BASE.multiply(candidate).toBytes(), verificationShare);
}

/** Build a real 3-of-5 FROST transcript. Injected entropy makes the contract testable. */
export async function buildRecoveryInstance(entropy: ChallengeEntropy = webEntropy): Promise<RecoveryInstance> {
  const coefficients = Array.from({ length: SIGNING_THRESHOLD }, () => checkedScalar(entropy));
  const signers: Signer[] = Array.from({ length: PARTICIPANT_COUNT }, (_, index) => {
    const id = BigInt(index + 1);
    return { id, share: polynomialShare(coefficients, id) };
  });
  const secret = coefficients[0]!;
  const group: FrostGroup = {
    threshold: SIGNING_THRESHOLD,
    secret,
    publicKeyEnc: BASE.multiply(secret).toBytes(),
    signers,
  };

  const targetOffset = entropy.index(PARTICIPANT_COUNT);
  if (!Number.isInteger(targetOffset) || targetOffset < 0 || targetOffset >= PARTICIPANT_COUNT) {
    throw new Error('Challenge entropy returned an invalid participant index.');
  }
  const targetId = BigInt(targetOffset + 1);
  const signingIds = [
    targetId,
    BigInt(((targetOffset + 1) % PARTICIPANT_COUNT) + 1),
    BigInt(((targetOffset + 2) % PARTICIPANT_COUNT) + 1),
  ].sort((left, right) => Number(left - right));
  const signingSet = signingIds.map((id) => signers[Number(id - 1n)]!);
  const target = signers[targetOffset]!;
  const reused = { d: checkedScalar(entropy), e: checkedScalar(entropy) };
  const messages = Array.from(
    { length: SESSION_COUNT },
    (_, index) => `FROST share-recovery challenge session ${index + 1}`,
  );

  // A singular transcript carries fewer than three independent equations.
  // Its probability is negligible, but the game rejects it rather than quietly
  // advertising a recovery condition that the sampled trial does not satisfy.
  for (let attempt = 0; attempt < 32; attempt += 1) {
    const sessions = [];
    for (const message of messages) {
      const nonces = new Map<bigint, { d: bigint; e: bigint }>();
      for (const signer of signingSet) {
        nonces.set(signer.id, signer.id === targetId
          ? reused
          : { d: checkedScalar(entropy), e: checkedScalar(entropy) });
      }
      const output = await frostSign(group, signingSet, message, nonces);
      if (!output.verified) throw new Error('Internal FROST session failed verification.');
      sessions.push({
        message: new TextEncoder().encode(message),
        rho: output.rhos.find((entry) => entry.id === targetId)!.rho,
        challenge: output.challenge,
        response: output.shares.find((entry) => entry.id === targetId)!.z,
      });
    }
    const rows = sessions.map((session) => [1n, session.rho, session.challenge] as const);
    if (determinant3(rows as [Row3, Row3, Row3]) === 0n) continue;

    const verificationShare = BASE.multiply(target.share).toBytes();
    const info: RecoveryInfo = {
      curve: 'Ed25519',
      order: scalarToLe32(ED25519_ORDER),
      target_id: Number(targetId),
      signing_set: signingIds.map(Number),
      verification_share: verificationShare.slice(),
      sessions: sessions.map((session) => ({
        message: session.message,
        rho: scalarToLe32(session.rho),
        challenge: scalarToLe32(session.challenge),
        response: scalarToLe32(session.response),
      })),
    };
    return { info, verificationShare };
  }
  throw new Error('Could not sample a non-singular three-session transcript.');
}

export async function createFrostShareRecoveryChallenge(
  entropy: ChallengeEntropy = webEntropy,
): Promise<StudentGame<Uint8Array>> {
  const instance = await buildRecoveryInstance(entropy);
  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: 1,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const noArgument = argument === null
            || argument === undefined
            || (Array.isArray(argument) && argument.length === 0);
          if (!noArgument) throw new TypeError('Call oracle.info() with no argument.');
          return instance.info as unknown as WireValue;
        },
      },
    },
    parseResult(raw: unknown): Uint8Array {
      if (!(raw instanceof Uint8Array)) {
        throw new TypeError('recover(oracle) must return bytes containing one 32-byte signing share.');
      }
      return readBytes(raw, 'recover(oracle) result', { exact: 32 });
    },
    judge(answer, log): KitJudgement {
      const candidate = leBytesToScalar(answer);
      const matches = recoveredShareMatches(candidate, instance.verificationShare);
      return {
        won: matches,
        title: matches ? 'Signing share recovered' : 'Verification share does not match',
        detail: matches
          ? 'The returned scalar times the Ed25519 base point equals the published verification share.'
          : 'Return one canonical 32-byte little-endian scalar whose public point equals the target verification share.',
        record: {
          targetId: instance.info.target_id,
          sessions: SESSION_COUNT,
          infoCalls: log.filter((entry) => entry.method === 'info').length,
          answerBytes: answer.length,
        },
      };
    },
  });
}
