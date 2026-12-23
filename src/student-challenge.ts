import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentExerciseCard,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/three_session_recovery.py?raw';
import { createFrostShareRecoveryChallenge } from './challenge/frost-share-recovery';
import reading from './reading.json';

/** The Challenge card points at two Further reading entries (src/reading.json, by
 * Master Catalog id) and says what to look for in each. */
const CHALLENGE_READING = [
  {
    catalogId: 'CL18622',
    short: 'RFC 9591 (2024)',
    why: 'Sections 5–7 identify the response equation and the nonce-secrecy condition used by the three-session recovery game.',
  },
  {
    catalogId: 'CL264',
    short: 'Komlo and Goldberg (2020)',
    why: 'The original protocol description supplies the two-nonce signing structure whose complete reuse creates three solvable equations.',
  },
] as const;

function withChallengeReading(card: StudentExerciseCard): StudentExerciseCard {
  const entries = CHALLENGE_READING.map((pointer) => {
    const entry = reading.find((record) => record.catalogId === pointer.catalogId);
    if (!entry) throw new Error(`Further reading has no entry ${pointer.catalogId}`);
    return { ...pointer, entry };
  });
  return {
    ...card,
    notes: [...(card.notes ?? []), ...entries.map(({ entry, why }) => `Read: ${entry.citation} ${why}`)],
    links: [
      ...(card.links ?? []),
      ...entries.map(({ entry, short }) => ({
        href: entry.doi ? `https://doi.org/${entry.doi}` : entry.officialSource!,
        label: `${short}, ${entry.doi ? 'via its DOI' : 'official source (no DOI)'}`,
      })),
    ],
  };
}

export const PYTHON_STARTER = starter;
export const PYTHON_THREE_SESSION_RECOVERY = solution;

const exercise: StudentExercise<Uint8Array> = {
  id: 'frost-three-session-share-recovery',
  label: 'Recover one reused-nonce signing share',
  description:
    'Solve three public signature-share equations created when one signer repeats its complete hiding and binding nonce pair.',
  inputHint:
    'Return exactly 32 bytes: the target signer’s canonical Ed25519 scalar in little-endian order.',
  apiHint:
    'def recover(oracle) calls info() once; it returns the signer id, signing set, verification share, group order, and three public response transcripts.',
  metric: {
    kind: 'recovery',
    explanation:
      'Recovery success is the fraction of fresh non-singular three-session games in which the submitted scalar’s Ed25519 public point equals the target verification share. Blind success is one divided by the Ed25519 subgroup order.',
  },
  card: withChallengeReading({
    construction:
      'A fresh 3-of-5 Shamir group and one target signer whose complete two-scalar nonce pair is reused in three distinct FROST signing sessions.',
    game:
      'Read the three public response equations, recover the Lagrange-weighted share, remove the public coefficient, and return the target share.',
    budget:
      'One free info call and no secret oracle. Each trial is an exact algebraic recovery check against the public verification share.',
    predict:
      'The three-equation solution should recover every fresh share. A fixed or random 32-byte scalar should fail except with negligible probability.',
  }),
  starter: 'async function attack(_oracle) { return new Uint8Array(32); }',
  python: {
    starter,
    apiHint:
      'def recover(oracle) -> bytes returns one canonical 32-byte little-endian Ed25519 scalar.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(32); }',
    pythonSource: solution,
    title: 'Solve the reused-nonce linear system',
    prediction: 'Exact recovery in every non-singular three-session trial.',
    explanation:
      'Each response is linear in the same hiding nonce, binding nonce, and Lagrange-weighted signing share. Gaussian elimination recovers the weighted share, and the public signing set determines the coefficient to divide out. The result concerns complete nonce-pair reuse in this toy experiment, not ordinary FROST signing with fresh nonces.',
  },
  createGame: () => createFrostShareRecoveryChallenge(),
};

export function mountFrostShareRecoveryChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover one FROST signing share from three sessions that reused the same complete nonce pair.',
    intro:
      'A FROST response combines a signing share with two secret nonce scalars. Reusing both nonce scalars makes three sessions into three equations with three unknowns. Your program solves those equations, and the lab measures whether the recovered scalar matches the signer’s public verification share.',
    rules:
      'Each trial samples a fresh 3-of-5 group, target signer, nonce pair, peer nonces, and three distinct messages, rejecting a singular system. Call info() once and return exactly one canonical little-endian scalar. The checker multiplies it by the Ed25519 base point and compares the result with the public verification share; malformed calls, wrong return types, exceptions and timeouts fail closed.',
    runtimeHint:
      'Every trial receives a fresh Python namespace and fresh FROST state. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript contains only public signer identifiers, scalar coefficients, responses and the verification share. It never prints the sampled signing share before scoring.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write each response as one row with coefficients 1, rho and challenge.',
        'Solve the three-by-three system modulo the published group order.',
        'Compute the target signer’s Lagrange coefficient from the signing set.',
        'Remove that coefficient and return the 32-byte little-endian share.',
      ],
      handIn:
        'Submit your Python program, completed run identifier and successes, plus one sentence explaining why two sessions leave one degree of freedom but three non-singular sessions do not.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'frost-threshold-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'frost-threshold-share-recovery.json',
  });
}
