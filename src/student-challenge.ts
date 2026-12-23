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
    why: 'Section 5.2 gives the signature share as hiding_nonce + binding_nonce × binding_factor + lambda_i × sk_i × challenge. Sections 5.1 and 5.2 say that a nonce pair must never be used twice, and Section 7.3 says that nonce reuse can lead to complete key recovery.',
  },
  {
    catalogId: 'CL264',
    short: 'Komlo and Goldberg (2020)',
    why: 'The paper that introduced FROST, with its two nonces per signer and signing session.',
  },
] as const;

/** The shared quick reference shows big-endian 16-byte integers. In this game every number is 32 bytes, little-endian. */
const QUICK_REFERENCE_INTEGERS =
  'Compare bytes with <code>==</code>, never <code>is</code>. Integers: in this game every number is 32 bytes, little-endian: <code>int.from_bytes(b, "little")</code> and <code>x.to_bytes(32, "little")</code>.';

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

const API_HINT =
  'oracle.info() returns a dict: order (the group order L), target_id, signing_set, verification_share, curve, and sessions, a list of three dicts with message, rho, challenge and response. Every number is 32 bytes, little-endian.';

const exercise: StudentExercise<Uint8Array> = {
  id: 'frost-three-session-share-recovery',
  label: 'Recover one reused-nonce signing share',
  description:
    'One signer used the same nonce pair (d, e) in three signing sessions. Find its secret signing share x.',
  inputHint:
    'Return x as exactly 32 bytes in little-endian order, a number from 1 to L − 1: x.to_bytes(32, "little").',
  apiHint: `async function attack(oracle) returns x as a 32-byte Uint8Array. ${API_HINT}`,
  metric: {
    kind: 'recovery',
    explanation:
      'Success rate: the share of fresh games in which your number times the Ed25519 base point equals the target signer’s verification share. A program that guesses wins with probability 1/L, about 2^-252, where L is the order of the Ed25519 group: practically never.',
  },
  card: withChallengeReading({
    construction:
      'A fresh 3-of-5 FROST group on Ed25519, made by a trusted dealer. The target signer and two others sign three different messages. The target uses one nonce pair (d, e) in all three sessions. The other two use a new pair in every session, as RFC 9591 requires.',
    game:
      'For each session, info() gives the target’s binding factor rho, the challenge c and its signature share z (the field response). It also gives the signing set: from it you can compute the target’s Lagrange coefficient λ. In each session z = d + rho·e + c·λ·x modulo L. Return the signing share x.',
    budget:
      'One call to oracle.info() per game, with no argument, and one answer. There is no other oracle.',
    predict:
      'How many unknown numbers are in the three signature shares? How many of 10 games will a correct program win? How many would it win if the signer had used a new nonce pair in every session?',
  }),
  starter: 'async function attack(_oracle) { return new Uint8Array(32); }',
  python: {
    starter,
    apiHint: `def recover(oracle) -> bytes returns x as 32 bytes. ${API_HINT}`,
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(32); }',
    pythonSource: solution,
    title: 'Solve the reused-nonce linear system',
    prediction: '10 wins in 10 games.',
    explanation:
      'The target sent z = d + rho·e + c·w in three sessions, with the same d and e, and with w = λ·x. rho and c are different in every session, so these are three independent linear equations in three unknowns, and Gaussian elimination modulo L gives w. λ depends only on the public signing set, so x = w / λ. RFC 9591 forbids the reuse: with a new nonce pair in every session, each session adds two new unknowns, so three equations have seven unknowns and x stays hidden. The attack works here only because this toy signer broke that rule.',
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
    goal: 'Find one signer’s secret signing share from three FROST signing sessions in which it used the same nonce pair.',
    intro:
      'In FROST, every signer sends a signature share z = d + rho·e + c·λ·x. Here x is the signer’s secret signing share, (d, e) is its secret nonce pair, and rho, c and λ are public numbers. A signer must use a new nonce pair in every session. In this game one signer used the same pair three times, and your program finds its signing share x.',
    rules:
      'Every game makes a new 3-of-5 group, picks a new target signer and a new nonce pair, and runs three signing sessions with three different messages. Your program may call oracle.info() once, with no argument, and returns x as 32 little-endian bytes. You win when x times the Ed25519 base point equals the target’s public verification share. An error, a wrong return type or more than 4 seconds in one game stops the run; it never counts as a win.',
    runtimeHint:
      'Every game starts your program again, with new values. A program that runs longer than 4 seconds in one game is stopped, and the next Run starts clean.',
    traceHint:
      'This shows what info() returned in the last game: public values only. It never shows the signing share or the nonces.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write the three signature shares as three equations in the unknowns d, e and w = λ·x.',
        'Solve them modulo L, by Gaussian elimination or Cramer’s rule.',
        'Compute λ for the target from the signing set, divide w by it, and run 10 games.',
        'Change the program so that it uses only two sessions, as for plain Schnorr nonce reuse: subtract them and divide by the difference of the challenges. Run 10 games again.',
        'Explain why the second program loses.',
      ],
      handIn:
        'Hand in your program, your number of wins in both runs, and two sentences: why two sessions are not enough here, and what a new nonce pair in every session changes.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'frost-threshold-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'frost-threshold-share-recovery.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').includes("int.from_bytes(b, 'big')")) item.innerHTML = QUICK_REFERENCE_INTEGERS;
      }
    },
  });
}
