import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the Master Catalog copies before these
 * notes were written. DOI metadata was verified on 13 December 2026. */
export const READING_DATA = {
  papers: {
    rfc9591: {
      doi: '10.17487/RFC9591',
      cite: 'D. Connolly, C. Komlo, I. Goldberg, and C. A. Wood, “The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures,” RFC 9591, 2024',
      short: 'RFC 9591 (2024)',
      library: 'CL18622',
      checkedUtc: '2026-12-13',
    },
    frost: {
      url: 'https://eprint.iacr.org/2020/852',
      cite: 'Chelsea Komlo and Ian Goldberg, “FROST: Flexible Round-Optimized Schnorr Threshold Signatures,” IACR Cryptology ePrint Archive, Report 2020/852, 2020',
      short: 'Komlo and Goldberg (2020)',
      library: 'CL264',
      checkedUtc: '2026-12-13',
    },
    shamir: {
      doi: '10.1145/359168.359176',
      cite: 'Adi Shamir, “How to Share a Secret,” Communications of the ACM, vol. 22, no. 11, 1979, pp. 612–613',
      short: 'Shamir (1979)',
      library: 'CL3920',
      checkedUtc: '2026-12-13',
    },
    schnorr: {
      doi: '10.1007/BF00196725',
      cite: 'C. P. Schnorr, “Efficient Signature Generation by Smart Cards,” Journal of Cryptology, vol. 4, no. 3, 1991, pp. 161–174',
      short: 'Schnorr (1991)',
      library: 'CL17487',
      checkedUtc: '2026-12-13',
    },
    capacity: {
      url: 'https://eprint.iacr.org/2026/563',
      cite: 'Philipp Jovanovic, Ben Riva, and Arnab Roy, “Optimizing FROST for Message Capacity,” IACR Cryptology ePrint Archive, Report 2026/563, 2026',
      short: 'Jovanovic, Riva, and Roy (2026)',
      library: 'CL2108',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    keygen: [
      { paper: 'shamir', why: 'The construction section gives the polynomial sharing rule and the threshold reconstruction condition illustrated by the key-generation plot.' },
      { paper: 'rfc9591', why: 'The ciphersuite and key-generation sections define the FROST group and trusted-dealer interface used by the live signer.' },
    ],
    round1: [
      { paper: 'rfc9591', why: 'The ciphersuite and signing sections specify the hiding and binding nonce commitments and the transcript-dependent binding factor.' },
      { paper: 'frost', why: 'The protocol description explains why the first round commits to two nonce points before signature shares are produced.' },
    ],
    round2: [
      { paper: 'rfc9591', why: 'Sections 5 and 6 define the Lagrange-weighted signature-share equation and the coordinator checks.' },
      { paper: 'schnorr', why: 'The identification and signature equations supply the Schnorr relation that the threshold responses jointly satisfy.' },
    ],
    aggregate: [
      { paper: 'rfc9591', why: 'Section 6 gives aggregation and verification, including the ordinary group public key and final Schnorr signature.' },
    ],
    attacks: [
      { paper: 'rfc9591', why: 'Section 7 requires one-time nonce pairs; the exhibit shows the linear equations exposed when that requirement is violated.' },
      { paper: 'capacity', why: 'The current record says its proposed capacity optimization is forgeable and that a repaired construction is planned; it is context, not the nonce-reuse attack run here.' },
    ],
    challenge: [
      { paper: 'rfc9591', why: 'Sections 5–7 identify the response equation and the nonce-secrecy condition used by the three-session recovery game.' },
      { paper: 'frost', why: 'The original protocol description supplies the two-nonce signing structure whose complete reuse creates three solvable equations.' },
    ],
  },
  labels: {
    keygen: 'Key Generation',
    round1: 'Round 1',
    round2: 'Round 2',
    aggregate: 'Aggregation & Verification',
    attacks: 'Nonce attack and binding consistency',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, {
    exhibitOrder: ['keygen', 'round1', 'round2', 'aggregate', 'attacks', 'challenge'],
  });
}
