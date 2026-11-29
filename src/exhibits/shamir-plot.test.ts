import { describe, expect, it } from 'vitest';
import {
  SHAMIR_FIELD_P,
  evalToyPolynomial,
  ghostPolynomialsForShownPoints,
} from './shamir-plot';

describe('finite-field Shamir illustration', () => {
  it('constructs honest alternatives that pass through every shown share', () => {
    const original = [55, 7, 4];
    const shownXs = [1, 2];
    const candidates = ghostPolynomialsForShownPoints(original, shownXs);

    for (const candidate of candidates) {
      for (const x of shownXs) {
        expect(evalToyPolynomial(candidate, x)).toBe(evalToyPolynomial(original, x));
      }
    }
    expect(new Set(candidates.map((candidate) => evalToyPolynomial(candidate, 0))).size).toBe(3);
  });

  it('has exactly one candidate secret for every element of F_97', () => {
    const scales = Array.from({ length: SHAMIR_FIELD_P }, (_, value) => value);
    const candidates = ghostPolynomialsForShownPoints([55, 7, 4], [1, 2], scales);
    expect(candidates).toHaveLength(SHAMIR_FIELD_P);
    expect(new Set(candidates.map((candidate) => evalToyPolynomial(candidate, 0))).size).toBe(
      SHAMIR_FIELD_P,
    );
  });
});
