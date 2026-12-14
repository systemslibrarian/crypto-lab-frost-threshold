import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading';

const ROOT = new URL('..', import.meta.url);

describe('Further reading data', () => {
  it('pins the verified DOI list and its display order', () => {
    expect(Object.values(READING_DATA.papers).flatMap((paper) => 'doi' in paper ? [paper.doi] : [])).toEqual([
      '10.17487/RFC9591',
      '10.1145/359168.359176',
      '10.1007/BF00196725',
    ]);
    expect(readingEntries(READING_DATA, ['keygen', 'round1', 'round2', 'aggregate', 'attacks', 'challenge'])
      .map(({ paper }) => paper.library)).toEqual(['CL3920', 'CL18622', 'CL264', 'CL17487', 'CL2108']);
  });

  it('names real exhibit anchors and keeps card-note prose free of decimal fractions', () => {
    const sources = [
      'src/exhibits/keygen.ts',
      'src/exhibits/round1.ts',
      'src/exhibits/round2.ts',
      'src/exhibits/aggregate.ts',
      'src/exhibits/attacks-view.ts',
      'index.html',
    ].map((path) => readFileSync(new URL(path, ROOT), 'utf8')).join('\n');
    for (const id of Object.keys(READING_DATA.exhibits)) expect(sources).toContain(`id="${id}"`);
    for (const notes of Object.values(READING_DATA.exhibits)) {
      for (const note of notes) expect(note.why).not.toMatch(/\b\d+\.\d+\b/);
    }
  });

  it('renders DOI text that exactly matches each DOI href', () => {
    const markup = renderReadingSection(READING_DATA);
    for (const paper of Object.values(READING_DATA.papers)) {
      if ('doi' in paper) {
        expect(markup).toContain(`href="https://doi.org/${paper.doi}"`);
        expect(markup).toContain(`>doi:${paper.doi}</a>`);
      }
    }
  });
});
