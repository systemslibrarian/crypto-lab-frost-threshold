import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import reading from './reading.json';

const ROOT = new URL('..', import.meta.url);

describe('Further reading data', () => {
  it('pins the verified DOI list and its display order', () => {
    expect(reading.flatMap((entry) => entry.doi ? [entry.doi] : [])).toEqual([
      '10.1145/359168.359176',
      '10.17487/RFC9591',
      '10.1007/BF00196725',
      '10.1007/978-3-540-72540-4_13',
      '10.1145/3372297.3417236',
      '10.1109/sp.2019.00050',
    ]);
    expect(reading.map((entry) => entry.catalogId)).toEqual([
      'CL3920', 'CL18622', 'CL264', 'CL17487', 'EP2007-0264', 'EP2020-1057', 'EP2018-0417', 'CL2108',
    ]);
    for (const entry of reading) {
      expect(entry.checkedUtc).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      if (!entry.doi) {
        expect(entry.officialSource).toMatch(/^https:\/\//);
        expect(entry.noDoiReason).toBeTruthy();
      }
    }
  });

  it('labels name real exhibit anchors and keeps note prose free of decimal fractions', () => {
    const anchors: Record<string, string> = {
      'Key Generation': 'keygen',
      'Round 1': 'round1',
      'Round 2': 'round2',
      'Aggregation & Verification': 'aggregate',
      'Who signed? Private versus accountable': 'accountable-exhibit',
      'Nonce attack and binding consistency': 'attacks',
      Challenge: 'challenge',
    };
    const sources = [
      'src/exhibits/keygen.ts',
      'src/exhibits/round1.ts',
      'src/exhibits/round2.ts',
      'src/exhibits/aggregate.ts',
      'src/exhibits/accountable.ts',
      'src/exhibits/attacks-view.ts',
      'src/student-challenge.ts',
      'index.html',
    ].map((path) => readFileSync(new URL(path, ROOT), 'utf8')).join('\n');
    for (const entry of reading) {
      for (const exhibit of entry.label.split(', ')) {
        expect(sources).toContain(exhibit);
        expect(anchors[exhibit]).toBeDefined();
        expect(sources).toContain(`id="${anchors[exhibit]}"`);
        expect(entry.note).toContain(`${exhibit}: `);
      }
      expect(entry.note).not.toMatch(/\b\d+\.\d+\b/);
    }
  });

  it('renders DOI text that exactly matches each DOI href, in both generated copies', () => {
    execFileSync(process.execPath, [fileURLToPath(new URL('scripts/reading-sync.mjs', ROOT)), 'check']);
    const page = readFileSync(new URL('index.html', ROOT), 'utf8');
    for (const entry of reading) {
      if (entry.doi) {
        expect(page).toContain(`href="https://doi.org/${entry.doi}"`);
        expect(page).toContain(`>doi:${entry.doi}</a>`);
      } else {
        expect(page).toContain(`href="${entry.officialSource}"`);
      }
    }
  });
});
