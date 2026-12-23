import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXHIBIT_NOTES, READING_LIST } from './reading';

const sourceText = readdirSync(resolve('src/ui'))
  .filter((name) => name.endsWith('.ts'))
  .map((name) => readFileSync(resolve('src/ui', name), 'utf8'))
  .concat(readFileSync(resolve('src/main.ts'), 'utf8'))
  .join('\n');
const readme = readFileSync(resolve('README.md'), 'utf8');
const page = readFileSync(resolve('index.html'), 'utf8');
const generatedSection = page.slice(
  page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
  page.indexOf('<!-- END GENERATED FURTHER READING -->'),
);
const expectedDois = [
  '10.17487/rfc9458',
  '10.17487/rfc9180',
  '10.1145/358549.358563',
  '10.2478/popets-2021-0085',
  '10.14722/ndss.2020.24301',
  '10.1109/sp.2005.12',
  '10.1145/2508859.2516651',
];

describe('Further reading data', () => {
  it('pins the reviewed DOI and official-source set in rendered order', () => {
    expect(READING_LIST.flatMap((record) => (record.doi ? [record.doi] : []))).toEqual(expectedDois);
    expect(READING_LIST.flatMap((record) => (record.officialSource ? [record.officialSource] : []))).toEqual([
      'https://eprint.iacr.org/2020/243',
    ]);
    expect(generatedSection).toContain('<section id="further-reading"');
    let previous = -1;
    for (const record of READING_LIST) {
      const marker = record.doi ? `doi:${record.doi}` : record.officialSource!;
      const at = generatedSection.indexOf(marker);
      expect(at).toBeGreaterThan(previous);
      previous = at;
    }
  });

  it('maps every note to a real exhibit and keeps Challenge notes free of decimal fractions', () => {
    for (const id of Object.keys(EXHIBIT_NOTES)) expect(sourceText).toContain(`id="${id}"`);
    for (const entry of EXHIBIT_NOTES.challenge) {
      expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
      // The Challenge card's sentence is the one that closes that source's Further reading note.
      const record = READING_LIST.find((item) => item.doi === entry.paper);
      expect(record?.note.endsWith(entry.why)).toBe(true);
    }
  });

  it('keeps the README source list synchronized with the data', () => {
    for (const record of READING_LIST) {
      const marker = record.doi ? `doi:${record.doi}` : record.officialSource!;
      expect(readme).toContain(marker);
    }
  });
});
