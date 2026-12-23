import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge card also points at two sources from inside its own panel: the Further reading
 * entries with these DOIs, under the short names the card's links show. */
const OHTTP = '10.17487/rfc9458';
const TRAFFIC = '10.14722/ndss.2020.24301';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [OHTTP]: 'Thomson and Wood (RFC 9458)',
  [TRAFFIC]: 'Siby et al. (NDSS 2020)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function recordFor(key: string): ReadingRecord {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  if (!record) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return record;
}

function paperFromList(key: string): ReadingPaper {
  const record = recordFor(key);
  const short = SHORT_NAMES[key];
  if (!short) throw new Error(`No short name for ${key}.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences close those entries' notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    {
      paper: OHTTP,
      why: 'Section 6 says that the relay knows who sends a request but cannot read it, that the gateway learns only the relay and the decrypted request, and that the same operator must not run both. Its part on traffic analysis says that the time at which messages are sent can let an observer match them, and that padding makes traffic analysis less effective.',
    },
    {
      paper: TRAFFIC,
      why: 'This paper shows that an observer of encrypted DNS traffic can still often tell which domain a user looked up, and that the standard padding schemes were not effective against this. The two-request games here are much simpler than its measurements.',
    },
  ],
} as const;

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}
