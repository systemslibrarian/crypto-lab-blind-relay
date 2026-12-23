import {
  readingEntries,
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant library sections were read before these notes were written.
 * DOI metadata was verified on 12 December 2026. */
export const READING_DATA = {
  papers: {
    ohttp: {
      doi: '10.17487/rfc9458',
      cite: 'M. Thomson and C. A. Wood, “Oblivious HTTP,” RFC 9458, 2024',
      short: 'Thomson and Wood (RFC 9458)',
      library: 'RFC9458',
      checkedUtc: '2026-12-12',
    },
    hpke: {
      doi: '10.17487/rfc9180',
      cite: 'R. Barnes, K. Bhargavan, B. Lipp and C. Wood, “Hybrid Public Key Encryption,” RFC 9180, 2022',
      short: 'Barnes, Bhargavan, Lipp and Wood (RFC 9180)',
      library: 'CL18597',
      checkedUtc: '2026-12-12',
    },
    odoh: {
      doi: '10.2478/popets-2021-0085',
      cite:
        'Sudheesh Singanamalla, Suphanat Chunhapanya, Jonathan Hoyland, Marek Vavruša, Tanya Verma, Peter Wu, Marwan Fayed, Kurtis Heimerl, Nick Sullivan and Christopher Wood, “Oblivious DNS over HTTPS (ODoH): A Practical Privacy Enhancement to DNS,” Proceedings on Privacy Enhancing Technologies 2021(4), 2021, pp. 575–592',
      short: 'Singanamalla et al. (PETS 2021)',
      library: 'CL12435',
      checkedUtc: '2026-12-12',
    },
    traffic: {
      doi: '10.14722/ndss.2020.24301',
      cite:
        'Sandra Siby, Marc Juarez, Claudia Diaz, Narseo Vallina-Rodriguez and Carmela Troncoso, “Encrypted DNS --> Privacy? A Traffic Analysis Perspective,” Proceedings 2020 Network and Distributed System Security Symposium, 2020',
      short: 'Siby et al. (NDSS 2020)',
      library: 'CL12345',
      checkedUtc: '2026-12-12',
    },
    hpkeAnalysis: {
      url: 'https://eprint.iacr.org/2020/243',
      cite: 'Benjamin Lipp, “An Analysis of Hybrid Public Key Encryption,” Cryptology ePrint Archive, Report 2020/243, 2020',
      short: 'Lipp (IACR ePrint 2020/243)',
      library: 'CL9655',
      checkedUtc: '2026-12-12',
    },
  },
  exhibits: {
    'pipe-h': [
      { paper: 'ohttp', why: 'Sections 4.1–4.4 define the request and response encapsulations reproduced by the live exchange.' },
      { paper: 'hpke', why: 'Sections 5.1–5.3 define the HPKE setup, sealing and opening operations underneath the OHTTP envelope.' },
    ],
    'collude-h': [
      { paper: 'odoh', why: 'The privacy model separates client identity from query content and states the non-collusion boundary for the proxy and target.' },
      { paper: 'ohttp', why: 'Sections 6 and 7 identify request-state, configuration-consistency and collusion limits that cryptographic sealing does not remove.' },
    ],
    'corr-h': [
      { paper: 'traffic', why: 'The traffic-analysis model and padding experiments show why encrypted size and ordering metadata require dataset-scoped claims.' },
      { paper: 'odoh', why: 'The deployment analysis treats ingress/egress correlation as outside the two-party protocol guarantee.' },
    ],
    'break-h': [
      { paper: 'hpke', why: 'The authenticated-decryption rules explain the wrong-key and tampered-ciphertext failures in this exhibit.' },
    ],
    'sched-h': [
      { paper: 'hpkeAnalysis', why: 'The one-message and exporter-secret analysis states the assumptions behind the request context and exported response schedule.' },
    ],
    'honesty-h': [
      { paper: 'hpkeAnalysis', why: 'The proof scope covers protocol properties under explicit assumptions, not formal verification of this TypeScript implementation.' },
    ],
    challenge: [
      {
        paper: 'ohttp',
        why: 'Section 6 says that the relay knows who sends a request but cannot read it, that the gateway learns only the relay and the decrypted request, and that the same operator must not run both. Its part on traffic analysis says that the time at which messages are sent can let an observer match them, and that padding makes traffic analysis less effective.',
      },
      {
        paper: 'traffic',
        why: 'This paper shows that an observer of encrypted DNS traffic can still often tell which domain a user looked up, and that the standard padding schemes were not effective against this. The two-request games here are much simpler than its measurements.',
      },
    ],
  },
  labels: {
    'pipe-h': 'The knowledge split, live',
    'collude-h': 'The collusion toggle',
    'corr-h': 'Correlation without collusion',
    'break-h': 'Break it yourself',
    'sched-h': 'Two directions, two key schedules',
    'honesty-h': 'Honest scoping',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}

export function readingSources() {
  return readingEntries(READING_DATA);
}

