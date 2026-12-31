# Blind Relay — Oblivious HTTP (RFC 9458)

## What It Is

An interactive browser demo of **Oblivious HTTP (RFC 9458)**: a three-party HTTP request where the
**relay** sees the client connection address and an encrypted request. The **gateway** sees the relay’s
address and decrypts the request. A name, cookie, or account identifier in that request can identify the client
even when the operators keep their records separate ([RFC 9458 §6.1](https://www.rfc-editor.org/rfc/rfc9458.html#section-6.1)).

The point it teaches: encryption stops a party from *reading* data — it does nothing about a party
*knowing that you asked*. OHTTP gets privacy from a different move entirely: splitting knowledge
between two parties who must not collude. **Privacy as an architecture, not an algorithm.**

The cryptography is real and runs in your tab:

- **HPKE (RFC 9180)** — consumed from the hub lab
  [crypto-lab-hpke-envelope](https://github.com/systemslibrarian/crypto-lab-hpke-envelope)
  (DHKEM(X25519, HKDF-SHA256) · HKDF-SHA256 · AES-128-GCM / ChaCha20-Poly1305), not reimplemented here.
- **RFC 9458 encapsulation** — hand-rolled in this repo: key configuration, the 7-byte header,
  the `info` binding, and the exported-secret response key schedule, all verified against the
  RFC 9458 Appendix A test vector.
- **Binary HTTP (RFC 9292)** — a hand-rolled known-length codec covering exactly the messages the
  demo sends (not a conformance suite).
- **Challenge** — write a Python program that reads the relay's and the gateway's records from
  fresh two-client OHTTP games and names the client that sent a sensitive request. Four
  constructions show which records protect the client and which records give the client away.

The **network is simulated**: all four parties live in one page, and the IP addresses are
RFC 5737 documentation placeholders. The relay and gateway must operate independently. Request content and observable metadata can still link exchanges.
**Not production crypto — a teaching demo.**

## Exhibits

1. **The knowledge split, live** — type a query (or a POST body), run a real exchange, and play or
   step it through client → relay → gateway → target. Each party's card is populated from the
   actual bytes the crypto yields that party: the relay's card shows genuine HPKE ciphertext, the
   gateway's shows the genuine decryption, complete with what each party *cannot* know and why.
2. **The collusion toggle** — the honest centerpiece. Relay and gateway compare notes: a plain
   JOIN over data each already holds recovers *who asked what*, instantly and completely. The
   cryptographic-result indicator and the privacy verdict are rendered separately — every AEAD
   verified, and privacy is BROKEN anyway.
3. **Correlation without collusion** — the quieter failure: four clients send four queries, and
   you join the relay's log to the gateway's log two ways. On ciphertext *size* (the real
   encapsulation lengths — no key material touched), RFC 9292 zero padding collapses the join into
   one anonymity set. On *timing*, padding changes nothing and everyone is identified again — the
   honest demonstration that the remaining fix (batching/mixing) is a cost OHTTP declines to pay.
4. **Break it yourself** — take the relay's seat against the real verifier: decrypt with a key you
   generate (real `OpenError`), flip one ciphertext byte and watch the gateway fail closed, then
   borrow the gateway's leaked key and watch decryption *succeed* — rendered as the alarm it is.
5. **Two directions, two key schedules** — the request rides full HPKE; the response derives from
   `context.Export("message/bhttp response")` + a fresh public nonce through plain HKDF, with the
   client's and gateway's independent derivations compared byte-for-byte.
6. **OHTTP vs VPN vs Tor vs IT-PIR** — what each hides, from whom, under what assumption, at what
   cost, and how the protected information differs.
7. **OHTTP in practice and related designs** — Firefox Suggest, Apple iCloud Private Relay and Privacy Pass tokens.
8. **Challenge** — write `adversary(oracle) -> int` and measure how often it names the sender:
   exactly half the time with equalized logs, and every time when the relay and the gateway join
   their records, when the sizes differ, or when the times differ.

## Challenge: find the sender from the operators' records

In every game, two clients (candidate 0 and candidate 1) each send one real OHTTP request with
new HPKE keys: the sensitive search "chest pain symptoms" and the routine search "tea". A hidden
bit, drawn with `crypto.getRandomValues`, chooses which candidate sent the sensitive one.

- **What the program receives:** `oracle.view(None)`, once per game. It returns the candidates
  (`index`, `client_ip`), the relay's records (`client_ip`, `size`, `at_ms`), the gateway's records
  (`request`, `size`, `at_ms`) and `joined_view`, which is empty unless the relay and the gateway
  join their records.
- **What it returns:** `0` or `1`, the index of the candidate that sent the sensitive request. A
  game is won when the index is right. A second call, another argument, any other return value,
  an error or a 4-second timeout stops the run with an error; it never counts as a win.
- **The four constructions and the predicted success rates:** equalized logs (padding, same
  arrival time, no collusion): exactly 1/2 for every program. Relay and gateway join records:
  exactly 1. Unique ciphertext size (no padding): exactly 1 by matching the sizes in the two logs.
  Sparse simulated timing (padding, but the requests are 20 ms apart and either may go first):
  exactly 1 by matching each relay time to the gateway time 2 ms later; a program that looks only
  at the relay's clock is right half the time.
- **The kit:** the panel links `blind-relay-python-kit.zip` with `run_game.py`, the starter, the
  worked solution, the shared fixtures and the kit's tests (`python/` in this repository). It
  plays the same games without rebuilding HPKE: it uses the ciphertext sizes that the page
  measures (311 bytes padded; 112 and 96 bytes unpadded).

## When to Use It

- Use OHTTP-style splits when the *metadata* (who asked) is the sensitive part and the two
  operators are genuinely independent — telemetry, safe-browsing lookups, token issuance.
- Use it when the target must remain an ordinary HTTP service and Tor's latency is unacceptable.
- Do **NOT** use it when your threat model includes the relay and gateway cooperating (legal
  compulsion reaches both), when request *content* identifies you (a session cookie defeats the
  entire scheme), or when timing/size correlation is in scope — OHTTP hides none of that.

## Live Demo

**<https://systemslibrarian.github.io/crypto-lab-blind-relay/>** — run an exchange, step the
request through the split, flip the collusion switch, and mount the three relay-seat attacks.

## What Can Go Wrong

- **Collusion** — the guarantee is a promise between two organizations; the demo's switch shows
  the failure is total and requires no cryptanalysis.
- **Per-user key configs** — a gateway handing each client a distinct key config turns the key
  itself into a tracking cookie (RFC 9458 §7 requires key consistency).
- **Identifying request content** — OHTTP anonymizes the envelope, not the letter; cookies or
  account tokens inside the request re-link everything.
- **Traffic analysis** — one request in, one request out: anyone reading both logs can correlate
  by size and timing without the parties "colluding" formally — exhibit 3 performs the size join
  live and shows BHTTP padding as the (partial) countermeasure.
- **Malleability is not the risk** — flipping any byte fails closed (AEAD); a hostile relay can
  deny service but cannot read or undetectably alter.

## Real-World Usage

[Firefox Suggest](https://support.mozilla.org/en-US/kb/firefox-suggest) can use OHTTP for real-time suggestions in supported versions and regions. [Apple iCloud Private Relay](https://support.apple.com/en-us/102602) also uses two operators. [RFC 9576 §3.2](https://www.rfc-editor.org/rfc/rfc9576.html#section-3.2) describes how Privacy Pass tokens can authorize access to an OHTTP service.

## How to Run Locally

This lab **consumes the hub's HPKE module** from a sibling checkout:

```bash
git clone https://github.com/systemslibrarian/crypto-lab-hpke-envelope
git -C crypto-lab-hpke-envelope checkout 7d7992ba5160f5d6c9f46186b8480dd09a9e6ffa
git clone https://github.com/systemslibrarian/crypto-lab-blind-relay
cd crypto-lab-blind-relay
npm install
npm run dev        # Vite dev server
npm test           # crypto vectors and module-resolution controls (Vitest)
npm run test:python # native Challenge kit and shared fixtures
npm run build      # typecheck + production build
npm run test:a11y  # WCAG 2.1 A/AA gate, dark theme, desktop and phone (Playwright)
```

CI checks the same inspected HPKE commit out into `./hub/` instead;
`vite.config.ts` and `tsconfig.json` look in both places. Imported HPKE source
uses this lab's locked Noble packages in either layout, with no install in the
HPKE checkout: Vite aliases and deduplicates them for the build, and
`tsconfig.json` maps the `@noble/*` imports to this lab's `node_modules` for the
typecheck. Installing dependencies in the sibling checkout does not change either.
An HPKE source update requires reviewing the new commit and rerunning the
crypto, build and browser gates before changing the workflow pin.

The panel links a dependency-free `blind-relay-python-kit.zip` containing
`oracle.py`, `run_game.py`, starters, solutions, shared fixtures, tests, and a
README. The native kit mirrors the browser game contract without attempting a
second HPKE implementation; the browser remains the authoritative real-crypto
oracle.

## Build & Verify

- **78 Vitest unit tests**, all passing: **17 known-answer tests against the RFC 9458 Appendix A
  vector** (`src/ohttp/kat.test.ts` — key config bytes, BHTTP encodings, `info` construction,
  request decapsulation + ciphertext reproduction, response secret/salt/prk/key/nonce, and the
  full encapsulated response), plus BHTTP round-trips, varint and padding checks, fail-closed
  suites for request/response/key-config parsing and tampering, knowledge-split/collusion model
  tests, and the passive correlation models — size join (correct unpadded, ambiguous padded) and
  timing join (defeats padding; reports ambiguity instead of guessing when arrivals overlap),
  and two module-resolution controls proving the consumed source shares the consumer's
  locked package, with a negative control that resolves a second instance without deduplication.
  The 13 Challenge tests (`src/challenge/blind-relay.test.ts`) check the shared fixtures, every
  construction for both hidden candidates, the random timing order, relay-alone indistinguishability
  for the equalized and sparse-timing constructions, gateway-alone indistinguishability for every
  construction, the intended relay-only size leak in the unique-size construction, the refusals, the result
  texts and the transcript. `npm run test:student-mutations` makes 14 deliberate mistakes in the game
  and checks that the owning test catches each one.
- **19 Python kit tests** pin the shared browser/native fixtures, the refusals (also when the
  program catches them), the oracle that offers `view` and nothing else, answers read as on the
  page, fresh random draws, the exact linked-view outcomes, the chance-level controls and the
  `run_game.py` command.
- **27 Playwright e2e tests**: a WCAG 2.1 A/AA gate that drives the lab the way a visitor drives it
  — an exchange sealed and walked through all nine pipeline steps, auto-play started and paused,
  collusion flipped on and off, four clients simulated and joined on size and on timing with padding
  off and then on, all three attacks fired, the request re-run as a POST under ChaCha20-Poly1305,
  and every disclosure opened by its own summary — and **scans after every single step**, in the published dark theme
  at 1280px and 380px. Nothing is injected into the page: reduced motion is asked for and
  asserted, so the lab's own `prefers-reduced-motion` handling is exercised rather than bypassed.
  `violations` is not the whole oracle — the gate also fails on axe's `incomplete` bucket, on an
  arithmetic composite-aware contrast measurement (opacity and `color-mix()` included), on
  text-control border contrast (WCAG 1.4.11), on any scrolling region with no keyboard route, on any
  horizontal document overflow, and on any visible text left at `opacity: 0`. Alongside it, two
  teaching invariants (collusion renders BROKEN while the crypto
  indicator stays factually valid; padding beats the size join while the timing join still
  identifies everyone), and a **claims suite** (`e2e/claims.spec.ts`) asserting every headline
  verdict against values the page itself computed: the relay's ciphertext is byte-identical to the
  client's sealed request, the wire header is the header bound into `info`, `salt` is literally
  `enc ‖ response_nonce`, the response nonce is the prefix of the response on the wire, the padded
  crowd's wire size equals the pad target plus the overhead a different exhibit displayed, the
  leaked-key attack reproduces the client's BHTTP bytes exactly, both fail-closed attacks reach a
  real `OpenError` and say why, the collusion join quotes the relay's WHO and the gateway's WHAT,
  and every correlation counter matches the log rows it claims to summarise. The Challenge spec
  (`e2e/student-challenge.spec.ts`) runs the worked solution, the chance-level controls and the
  refusals in the real panel, with Python in the browser.
- Deploys via GitHub Actions Pages; unit tests and the accessibility gate block the deploy.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Oblivious HTTP specification.** M. Thomson and C. A. Wood, “Oblivious HTTP,” RFC 9458, 2024. [doi:10.17487/rfc9458](https://doi.org/10.17487/rfc9458). The knowledge split, live: Sections 4.1–4.4 define the request and response encapsulations reproduced by the live exchange. The collusion toggle: Sections 6 and 7 identify request-state, configuration-consistency and collusion limits that cryptographic sealing does not remove. Challenge: Section 6 says that the relay knows who sends a request but cannot read it, that the gateway learns only the relay and the decrypted request, and that the same operator must not run both. Its part on traffic analysis says that the time at which messages are sent can let an observer match them, and that padding makes traffic analysis less effective.
- **HPKE specification.** R. Barnes, K. Bhargavan, B. Lipp and C. Wood, “Hybrid Public Key Encryption,” RFC 9180, 2022. [doi:10.17487/rfc9180](https://doi.org/10.17487/rfc9180). The knowledge split, live: Sections 5.1–5.3 define the HPKE setup, sealing and opening operations underneath the OHTTP envelope. Break it yourself: The authenticated-decryption rules explain the wrong-key and tampered-ciphertext failures in this exhibit.
- **Origin of untraceable communication.** David Chaum, “Untraceable Electronic Mail, Return Addresses, and Digital Pseudonyms,” Communications of the ACM 24(2), 1981, pp. 84–90. [doi:10.1145/358549.358563](https://doi.org/10.1145/358549.358563). Presents a technique based on public-key cryptography that lets an electronic mail system hide who a participant communicates with, as well as the content, over an unsecured network and without a universally trusted authority. That is the question this lab asks, how to keep who asked apart from what was asked; OHTTP answers it with a relay, a gateway and HPKE.
- **The two-operator privacy model.** Sudheesh Singanamalla, Suphanat Chunhapanya, Jonathan Hoyland, Marek Vavruša, Tanya Verma, Peter Wu, Marwan Fayed, Kurtis Heimerl, Nick Sullivan and Christopher Wood, “Oblivious DNS over HTTPS (ODoH): A Practical Privacy Enhancement to DNS,” Proceedings on Privacy Enhancing Technologies 2021(4), 2021, pp. 575–592. [doi:10.2478/popets-2021-0085](https://doi.org/10.2478/popets-2021-0085). The collusion toggle: The privacy model separates client identity from query content and states the non-collusion boundary for the proxy and target. Correlation without collusion: The deployment analysis treats ingress/egress correlation as outside the two-party protocol guarantee.
- **Traffic analysis of encrypted DNS.** Sandra Siby, Marc Juarez, Claudia Diaz, Narseo Vallina-Rodriguez and Carmela Troncoso, “Encrypted DNS --> Privacy? A Traffic Analysis Perspective,” Proceedings 2020 Network and Distributed System Security Symposium, 2020. [doi:10.14722/ndss.2020.24301](https://doi.org/10.14722/ndss.2020.24301). Correlation without collusion: The traffic-analysis model and padding experiments show why encrypted size and ordering metadata require dataset-scoped claims. Challenge: This paper shows that an observer of encrypted DNS traffic can still often tell which domain a user looked up, and that the standard padding schemes were not effective against this. The two-request games here are much simpler than its measurements.
- **Traffic analysis of a low-latency network.** Steven J. Murdoch and George Danezis, “Low-Cost Traffic Analysis of Tor,” 2005 IEEE Symposium on Security and Privacy, 2005, pp. 183–195. [doi:10.1109/sp.2005.12](https://doi.org/10.1109/sp.2005.12). Shows that Tor’s low latency leaves it open to traffic analysis, and that an adversary with only a partial view of the network can still infer which relays carry a stream and link unrelated streams back to the same initiator; the authors expect the techniques to apply to any low-latency anonymous network. An OHTTP relay also forwards each request at once, which is why the timing join in Correlation without collusion still names every client after padding.
- **Traffic correlation by realistic adversaries.** Aaron Johnson, Chris Wacek, Rob Jansen, Micah Sherr and Paul Syverson, “Users Get Routed: Traffic Correlation on Tor by Realistic Adversaries,” Proceedings of the 2013 ACM SIGSAC Conference on Computer and Communications Security (CCS 2013), pp. 337–348. [doi:10.1145/2508859.2516651](https://doi.org/10.1145/2508859.2516651). Measures how exposed typical Tor users are to traffic correlation by realistic adversaries, from Tor relays to autonomous systems and Internet exchange points, and finds them far more susceptible to compromise than earlier work indicated. This is the risk that the comparison table names in its Tor column: when observations of the entry and the exit traffic can be combined, they reveal who talked to whom.
- **HPKE proof scope.** Benjamin Lipp, “An Analysis of Hybrid Public Key Encryption,” Cryptology ePrint Archive, Report 2020/243, 2020. [IACR ePrint 2020/243](https://eprint.iacr.org/2020/243). Two directions, two key schedules: The one-message and exporter-secret analysis states the assumptions behind the request context and exported response schedule. Honest scoping: The proof scope covers protocol properties under explicit assumptions, not formal verification of this TypeScript implementation.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [HPKE Envelope](https://systemslibrarian.github.io/crypto-lab-hpke-envelope/)
- [Patron Shield](https://systemslibrarian.github.io/crypto-lab-patron-shield/)
- [Oblivious Shelf](https://systemslibrarian.github.io/crypto-lab-oblivious-shelf/)
- [Blind Hello](https://systemslibrarian.github.io/crypto-lab-blind-hello/)
- [Sphinx Mix](https://systemslibrarian.github.io/crypto-lab-sphinx-mix/)
- [Privacy Pass](https://systemslibrarian.github.io/crypto-lab-privacy-pass/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
