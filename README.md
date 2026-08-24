# Stateless-Verifier Authentication: Design and Analysis of a Mathematical Model for Offline One-Time Password Generation and Verification

LaTeX sources, reference implementation, and measurement data for the final year project:

*Stateless-Verifier Authentication: Design and Analysis of a Mathematical Model for Offline One-Time Password Generation and Verification.*

The scheme designed and analysed in the report is called **Sequence-Proof Authentication (SPA)**: the client signs its sequence index with an Ed25519 key and advances a SHA-512/256 hash ratchet, while the offline verifier stores only a public key and a high-water mark. The verifier is stateless; the client is not.

## Abstract

Multi-factor authentication in disconnected, air-gapped and clock-sensitive environments still relies on the HMAC-based (HOTP) and time-based (TOTP) one-time password standards. Both use a shared secret, both require counter or clock synchronisation, and neither offers forward secrecy: if the authenticator is compromised, every past and future code is exposed.

This project designs and analyses a mathematical model, called Sequence-Proof Authentication (SPA), that removes these three limitations. Unlike HOTP and TOTP, the client holds an Edwards-curve (Ed25519) private key alongside a hash ratchet that is destructively updated after every code. A token consists of three parts: the current sequence index, the current derived ratchet value, and a digital signature binding them together. The offline verifier stores only the corresponding public key and a single high-water mark (the largest accepted index), and accepts a token if and only if the presented index exceeds that mark and the signature is valid. The design replaces the shared secret by public-key signatures while deliberately keeping a one-way hash---itself symmetric mathematics---for state destruction; it is the verifier, not the system as a whole, that is stateless, since the client must remember and advance its own state.

The model is analysed formally. Correctness (an honest token is always accepted when its index exceeds the mark) is proved directly; unforgeability is proved by an explicit reduction showing that a forged token of a fresh index yields an existential forgery against Ed25519; and replay resistance follows from the monotonicity of the mark. Forward secrecy is reduced to the one-wayness of the ratchet: recovering a state used d generations earlier is proved to be as hard as inverting a single application of the hash function, here SHA-512/256. It is also proved that skipped or burned indices can never be reused, which permanently locks them out---a deliberate trade-off for eliminating synchronisation windows, and one whose usability cost is analysed and mitigated by a pending-code buffer.

Eighteen of the claims made about the model were in addition re-checked automatically, over 34.9 million cases: exhaustively on a finite model of the verifier that enumerates every signature predicate, and by sampling on the prototype. Those checks are bounded tests rather than proofs---they cover a finite fragment of statements that quantify over unbounded indices, gaps and sessions---and the cryptographic reductions themselves remain pen-and-paper proofs resting on the hardness of Ed25519 and SHA-512/256.

A decoupled prototype (offline generator and offline verifier) was implemented in Python and validated by 13,390 property-based assertions over randomised sessions, with zero violations. On this prototype, verification latency is constant at 116--119 microseconds whether the sequence gap is 1 or 10^6, whereas a counter-based verifier with a look-ahead window of one thousand costs 2.70 microseconds per candidate, grows linearly with the gap and fails entirely beyond its window. Token generation costs 39.7 microseconds, of which the ratchet step accounts for 1.11 microseconds; a token occupies 104 bytes and the verifier stores 40 non-secret bytes per user.

The study concludes that replacing shared secrets and synchronised clocks by signed sequence proofs turns offline verification from a linear search problem into a constant-time decision. The price is a larger token payload---104 bytes instead of six digits, so the token must be scanned rather than typed---the irreversible loss of bypassed indices, and a forward-secrecy guarantee that holds only where the device can genuinely erase its previous state.

The compiled report is `main.pdf` (104 pages).

## AI-Assisted Development

This project was developed with assistance from **Aristotle-Harmonic**, an AI-assisted research and development tool. Its contributions included conceptual discussion, technical reasoning, code review, implementation assistance, and critical examination of aspects of the mathematical model and experimental design.

The author retains responsibility for the project's design decisions, mathematical arguments, implementation, experimental results, interpretation, and final report.

For project-related discussions and contributions on GitHub, Aristotle-Harmonic may be referenced as `@Aristotle-Harmonic`. This attribution does not imply authorship or independent responsibility for the project.

## Project Structure

```text
├── main.tex                    # Main document file
├── main.pdf                    # Compiled report
├── template-metadata.tex       # Title-page metadata, abstract, dedication, acknowledgments
├── preamble.tex                # Packages and layout
├── macros/
│   └── common.tex              # Theorem environments and mathematical macros
├── references.bib              # Bibliography database
├── chapters/
│   ├── 01-introduction.tex
│   ├── 02-literature-review.tex
│   ├── 00-preliminaries.tex    # Chapter 3: notation, assumptions, formal model
│   ├── 03-methodology.tex      # Chapter 4: protocol, prototype, experimental design
│   ├── 04-results.tex          # Chapter 5: theorems, proofs and measurements
│   ├── 05-conclusion.tex       # Chapter 6
│   ├── appendix-a.tex           # Source listings and raw data
│   └── appendix-b.tex           # Automated verification of the claims
├── sections/                   # Front matter (cover page, certification, abstract, ...)
├── code/                       # Python reference implementation, checks and experiments
├── results/                    # Raw measurement output (CSV)
└── images/                     # Figures used in the report (generated from results/)
```

Chapter order is controlled by `chapters/main.tex`.

## Compiling the Report

With a TeX Live / MiKTeX installation:

```bash
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

With Tectonic:

```bash
tectonic -X compile main.tex
```

On Overleaf, upload the whole repository and set `main.tex` as the main document.

## Reproducing the Experiments

The numbers and figures of Chapter 5 are produced by the prototype in `code/`:

```bash
python3 -m pip install cryptography matplotlib

cd code

python3 validate.py           # Property-based validation of invariants V1-V10
python3 verify_claims.py      # Automated claim checks C1-C18
python3 experiments.py        # Experiments E1-E5, writes ../results/*.csv
python3 plots.py              # Writes ../images/*.pdf
```

`code/spa_otp.py` contains the model itself: the SHA-512/256 hash ratchet, the token format, the offline authenticator (including the pending-code buffer), the stateless high-water-mark verifier, and an RFC 4226 verifier used as the comparison baseline.

## Automated Verification of the Claims

`code/verify_claims.py` re-checks eighteen of the claims made in the report, claim by claim, and prints for each one the method used, the exact range covered, and the number of cases examined.

The last run examined **34,944,763 cases with no failures**, completing in about a minute. The resulting table can also be written to `results/verify_claims.csv`.

```bash
cd code

python3 verify_claims.py
# Prints the verification table and exits with status 0 on success.

python3 verify_claims.py --csv
# Also writes ../results/verify_claims.csv
```

Two kinds of checks are used, and the script labels each claim with the method applied:

* **Exhaustive** — every case in an explicitly bounded finite range is enumerated. The claims about the acceptance rule (completeness, skip-ahead, gap independence, monotonicity, statelessness, replay resistance, and burning) are checked over *all* 256 signature predicates on a small token universe, all marks up to 4, and all 4,681 sessions of at most four tokens. These checks therefore do not depend on Ed25519 or on any particular signature scheme.
* **Randomised** — a fixed, seeded sample of cases is tested against the prototype. Such tests can refute a claim but cannot establish one, and the samples cover tens of sessions.

### What This Does Not Do

The verification suite is **not a proof**.

The theorems in the report quantify over unbounded indices, gaps, session lengths, and signature predicates. The automated suite covers only a bounded fragment of that domain. It therefore provides computational corroboration of the claims within the tested ranges but does not establish their validity over the full mathematical domain.

The suite also does not establish the underlying cryptographic hardness assumptions, including the EUF-CMA security of Ed25519 and the one-wayness of SHA-512/256. It does not establish the random-oracle idealisation or the probabilistic layer of the security reductions, including advantage bookkeeping over the randomness used in the experiments.

For the security lemmas, only the deterministic core is exercised. The forger is simulated using the client's own signing key, while the reduction identities are checked on a toy ratchet that is invertible by construction.

The precise scope and limitations of these automated checks are documented in **Appendix B** of the report.

## Attribution and Acknowledgment

Aristotle-Harmonic is acknowledged as an AI-assisted research and development tool used during the preparation of this project.

Where appropriate, contributions made through GitHub issues, pull requests, or other project discussions may be attributed to `@Aristotle-Harmonic`. This attribution does **not** imply authorship or independent responsibility for the project.

## License

This project is licensed under the Apache License 2.0. See the [LICENSE](LICENSE) file for details.
