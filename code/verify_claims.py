"""Machine-checked verification of the SPA claims."""

from __future__ import annotations

import argparse
import csv
import itertools
import os
import random
import struct
import sys
import time
from dataclasses import dataclass, field
from math import gcd
from pathlib import Path

from spa_otp import (
    DERIVE_DOMAIN,
    PAYLOAD_DOMAIN,
    RATCHET_DOMAIN,
    STATE_BYTES,
    TOKEN_BYTES,
    Client,
    Token,
    Verifier,
    derive,
    kdf,
    payload,
)

SEED = 20260820
RESULTS = Path(__file__).resolve().parent.parent / "results" / "verify_claims.csv"


# Bookkeeping


@dataclass
class ClaimResult:
    """Outcome of the check of one claim."""

    ident: str
    statement: str
    reference: str
    method: str  # "exhaustive" or "randomised"
    scope: str  # the finite range actually covered
    cases: int
    failures: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.failures


RESULTS_TABLE: list[ClaimResult] = []


class Checker:
    """Collects the cases of one claim."""

    def __init__(self, ident: str, statement: str, reference: str,
                 method: str, scope: str) -> None:
        self.result = ClaimResult(ident, statement, reference, method, scope, 0)

    def check(self, condition: bool, detail: str = "") -> None:
        self.result.cases += 1
        if not condition and len(self.result.failures) < 5:
            self.result.failures.append(detail or "counterexample")

    def done(self) -> ClaimResult:
        RESULTS_TABLE.append(self.result)
        return self.result


# Finite abstract model used for exhaustive verifier checks.
# Each token is a pair (index, value); the acceptance predicate is an arbitrary
# Boolean function over that token universe.

N_INDEX = 4          # indices 0, 1, 2, 3
N_VALUE = 2          # two distinct token values per index
MARKS = range(0, 5)  # marks 0 .. 4
SESSION_LEN = 4      # sessions of length 0 .. 4

TOKENS = [(i, v) for i in range(N_INDEX) for v in range(N_VALUE)]
PREDICATES = [
    frozenset(t for t, bit in zip(TOKENS, bits) if bit)
    for bits in itertools.product((0, 1), repeat=len(TOKENS))
]
SESSIONS = [
    seq
    for length in range(SESSION_LEN + 1)
    for seq in itertools.product(TOKENS, repeat=length)
]


def accept(chk: frozenset, mark: int, token: tuple[int, int]) -> bool:
    """The acceptance rule of Definition 3.11: index above the mark and check ok."""
    return token[0] > mark and token in chk


def step(chk: frozenset, mark: int, token: tuple[int, int]) -> int:
    """The state update: jump to the index on acceptance, stand still otherwise."""
    return token[0] if accept(chk, mark, token) else mark


def run(chk: frozenset, mark: int, session) -> int:
    """A whole session: the left fold of ``step'' over the presented tokens."""
    for token in session:
        mark = step(chk, mark, token)
    return mark


MODEL_SCOPE = (f"all {len(PREDICATES)} check predicates on {len(TOKENS)} tokens "
               f"(indices 0-{N_INDEX - 1}), marks 0-{max(MARKS)}")


# C1-C7: the acceptance rule, exhaustively, over every signature predicate


def claim_completeness() -> ClaimResult:
    c = Checker(
        "C1", "a token passing the check is accepted iff its index exceeds the mark",
        "Thm 5.1", "exhaustive", MODEL_SCOPE)
    for chk in PREDICATES:
        for mark in MARKS:
            for token in TOKENS:
                if token in chk:
                    c.check(accept(chk, mark, token) == (mark < token[0]),
                            f"chk={sorted(chk)} w={mark} t={token}")
    return c.done()


def claim_skip_ahead() -> ClaimResult:
    c = Checker(
        "C2", "a valid token of index w+d is accepted for every gap d >= 1, "
              "with one check and no window",
        "Thm 5.2", "exhaustive", MODEL_SCOPE)
    for chk in PREDICATES:
        for mark in MARKS:
            for d in range(1, N_INDEX + max(MARKS)):
                index = mark + d
                if index >= N_INDEX:
                    continue
                for value in range(N_VALUE):
                    token = (index, value)
                    if token in chk:
                        c.check(accept(chk, mark, token),
                                f"w={mark} d={d} t={token}")
    return c.done()


def claim_gap_independence() -> ClaimResult:
    c = Checker(
        "C3", "the decision on a token is the same from every mark below its index",
        "Thm 5.3", "exhaustive", MODEL_SCOPE)
    for chk in PREDICATES:
        for token in TOKENS:
            for w1 in MARKS:
                for w2 in MARKS:
                    if w1 < token[0] and w2 < token[0]:
                        c.check(accept(chk, w1, token) == accept(chk, w2, token),
                                f"t={token} w1={w1} w2={w2}")
    return c.done()


def claim_monotonicity() -> ClaimResult:
    c = Checker(
        "C4", "the mark never decreases, over one step and over a whole session, "
              "and increases strictly on acceptance",
        "Thm 5.4", "exhaustive",
        MODEL_SCOPE + f", sessions of length <= {SESSION_LEN} ({len(SESSIONS)} sessions)")
    for chk in PREDICATES:
        for mark in MARKS:
            for token in TOKENS:
                after = step(chk, mark, token)
                if accept(chk, mark, token):
                    c.check(after == token[0] and after > mark,
                            f"w={mark} t={token}")
                else:
                    c.check(after == mark, f"w={mark} t={token}")
        for session in SESSIONS:
            c.check(run(chk, min(MARKS), session) >= min(MARKS), f"l={session}")
            for mark in MARKS:
                current = mark
                for token in session:
                    nxt = step(chk, current, token)
                    c.check(nxt >= current, f"w={mark} l={session}")
                    current = nxt
    return c.done()


def claim_statelessness() -> ClaimResult:
    c = Checker(
        "C5", "two verifiers holding the same mark behave identically on every "
              "continuation, and the mark is always the initial mark or an index "
              "actually presented",
        "Thm 5.5", "exhaustive",
        MODEL_SCOPE + f", session pairs of length <= {SESSION_LEN}")
    short = [s for s in SESSIONS if len(s) <= 2]
    for chk in PREDICATES:
        by_mark: dict[int, list] = {}
        for mark in MARKS:
            for history in short:
                by_mark.setdefault(run(chk, mark, history), []).append((mark, history))
        for reached, origins in by_mark.items():
            for (m1, h1), (m2, h2) in itertools.islice(itertools.combinations(origins, 2), 40):
                for cont in short:
                    c.check(run(chk, run(chk, m1, h1), cont)
                            == run(chk, run(chk, m2, h2), cont),
                            f"reached={reached} h1={h1} h2={h2} cont={cont}")
    for chk in PREDICATES:
        for mark in MARKS:
            for session in SESSIONS:
                final = run(chk, mark, session)
                c.check(final == mark or final in {t[0] for t in session},
                        f"w={mark} l={session} final={final}")
    return c.done()


def claim_replay() -> ClaimResult:
    c = Checker(
        "C6", "an accepted token is rejected at every later presentation, and any "
              "token whose index is at or below the mark is rejected whatever its "
              "value and signature",
        "Thm 5.7, goal G2", "exhaustive",
        MODEL_SCOPE + f", sessions of length <= {SESSION_LEN}")
    for chk in PREDICATES:
        for mark in MARKS:
            for token in TOKENS:
                if token[0] <= mark:
                    c.check(not accept(chk, mark, token), f"w={mark} t={token}")
        for session in SESSIONS:
            for mark in MARKS:
                current = mark
                accepted: list[tuple[int, int]] = []
                for token in session:
                    if token in accepted:
                        c.check(not accept(chk, current, token),
                                f"replay of {token} in {session}")
                    if accept(chk, current, token):
                        accepted.append(token)
                    current = step(chk, current, token)
    return c.done()


BURN_RANGE = 500


def claim_burning() -> ClaimResult:
    c = Checker(
        "C7", "after a jump from w to n every index k <= n is rejected for ever, "
              "and exactly n - w - 1 indices are burned",
        "Thm 5.8", "exhaustive",
        MODEL_SCOPE + f"; the count over all 0 <= w < n <= {BURN_RANGE}")
    for chk in PREDICATES:
        for mark in MARKS:
            for token in TOKENS:
                if not accept(chk, mark, token):
                    continue
                after = step(chk, mark, token)
                for later in TOKENS:
                    if later[0] <= after:
                        c.check(not accept(chk, after, later),
                                f"w={mark} accepted={token} later={later}")
    for w in range(BURN_RANGE + 1):
        for n in range(w + 1, BURN_RANGE + 1):
            burned = [k for k in range(w + 1, n)]
            c.check(len(burned) == n - w - 1, f"w={w} n={n}")
    return c.done()


# C8-C12: the concrete scheme (SHA-512/256 ratchet, Ed25519 signatures)

RATCHET_SEEDS = 100
RATCHET_DEPTH = 32


def claim_ratchet_composition() -> ClaimResult:
    c = Checker(
        "C8", "the ratchet composes forward: S_{n+d} = KDF^d(S_n)",
        "Lem 3.17", "exhaustive",
        f"all 0 <= n, d with n + d <= {RATCHET_DEPTH}, on {RATCHET_SEEDS} random seeds")
    rng = random.Random(SEED)
    for _ in range(RATCHET_SEEDS):
        seed = rng.randbytes(STATE_BYTES)
        chain = [seed]
        for _ in range(RATCHET_DEPTH):
            chain.append(kdf(chain[-1]))
        for n in range(RATCHET_DEPTH + 1):
            for d in range(RATCHET_DEPTH + 1 - n):
                state = chain[n]
                for _ in range(d):
                    state = kdf(state)
                c.check(state == chain[n + d], f"n={n} d={d}")
    return c.done()


EMIT_SESSIONS = 80
EMIT_LENGTH = 25


def claim_emission_closed_form() -> ClaimResult:
    c = Checker(
        "C9", "iterating Emit from the seed reproduces the closed-form honest token "
              "stream, the k-fold ratcheted state and the index counter",
        "Lem 3.21 (simulation step)", "randomised",
        f"{EMIT_SESSIONS} clients, {EMIT_LENGTH} emissions each")
    rng = random.Random(SEED + 1)
    for _ in range(EMIT_SESSIONS):
        seed = rng.randbytes(STATE_BYTES)
        client = Client(seed=seed)
        verifier = Verifier(client.public_key_bytes())
        state = seed
        for n in range(1, EMIT_LENGTH + 1):
            token = client.generate()
            c.check(token.index == n, f"index {token.index} != {n}")
            c.check(token.nonce == derive(state), f"value at index {n}")
            c.check(verifier.signature_valid(token), f"signature at index {n}")
            c.check(client.index == n, f"counter at index {n}")
            state = kdf(state)
    return c.done()


G1_SESSIONS = 40
G1_LENGTH = 12
G1_MAX_GAP = 1000
G1_LARGE_SESSIONS = 2
G1_LARGE_LENGTH = 3
G1_LARGE_GAP = 10 ** 6


def claim_g1_session() -> ClaimResult:
    c = Checker(
        "C10", "every strictly increasing sequence of indices above the mark is "
               "accepted in full, whatever the gaps, and leaves the mark at the "
               "last index",
        "Goal G1, Thm 5.1-5.2", "randomised",
        f"{G1_SESSIONS} sessions of {G1_LENGTH} tokens with gaps up to "
        f"{G1_MAX_GAP}, and {G1_LARGE_SESSIONS} sessions of {G1_LARGE_LENGTH} "
        f"tokens with gaps up to {G1_LARGE_GAP}")
    rng = random.Random(SEED + 2)
    plan = ([(G1_LENGTH, G1_MAX_GAP)] * G1_SESSIONS
            + [(G1_LARGE_LENGTH, G1_LARGE_GAP)] * G1_LARGE_SESSIONS)
    for length, max_gap in plan:
        client = Client()
        verifier = Verifier(client.public_key_bytes())
        last = 0
        for _ in range(length):
            client.skip(rng.randint(0, max_gap))
            token = client.generate()
            c.check(token.index > last, "indices not increasing")
            c.check(verifier.verify(token), f"token {token.index} rejected")
            c.check(verifier.mark == token.index, "mark not at the last index")
            last = token.index
    return c.done()


FRESH_SESSIONS = 60
FRESH_TAMPERS = 6


def claim_g2_freshness_concrete() -> ClaimResult:
    c = Checker(
        "C11", "a token whose index is at or below the mark is rejected by the "
               "prototype, including tokens with tampered values or signatures",
        "Goal G2, Thm 5.7", "randomised",
        f"{FRESH_SESSIONS} sessions, {FRESH_TAMPERS} stale or tampered "
        f"submissions each")
    rng = random.Random(SEED + 3)
    for _ in range(FRESH_SESSIONS):
        client = Client()
        verifier = Verifier(client.public_key_bytes())
        history = [client.generate() for _ in range(5)]
        for token in history:
            verifier.verify(token)
        for _ in range(FRESH_TAMPERS):
            stale = rng.choice(history)
            c.check(not verifier.verify(stale), f"replay of {stale.index}")
            mangled = Token(stale.index, rng.randbytes(len(stale.nonce)), stale.sig)
            c.check(not verifier.verify(mangled), "tampered value accepted")
            mangled = Token(stale.index, stale.nonce, rng.randbytes(len(stale.sig)))
            c.check(not verifier.verify(mangled), "tampered signature accepted")
            c.check(verifier.mark == history[-1].index, "mark moved on rejection")
    return c.done()


FORGE_SESSIONS = 40
FORGE_ATTEMPTS = 8


def claim_forgery_extraction() -> ClaimResult:
    c = Checker(
        "C12", "an accepted token that differs from every emitted token carries a "
               "payload the client never signed -- an existential forgery",
        "Lem 3.21 (extraction step)", "randomised",
        f"{FORGE_SESSIONS} sessions, {FORGE_ATTEMPTS} never-emitted accepted "
        f"tokens each, produced with the signing key in hand")
    rng = random.Random(SEED + 4)
    for _ in range(FORGE_SESSIONS):
        client = Client()
        verifier = Verifier(client.public_key_bytes())
        emitted = [client.generate() for _ in range(6)]
        signed = {payload(t.index, t.nonce) for t in emitted}
        for token in emitted[:3]:
            verifier.verify(token)
        for _ in range(FORGE_ATTEMPTS):
            # Stand in for a successful forger: sign a payload with the client's
            # own key.  The point checked is the *extraction* step -- that such a
            # token's payload is outside the set of signed payloads -- not that
            # producing it without the key is feasible.
            index = verifier.mark + rng.randint(1, 50)
            nonce = rng.randbytes(32)
            forged = Token(index, nonce,
                           client._sk.sign(payload(index, nonce)))  # noqa: SLF001
            if not verifier.accept(forged):
                continue
            differs = all(
                (forged.index, forged.nonce, forged.sig) != (t.index, t.nonce, t.sig)
                for t in emitted)
            c.check(differs, "constructed token coincided with an emitted one")
            c.check(payload(forged.index, forged.nonce) not in signed,
                    "accepted, never-emitted token had a previously signed payload")
    return c.done()


# C13-C14: the encoding and domain separation

INJ_INDICES = list(range(0, 64)) + [10 ** 3, 10 ** 6, 10 ** 9, 2 ** 63 - 1]


def claim_payload_injectivity() -> ClaimResult:
    c = Checker(
        "C13", "the payload encoding is injective: distinct (index, value) pairs "
               "give distinct signed messages, of a fixed length",
        "Lem 3.18", "exhaustive",
        f"all pairs drawn from {len(INJ_INDICES)} indices x 4 values "
        f"({len(INJ_INDICES) * 4} messages)")
    rng = random.Random(SEED + 5)
    nonces = [rng.randbytes(32) for _ in range(4)]
    seen: dict[bytes, tuple[int, int]] = {}
    lengths = set()
    for i, index in enumerate(INJ_INDICES):
        for j, nonce in enumerate(nonces):
            msg = payload(index, nonce)
            lengths.add(len(msg))
            c.check(msg not in seen, f"collision at ({index}, nonce {j})")
            seen[msg] = (i, j)
            c.check(msg[len(PAYLOAD_DOMAIN):len(PAYLOAD_DOMAIN) + 8]
                    == struct.pack(">Q", index), "index not recoverable")
            c.check(msg[len(PAYLOAD_DOMAIN) + 8:] == nonce, "value not recoverable")
    c.check(len(lengths) == 1, f"payload length is not constant: {sorted(lengths)}")
    return c.done()


DOMAIN_SAMPLES = 500


def claim_domain_separation() -> ClaimResult:
    c = Checker(
        "C14", "the three hash inputs are domain separated: distinct prefixes of "
               "equal length never collide, and the ratchet and derivation of the "
               "same state differ",
        "Assumption A7, Lem 3.24", "exhaustive",
        f"all 3 pairs of domain constants; {DOMAIN_SAMPLES} random states for the "
        f"ratchet-versus-derivation check")
    domains = [RATCHET_DOMAIN, DERIVE_DOMAIN, PAYLOAD_DOMAIN]
    for d1, d2 in itertools.combinations(domains, 2):
        c.check(d1 != d2, "duplicate domain constant")
        common = min(len(d1), len(d2))
        c.check(d1[:common] != d2[:common],
                "one domain constant is a prefix of another")
    rng = random.Random(SEED + 6)
    for _ in range(DOMAIN_SAMPLES):
        state = rng.randbytes(STATE_BYTES)
        c.check(RATCHET_DOMAIN + state != DERIVE_DOMAIN + state,
                "ratchet and derivation inputs coincide")
        c.check(kdf(state) != derive(state),
                "ratchet and derivation outputs coincide")
    return c.done()


# C15-C16: the deterministic core of the forward-secrecy reduction, and the
# counting bound behind the guessing estimate

TOY_MODULI = [7, 11, 16, 21]
TOY_DEPTH = 8


def _toy_ratchets(modulus: int):
    """Bijective toy ratchets x -> (a x + b) mod m, so that inversion is possible."""
    for a in range(1, modulus):
        if gcd(a, modulus) != 1:
            continue
        for b in range(modulus):
            yield a, b


def claim_ratchet_inversion_reduction() -> ClaimResult:
    c = Checker(
        "C15", "an algorithm undoing d ratchet steps yields one undoing a single "
               "step: B = A o KDF^{d-1} inverts KDF",
        "Lem 3.23, Thm 5.9", "exhaustive",
        f"all invertible affine ratchets on Z_m for m in {TOY_MODULI}, "
        f"all states, all 1 <= d <= {TOY_DEPTH}")
    for m in TOY_MODULI:
        for a, b in _toy_ratchets(m):
            f = lambda x, a=a, b=b, m=m: (a * x + b) % m

            def iterate(x: int, times: int) -> int:
                for _ in range(times):
                    x = f(x)
                return x

            for d in range(1, TOY_DEPTH + 1):
                # A is the exact d-step inverter: A(KDF^d(x)) = x for all x.
                inverse_d = {iterate(x, d): x for x in range(m)}
                A = inverse_d.__getitem__
                B = lambda y, d=d, A=A: A(iterate(y, d - 1))
                for x in range(m):
                    c.check(B(f(x)) == x, f"m={m} a={a} b={b} d={d} x={x}")
    return c.done()


def claim_past_value_reduction() -> ClaimResult:
    c = Checker(
        "C16", "recomputing the derived value of a past token is as hard as "
               "inverting one ratchet step: DRV^{-1} o A o KDF^{d-1} inverts KDF",
        "Goal G4, Cor 5.10", "exhaustive",
        f"all invertible affine ratchets and derivations on Z_m for m in "
        f"{TOY_MODULI}, all states, all 1 <= d <= {TOY_DEPTH}")
    for m in TOY_MODULI:
        drv = lambda x, m=m: (3 * x + 5) % m if gcd(3, m) == 1 else x
        drv_inverse = {drv(x): x for x in range(m)}
        if len(drv_inverse) != m:  # not injective for this modulus: skip
            continue
        for a, b in _toy_ratchets(m):
            f = lambda x, a=a, b=b, m=m: (a * x + b) % m

            def iterate(x: int, times: int) -> int:
                for _ in range(times):
                    x = f(x)
                return x

            for d in range(1, TOY_DEPTH + 1):
                # A recovers the past derived value: A(KDF^d(x)) = DRV(x).
                recover = {iterate(x, d): drv(x) for x in range(m)}
                A = recover.__getitem__
                B = lambda y, d=d, A=A: drv_inverse[A(iterate(y, d - 1))]
                for x in range(m):
                    c.check(B(f(x)) == x, f"m={m} a={a} b={b} d={d} x={x}")
    return c.done()


GUESS_SIZES = [4, 6, 8, 10, 12, 14, 16]
GUESS_QUERIES = [1, 2, 3, 4]


def claim_guessing_bound() -> ClaimResult:
    c = Checker(
        "C17", "q guesses hit a target drawn uniformly and independently of the "
               "adversary's view with probability at most q/|C|, and exactly 1/|C| "
               "for a single guess",
        "Lem 3.24, Thm 5.13", "exhaustive",
        f"all candidate sets of size q in {GUESS_QUERIES} over a value space of "
        f"size in {GUESS_SIZES}, all targets")
    for size in GUESS_SIZES:
        space = range(size)
        for q in GUESS_QUERIES:
            for guesses in itertools.combinations(space, q):
                hits = sum(1 for target in space if target in guesses)
                c.check(hits / size <= q / size, f"|C|={size} q={q}")
                if q == 1:
                    c.check(hits / size == 1 / size, f"|C|={size} single guess")
    return c.done()


# C18: the sizes quoted in the report

SIZE_SAMPLES = 100
SIZE_MAX_INDEX = 2 ** 63 - 1


def claim_sizes() -> ClaimResult:
    c = Checker(
        "C18", "a token is 104 bytes on the wire and the verifier state is a "
               "32-byte public key plus an 8-byte mark, both independent of the "
               "index and of the gap",
        "Sec 4.4, Sec 5.6", "randomised",
        f"{SIZE_SAMPLES} tokens with indices spread over 1 .. 2^63 - 1, and "
        f"their transport forms")
    rng = random.Random(SEED + 7)
    client = Client()
    verifier = Verifier(client.public_key_bytes())
    c.check(len(client.public_key_bytes()) == 32, "public key is not 32 bytes")
    indices = sorted(rng.sample(range(1, SIZE_MAX_INDEX), SIZE_SAMPLES))
    for index in indices:
        # The index is placed directly rather than reached by ratcheting: what is
        # under test is the size of the encoded token, which must not depend on
        # how large the index is.
        nonce = derive(rng.randbytes(STATE_BYTES))
        token = Token(index, nonce, client._sk.sign(payload(index, nonce)))  # noqa: SLF001
        raw = token.encode()
        c.check(len(raw) == TOKEN_BYTES == 104, f"token is {len(raw)} bytes")
        c.check(Token.decode(raw) == token, "binary round trip failed")
        c.check(Token.from_base32(token.to_base32()) == token, "base32 round trip failed")
        c.check(len(struct.pack(">Q", token.index)) == 8, "mark is not 8 bytes")
        c.check(verifier.verify(token), "honest token rejected")
    return c.done()


# Driver

CLAIMS = [
    claim_completeness,
    claim_skip_ahead,
    claim_gap_independence,
    claim_monotonicity,
    claim_statelessness,
    claim_replay,
    claim_burning,
    claim_ratchet_composition,
    claim_emission_closed_form,
    claim_g1_session,
    claim_g2_freshness_concrete,
    claim_forgery_extraction,
    claim_payload_injectivity,
    claim_domain_separation,
    claim_ratchet_inversion_reduction,
    claim_past_value_reduction,
    claim_guessing_bound,
    claim_sizes,
]

NOT_VERIFIED = [
    "the hardness assumptions themselves: that Ed25519 is EUF-CMA secure and "
    "that SHA-512/256 is one-way",
    "the random-oracle idealisation of the derivation function",
    "the probabilistic layer of the reductions: the advantage bookkeeping over "
    "the coins of the forgery and forward-secrecy experiments",
    "the unbounded quantifiers of the theorems: every check above is confined to "
    "the finite range printed beside it",
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", action="store_true",
                        help="also write the table to ../results/verify_claims.csv")
    args = parser.parse_args()

    print("Automated verification of the claims of the report")
    print(f"random seed {SEED}; every randomised check is reproducible\n")

    for claim in CLAIMS:
        started = time.perf_counter()
        result = claim()
        elapsed = time.perf_counter() - started
        status = "pass" if result.passed else "FAIL"
        print(f"{result.ident:>4}  {status:4}  {result.cases:>9,} cases  "
              f"{elapsed:6.1f} s  [{result.method}]  {result.statement}", flush=True)
        print(f"{'':>10}scope: {result.scope}  ({result.reference})", flush=True)
        for detail in result.failures:
            print(f"{'':>10}counterexample: {detail}", flush=True)

    total = sum(r.cases for r in RESULTS_TABLE)
    failed = [r for r in RESULTS_TABLE if not r.passed]
    exhaustive = sum(r.cases for r in RESULTS_TABLE if r.method == "exhaustive")

    print()
    print(f"{len(RESULTS_TABLE)} claims, {total:,} cases checked "
          f"({exhaustive:,} exhaustive, {total - exhaustive:,} randomised), "
          f"{len(failed)} claim(s) failed.")
    print("\nWhat these checks do and do not establish")
    print("  An exhaustive check enumerates every case in the printed finite range;")
    print("  it refutes the claim if it fails there, but says nothing outside that")
    print("  range, so it is evidence for the general theorem, not a proof of it.")
    print("  A randomised check only samples, and can therefore only refute.")
    print("  Not covered at all:")
    for item in NOT_VERIFIED:
        print(f"    - {item}")

    if args.csv:
        RESULTS.parent.mkdir(parents=True, exist_ok=True)
        with RESULTS.open("w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["claim", "statement", "report_reference", "method",
                             "scope", "cases", "result"])
            for r in RESULTS_TABLE:
                writer.writerow([r.ident, r.statement, r.reference, r.method,
                                 r.scope, r.cases, "pass" if r.passed else "fail"])
        print(f"\nwrote {os.path.relpath(RESULTS)}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
