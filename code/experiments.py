"""Measurement suite for the SPA prototype.

Produces the raw numbers quoted in the Results chapter:

  E1  token generation latency (ratchet + Ed25519 signing)
  E2  verification latency of the stateless verifier as a function of the sequence gap
  E3  verification cost of a counter-based (HOTP) verifier as a function of the gap,
      including the desynchronisation lockout beyond the look-ahead window
  E4  token payload sizes
  E5  ratchet step cost

Results are written to ``results/*.csv'' and summarised on standard output.
"""

from __future__ import annotations

import csv
import os
import platform
import statistics
import struct
import sys
import time

from spa_otp import (
    Client,
    HOTPVerifier,
    Token,
    Verifier,
    TOKEN_BYTES,
    hotp,
    kdf,
)

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(os.path.dirname(HERE), "results")
os.makedirs(RESULTS, exist_ok=True)

REPEATS = 2000
GAPS = [1, 2, 5, 10, 50, 100, 500, 1000, 10_000, 100_000, 1_000_000]


def stats(samples_us):
    ordered = sorted(samples_us)
    return {
        "n": len(ordered),
        "mean": statistics.fmean(ordered),
        "median": statistics.median(ordered),
        "stdev": statistics.stdev(ordered) if len(ordered) > 1 else 0.0,
        "p95": ordered[int(0.95 * (len(ordered) - 1))],
        "min": ordered[0],
        "max": ordered[-1],
    }


def write_csv(name, fieldnames, rows):
    path = os.path.join(RESULTS, name)
    with open(path, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


def e1_generation():
    client = Client()
    for _ in range(200):  # warm-up
        client.generate()
    samples = []
    for _ in range(REPEATS):
        start = time.perf_counter_ns()
        client.generate()
        samples.append((time.perf_counter_ns() - start) / 1000.0)
    return stats(samples)


def e2_verification_vs_gap():
    client = Client()
    pk = client.public_key_bytes()
    rows = []
    for gap in GAPS:
        verifier = Verifier(pk)
        token = client.generate()
        # Re-label the token index to sit exactly `gap' above the mark: the client
        # would have reached that index after `gap - 1' silent ratchet steps.
        probe = Token(token.index, token.nonce, token.sig)
        samples = []
        for _ in range(200):  # warm-up
            verifier.accept(probe)
        for _ in range(REPEATS):
            v = Verifier(pk, mark=max(probe.index - gap, 0))
            start = time.perf_counter_ns()
            decision = v.verify(probe)
            samples.append((time.perf_counter_ns() - start) / 1000.0)
            assert decision
        summary = stats(samples)
        summary["gap"] = gap
        rows.append(summary)
    return rows


def e3_hotp_vs_gap(window=1000):
    secret = os.urandom(20)
    rows = []
    for gap in [g for g in GAPS if g <= 100_000]:
        samples = []
        evaluations = None
        accepted = None
        repeats = REPEATS if gap <= 100 else max(20, REPEATS // gap)
        for _ in range(repeats):
            verifier = HOTPVerifier(secret, window=window)
            code = hotp(secret, gap)
            start = time.perf_counter_ns()
            accepted = verifier.verify(code)
            samples.append((time.perf_counter_ns() - start) / 1000.0)
            evaluations = verifier.evaluations
        summary = stats(samples)
        summary["gap"] = gap
        summary["evaluations"] = evaluations
        summary["accepted"] = accepted
        rows.append(summary)
    return rows


def e4_payload():
    client = Client()
    token = client.generate()
    return {
        "binary_bytes": len(token.encode()),
        "declared_bytes": TOKEN_BYTES,
        "base32_chars": len(token.to_base32()),
        "hotp6_chars": 6,
        "verifier_state_bytes": 32 + 8,  # public key + high-water mark
        "client_state_bytes": 32 + 32 + 8,  # signing key + ratchet state + index
    }


def e5_ratchet():
    state = os.urandom(32)
    for _ in range(1000):
        state = kdf(state)
    samples = []
    for _ in range(REPEATS):
        start = time.perf_counter_ns()
        state = kdf(state)
        samples.append((time.perf_counter_ns() - start) / 1000.0)
    return stats(samples)


def main() -> int:
    print("environment:", platform.python_version(), platform.machine(), platform.system())

    gen = e1_generation()
    write_csv("e1_generation.csv", list(gen.keys()), [gen])
    print(f"E1 generation: mean {gen['mean']:.1f} us, median {gen['median']:.1f} us, "
          f"p95 {gen['p95']:.1f} us")

    ver = e2_verification_vs_gap()
    write_csv("e2_verification_vs_gap.csv", list(ver[0].keys()), ver)
    print("E2 stateless verification (us): " +
          ", ".join(f"gap {r['gap']}: {r['mean']:.1f}" for r in ver))

    hotp_rows = e3_hotp_vs_gap()
    write_csv("e3_hotp_vs_gap.csv", list(hotp_rows[0].keys()), hotp_rows)
    print("E3 HOTP window search (us): " +
          ", ".join(f"gap {r['gap']}: {r['mean']:.1f} ({r['evaluations']} evals, "
                    f"accepted={r['accepted']})" for r in hotp_rows))

    payload_row = e4_payload()
    write_csv("e4_payload.csv", list(payload_row.keys()), [payload_row])
    print("E4 payload:", payload_row)

    ratchet = e5_ratchet()
    write_csv("e5_ratchet.csv", list(ratchet.keys()), [ratchet])
    print(f"E5 ratchet step: mean {ratchet['mean']:.3f} us")

    return 0


if __name__ == "__main__":
    sys.exit(main())
