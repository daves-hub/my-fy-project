"""Produce the figures of the Results chapter from the measured CSV data."""

from __future__ import annotations

import csv
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(ROOT, "results")
IMAGES = os.path.join(ROOT, "images")
os.makedirs(IMAGES, exist_ok=True)

plt.rcParams.update({
    "font.size": 10,
    "figure.figsize": (6.0, 3.6),
    "axes.grid": True,
    "grid.alpha": 0.3,
    "savefig.bbox": "tight",
})


def read(name):
    with open(os.path.join(RESULTS, name)) as handle:
        return list(csv.DictReader(handle))


def fig_latency_vs_gap():
    spa = read("e2_verification_vs_gap.csv")
    hotp = read("e3_hotp_vs_gap.csv")
    fig, ax = plt.subplots()
    ax.plot([int(r["gap"]) for r in spa], [float(r["mean"]) for r in spa],
            marker="o", label="Proposed stateless verifier")
    accepted = [r for r in hotp if r["accepted"] == "True"]
    rejected = [r for r in hotp if r["accepted"] != "True"]
    ax.plot([int(r["gap"]) for r in accepted], [float(r["mean"]) for r in accepted],
            marker="s", label="HOTP look-ahead search ($W=1000$)")
    if rejected:
        ax.plot([int(r["gap"]) for r in rejected], [float(r["mean"]) for r in rejected],
                marker="x", linestyle="--", color="tab:red",
                label="HOTP: window exhausted (lockout)")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Sequence gap $d$ between verifier mark and presented index")
    ax.set_ylabel("Verification latency (µs)")
    ax.legend(loc="upper left", fontsize=8)
    fig.savefig(os.path.join(IMAGES, "latency-vs-gap.pdf"))
    plt.close(fig)


def fig_operation_costs():
    gen = read("e1_generation.csv")[0]
    ver = read("e2_verification_vs_gap.csv")[0]
    ratchet = read("e5_ratchet.csv")[0]
    labels = ["Ratchet step\n(SHA-512/256)", "Token generation\n(ratchet + sign)",
              "Token verification\n(Ed25519)"]
    values = [float(ratchet["mean"]), float(gen["mean"]), float(ver["mean"])]
    fig, ax = plt.subplots()
    bars = ax.bar(labels, values, color=["tab:green", "tab:blue", "tab:orange"])
    ax.set_ylabel("Mean latency (µs)")
    ax.set_yscale("log")
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, value * 1.1, f"{value:.1f}",
                ha="center", fontsize=9)
    fig.savefig(os.path.join(IMAGES, "operation-costs.pdf"))
    plt.close(fig)


def fig_payload():
    row = read("e4_payload.csv")[0]
    labels = ["HOTP/TOTP\n6-digit code", "Proposed token\n(binary)",
              "Proposed token\n(Base32 text)", "Verifier state\nper user"]
    values = [3, int(row["binary_bytes"]), int(row["base32_chars"]),
              int(row["verifier_state_bytes"])]
    fig, ax = plt.subplots()
    bars = ax.bar(labels, values, color="tab:purple")
    ax.set_ylabel("Size (bytes)")
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, value + 2, str(value),
                ha="center", fontsize=9)
    fig.savefig(os.path.join(IMAGES, "payload-sizes.pdf"))
    plt.close(fig)


def main() -> None:
    fig_latency_vs_gap()
    fig_operation_costs()
    fig_payload()
    print("figures written to", IMAGES)


if __name__ == "__main__":
    main()
