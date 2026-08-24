"""Property checks for the SPA prototype."""

from __future__ import annotations

import os
import random
import sys

from spa_otp import Client, Token, Verifier, derive, kdf, payload

random.seed(20260817)

FAILURES = []
CHECKS = 0


def check(name: str, condition: bool) -> None:
    global CHECKS
    CHECKS += 1
    if not condition:
        FAILURES.append(name)
        print(f"FAIL  {name}")


def new_pair(seed: bytes | None = None):
    client = Client(seed=seed)
    verifier = Verifier(client.public_key_bytes())
    return client, verifier


def test_completeness_and_monotonicity(trials: int = 200) -> None:
    for _ in range(trials):
        client, verifier = new_pair()
        for _ in range(random.randint(1, 20)):
            client.skip(random.randint(0, 5))
            token = client.generate()
            before = verifier.mark
            expected = token.index > before
            accepted = verifier.verify(token)
            check("V1 completeness", accepted == expected)
            check("V2 monotonicity", verifier.mark >= before)
            if accepted:
                check("V2 strict increase", verifier.mark == token.index > before)


def test_replay_and_burning(trials: int = 200) -> None:
    for _ in range(trials):
        client, verifier = new_pair()
        history = [client.generate() for _ in range(10)]
        client.skip(random.randint(1, 50))
        far = client.generate()
        check("V5 skip-ahead", verifier.verify(far))
        for token in history:
            check("V4 burning", not verifier.verify(token))
        check("V3 replay", not verifier.verify(far))


def test_tampering(trials: int = 200) -> None:
    for _ in range(trials):
        client, verifier = new_pair()
        token = client.generate()
        bad_index = Token(token.index + 1, token.nonce, token.sig)
        bad_nonce = Token(token.index, os.urandom(32), token.sig)
        flipped = bytearray(token.sig)
        flipped[random.randrange(len(flipped))] ^= 1 << random.randrange(8)
        bad_sig = Token(token.index, token.nonce, bytes(flipped))
        check("V6 tampered index", not verifier.accept(bad_index))
        check("V6 tampered nonce", not verifier.accept(bad_nonce))
        check("V6 tampered signature", not verifier.accept(bad_sig))
        check("V1 honest token", verifier.verify(token))


def test_wrong_key(trials: int = 100) -> None:
    for _ in range(trials):
        client, _ = new_pair()
        impostor, _ = new_pair()
        verifier = Verifier(client.public_key_bytes())
        check("V7 wrong key", not verifier.accept(impostor.generate()))


def test_ratchet(trials: int = 100) -> None:
    for _ in range(trials):
        seed = os.urandom(32)
        client = Client(seed=seed)
        state = seed
        for _ in range(random.randint(1, 30)):
            token = client.generate()
            check("V8 ratchet determinism", token.nonce == derive(state))
            state = kdf(state)
        check("V8 forward only", client.index >= 1)


def test_encoding(trials: int = 200) -> None:
    for _ in range(trials):
        client, _ = new_pair()
        token = client.generate()
        check("V9 binary round-trip", Token.decode(token.encode()) == token)
        check("V9 base32 round-trip", Token.from_base32(token.to_base32()) == token)
        check("V9 payload injective",
              payload(token.index, token.nonce) != payload(token.index + 1, token.nonce))


def test_pending_buffer(trials: int = 200) -> None:
    """V10: the recommended pending buffer removes accidental index burning."""
    for _ in range(trials):
        client, verifier = new_pair()
        staged = client.stage()
        for _ in range(random.randint(1, 5)):
            check("V10 stage is idempotent", client.stage() == staged)
        check("V10 stage burns no index", client.index == 0)
        client.discard()
        check("V10 discard burns no index", client.index == 0)
        again = client.stage()
        check("V10 re-stage is unchanged", again == staged)
        client.commit()
        check("V10 commit advances by one", client.index == staged.index == 1)
        check("V10 staged token verifies", verifier.verify(staged))
        nxt = client.generate()
        check("V10 sequence continues", nxt.index == 2 and verifier.verify(nxt))


def main() -> int:
    test_completeness_and_monotonicity()
    test_replay_and_burning()
    test_tampering()
    test_wrong_key()
    test_ratchet()
    test_encoding()
    core = CHECKS
    test_pending_buffer()
    if FAILURES:
        print(f"\n{len(FAILURES)} invariant(s) violated")
        return 1
    print(f"All invariants V1-V10 hold: {CHECKS} assertions passed, 0 failures "
          f"({core} for V1-V9, {CHECKS - core} for the pending buffer V10).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
