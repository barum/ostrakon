# SPDX-License-Identifier: Apache-2.0

"""
bench.py — OstrakonSeal Python reference micro-benchmarks.

Methodology shared by every OstrakonSeal bench harness (TSEAL-00089,
ostrakon-seal/benchmarks/README.md): fixed warm-up, then 5 trials of a fixed
iteration count; each trial records wall-clock time (time.perf_counter) and
process CPU time (time.process_time); the row reports the median trial of each:
    <operation, left 40c> <ops/sec> ops/sec  (<wall ns/op> ns/op wall, <cpu ns/op> ns/op cpu)

The two ``part_1MB`` rows time the two whole-message passes of a 1 MiB
envelope on their own (the AEAD, and the HMAC-SHA3-256 UtC commitment over
the ciphertext) through the reference's own private helpers, so the 1 MiB
cost can be attributed.

Run:
    cd ostrakon-seal/python && python3 bench.py
Capture:
    bash ostrakon-seal/benchmarks/capture.sh python
"""
from __future__ import annotations

import os
import statistics
import time

import ostrakon_seal


TRIALS = 5
WARMUP = 200
ITERS_KEYGEN = 200
ITERS_ENC_1KB = 500
ITERS_DEC_1KB = 500
ITERS_ENC_1MB = 30
ITERS_DEC_1MB = 30
WARMUP_1MB = 5
ITERS_PEEK = 100_000
ITERS_ENC_WITH_AD = 500


def _measure(label: str, iters: int, fn, warmup: int = WARMUP) -> None:
    for _ in range(warmup):
        fn()
    wall = []
    cpu = []
    for _ in range(TRIALS):
        w0 = time.perf_counter()
        c0 = time.process_time()
        for _ in range(iters):
            fn()
        cpu.append(time.process_time() - c0)
        wall.append(time.perf_counter() - w0)
    w = statistics.median(wall) / iters
    c = statistics.median(cpu) / iters
    print(f"{label:<40} {1 / w:>12.0f} ops/sec  ({w * 1e9:>10.0f} ns/op wall, {c * 1e9:>10.0f} ns/op cpu)")


def main() -> None:
    import cryptography

    print(
        "OstrakonSeal Python benchmarks (canonical reference, ostrakon_seal.py; "
        f"cryptography {cryptography.__version__})"
    )
    print(f"median of {TRIALS} trials; wall = perf_counter, cpu = process CPU time")
    print("-" * 70)

    # Pre-create artifacts so each measurement is the operation under test.
    priv, pub = ostrakon_seal.generate_keypair()
    pt_1kb = os.urandom(1024)
    pt_1mb = os.urandom(1024 * 1024)
    ostrakon_id_ad = os.urandom(41)
    env_1kb = ostrakon_seal.encrypt(pt_1kb, pub)
    env_1mb = ostrakon_seal.encrypt(pt_1mb, pub)
    env_ad = ostrakon_seal.encrypt(pt_1kb, pub, associated_data=ostrakon_id_ad)

    _measure("keygen (ML-KEM-1024)", ITERS_KEYGEN, lambda: ostrakon_seal.generate_keypair())
    _measure("encrypt_1KB (AES-256-GCM)", ITERS_ENC_1KB, lambda: ostrakon_seal.encrypt(pt_1kb, pub))
    _measure("decrypt_1KB (AES-256-GCM)", ITERS_DEC_1KB, lambda: ostrakon_seal.decrypt(env_1kb, priv, expected_ad=b""))
    _measure("encrypt_1MB (AES-256-GCM)", ITERS_ENC_1MB, lambda: ostrakon_seal.encrypt(pt_1mb, pub), WARMUP_1MB)
    _measure(
        "decrypt_1MB (AES-256-GCM)",
        ITERS_DEC_1MB,
        lambda: ostrakon_seal.decrypt(env_1mb, priv, expected_ad=b""),
        WARMUP_1MB,
    )
    # The two whole-message passes of the 1 MiB envelope, on their own.
    part_key = bytes(32)
    part_nonce = bytes(12)
    commit_input = env_1mb[:-32]  # header || KEM_CT || AD || AEAD_CT
    _measure(
        "part_1MB: AES-256-GCM pass only",
        ITERS_ENC_1MB,
        lambda: ostrakon_seal._aead_encrypt(ostrakon_seal.SUITE_MLKEM1024_AESGCM, part_key, part_nonce, pt_1mb, b""),
        WARMUP_1MB,
    )
    _measure(
        "part_1MB: HMAC-SHA3-256 commit only",
        ITERS_ENC_1MB,
        lambda: ostrakon_seal._hmac_sha3_256(part_key, commit_input),
        WARMUP_1MB,
    )
    _measure("peek_header", ITERS_PEEK, lambda: ostrakon_seal.peek_header(env_1kb))
    _measure("encrypt_with_ostrakon_id_ad", ITERS_ENC_WITH_AD, lambda: ostrakon_seal.encrypt(pt_1kb, pub, associated_data=ostrakon_id_ad))

    # ChaCha suite, just to record the delta vs AES.
    priv_c = ostrakon_seal.PrivateKey(priv.to_bytes(), suite=ostrakon_seal.SUITE_MLKEM1024_CHACHA)
    pub_c = ostrakon_seal.PublicKey(pub.to_bytes(), suite=ostrakon_seal.SUITE_MLKEM1024_CHACHA)
    env_1kb_c = ostrakon_seal.encrypt(pt_1kb, pub_c, suite=ostrakon_seal.SUITE_MLKEM1024_CHACHA)
    _measure(
        "encrypt_1KB (ChaCha20-Poly1305)",
        ITERS_ENC_1KB,
        lambda: ostrakon_seal.encrypt(pt_1kb, pub_c, suite=ostrakon_seal.SUITE_MLKEM1024_CHACHA),
    )
    _measure(
        "decrypt_1KB (ChaCha20-Poly1305)",
        ITERS_DEC_1KB,
        lambda: ostrakon_seal.decrypt(env_1kb_c, priv_c, expected_ad=b""),
    )

    # Hybrid suite 0x06 (PQCK-00021): X25519 + ML-KEM-1024 + AES-256-GCM + UtC.
    # X25519 keygen + ECDH adds a measurable but small overhead on top of ML-KEM.
    priv_h, pub_h = ostrakon_seal.generate_keypair(suite=ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
    env_1kb_h = ostrakon_seal.encrypt(pt_1kb, pub_h, suite=ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
    _measure(
        "keygen (hybrid X25519+ML-KEM-1024)",
        ITERS_KEYGEN,
        lambda: ostrakon_seal.generate_keypair(suite=ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM),
    )
    _measure(
        "encrypt_1KB (hybrid suite 0x06)",
        ITERS_ENC_1KB,
        lambda: ostrakon_seal.encrypt(pt_1kb, pub_h, suite=ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM),
    )
    _measure(
        "decrypt_1KB (hybrid suite 0x06)",
        ITERS_DEC_1KB,
        lambda: ostrakon_seal.decrypt(env_1kb_h, priv_h, expected_ad=b""),
    )


if __name__ == "__main__":
    main()
