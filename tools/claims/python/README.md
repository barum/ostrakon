# Claim validation, Python leg (TESS-00091)

[claims.py](claims.py) tests every claim in [../claims.json](../claims.json) whose `languages` include
`python`, against the repository's Python references (OstrakonID, OstrakonHash, OstrakonSeal v1 and the
v2 draft, OstrakonMark) and independent comparators. Each test tries to refute its claim. A claim is
`confirmed` only when the measurement supports it as worded. `partial` and `refuted` results carry a
truthful rewrite in `notes`.

## Setup

Use a private virtual environment, installed only from the hash-pinned CI lock (CLAUDE.md invariant 7):

```bash
python3 -m venv /path/to/own/venv
/path/to/own/venv/bin/pip install --require-hashes --no-deps -r tools/check/python/requirements-ci-lock.txt
```

The comparators come from the standard library (`uuid.uuid7`, `hashlib`, `hmac`) and the lock
(`cryptography` for ML-KEM, X25519 and the AEADs; `pycryptodome` for an independent SHAKE-256 and cSHAKE256;
`kyber-py` for ML-KEM-512 sizes and the encapsulation-randomness seam). Nothing else is installed.

## Run

```bash
venv/bin/python -B tools/claims/python/claims.py --out tools/claims/results/python.json   # full, regenerate
venv/bin/python -B tools/claims/python/claims.py --check     # exit 1 if any verdict differs from the committed file
venv/bin/python -B tools/claims/python/claims.py --quick --only C-ID-007,C-MARK-013
```

`--check` compares verdicts only. Measured numbers, such as CPU times, are expected to vary between runs.
A change in a performance claim's verdict (`PERF_CLAIMS` in `claims.py`) is printed but does not fail
the check. When the 1-minute load average is above the CPU count, a performance ratio that misses its
bound is reported as `untestable-here`, not `refuted`.
`--quick` uses smaller samples. Its verdicts should match the full run's, but the committed file comes
from a full run.

## Method

- Performance: CPU time (`time.process_time`). Competing operations run interleaved, and the fastest
  round of each is used. Only ratios or loose bounds (4x) are compared, because the host is shared.
- Statistics: fixed sample sizes. Every check reports its z-scores, chi-square p-values or Wilson
  intervals. Simulations that need no OS randomness use a seeded `random.Random`.
- Math: exact, with `fractions.Fraction`, integers and `decimal`.
- OstrakonMark statistics compute pattern bits with an independent KMAC256 built on pycryptodome's
  cSHAKE256 (the port's pure-Python Keccak is too slow for 1e5 candidates). Before use, that KMAC256 is
  checked against the NIST samples, the subkey vectors and the port itself.
- Sample sizes that are smaller than the plan asks for, such as the OstrakonMark bijection, are stated
  in the claim's `notes`.
