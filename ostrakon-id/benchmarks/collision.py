#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""
Collision arithmetic for the OstrakonID whitepaper (TID-00025).

Every collision figure quoted in ostrakon-id/latex/sec07_part6_security.tex is
produced by this script (the AI-scale chapter that also quoted it, sec12, was
retired in TESS-00045; its scenario output is kept for reference). Re-run it and
paste the output when a figure changes; do not edit the numbers by hand.

    python3 ostrakon-id/benchmarks/collision.py            # plain-text report
    python3 ostrakon-id/benchmarks/collision.py --latex    # LaTeX table rows

Model and assumptions
---------------------
* Random bits are uniform and independent (an OS CSPRNG, one draw per ID).
  Any bits a generator spends on a counter or a monotonic increment are NOT
  counted as random: the figures below are for many independent generators
  that each emit few IDs per time bucket, which is the worst case for
  collisions between generators. A single generator with a working counter
  never collides with itself.
* Time-prefixed formats (OstrakonID, UUIDv7, ULID: milliseconds; KSUID:
  seconds) can only collide inside one timestamp bucket. With an aggregate
  rate of R IDs/s and a bucket of w seconds, each bucket holds k = R*w IDs
  and the buckets are independent, so

      E[collisions] = (number of buckets) * k*(k-1)/2 / 2**b

  This grows linearly with time; it never "reaches the birthday bound".
* UUIDv4 has no timestamp, so all N IDs ever made share one space:

      E[collisions] = N*(N-1)/2 / 2**b

* P(at least one collision) = 1 - exp(-E)   (Poisson approximation; exact to
  the printed precision whenever k << 2**(b/2)).
* "Years to first collision" means the time until E[collisions] reaches 1.
  For the time-prefixed formats the time until P = 50 % is ln 2 ~ 0.69 times
  that; for UUIDv4 it is sqrt(ln 2) ~ 0.83 times that.
* OstrakonID's 16-bit counter starts at a random offset per millisecond, which
  adds some separation between generators, but it is not uniform, so it is
  ignored here: only the 256-bit tail is counted. The figures are therefore
  conservative for OstrakonID.
* Bit counts: UUIDv7 74 (rand_a 12 + rand_b 62, RFC 9562 with no counter
  method), ULID 80, KSUID 128, UUIDv4 122, OstrakonID 256.

Nothing here is a quantum figure. Grover and BHT need an oracle (a function
to evaluate); a randomly drawn identifier offers none, so quantum computers do
not change any number this script prints.
"""

from __future__ import annotations

import argparse
import math
from dataclasses import dataclass
from typing import Optional

SECONDS_PER_YEAR = 365.25 * 86400.0


@dataclass(frozen=True)
class Format:
    name: str
    random_bits: int
    bucket_seconds: Optional[float]  # None = no timestamp prefix


# Hypothetical narrower tails, printed for the rationale chapter (sec04).
HYPOTHETICAL = [
    Format("ms+128", 128, 1e-3),
]

FORMATS = [
    Format("OstrakonID", 256, 1e-3),
    Format("KSUID", 128, 1.0),
    Format("UUIDv4", 122, None),
    Format("ULID", 80, 1e-3),
    Format("UUIDv7", 74, 1e-3),
]


def expected_collisions(fmt: Format, rate_per_s: float, seconds: float) -> float:
    """Expected number of colliding pairs among IDs made at rate_per_s for seconds."""
    space = 2.0 ** fmt.random_bits
    if fmt.bucket_seconds is None:
        n = rate_per_s * seconds
        return n * (n - 1.0) / 2.0 / space
    buckets = seconds / fmt.bucket_seconds
    k = rate_per_s * fmt.bucket_seconds
    return buckets * k * (k - 1.0) / 2.0 / space


def p_any(e: float) -> float:
    """P(at least one collision) under the Poisson approximation."""
    return -math.expm1(-e)


def years_to_first_collision(fmt: Format, rate_per_s: float) -> float:
    """Years until E[collisions] = 1 at a sustained rate_per_s."""
    space = 2.0 ** fmt.random_bits
    if fmt.bucket_seconds is None:
        # n(n-1)/2 = space  ->  n ~ sqrt(2*space) (n is huge, the -1 is noise)
        n = math.sqrt(2.0 * space)
        return n / rate_per_s / SECONDS_PER_YEAR
    per_year = expected_collisions(fmt, rate_per_s, SECONDS_PER_YEAR)
    return 1.0 / per_year


def sci(x: float, digits: int = 2) -> str:
    return f"{x:.{digits}e}"


def tex_sci(x: float, digits: int = 1) -> str:
    mant, exp = f"{x:.{digits}e}".split("e")
    exp_i = int(exp)
    if exp_i == 0:
        return f"${mant}$"
    return f"${mant} \\times 10^{{{exp_i}}}$"


# Scenario from sec12: a 6-month run that produces 5e11 identifiers.
RUN_IDS = 5e11
RUN_SECONDS = 180 * 86400.0
TABLE_RATE = 1e9  # IDs per second, aggregate


def report() -> None:
    print("OstrakonID collision arithmetic (ostrakon-id/benchmarks/collision.py)")
    print()
    rate = RUN_IDS / RUN_SECONDS
    print(f"Scenario A: {RUN_IDS:.0e} IDs over 180 days "
          f"(aggregate {rate:.3e} IDs/s, {rate / 1000:.2f} IDs per ms)")
    print(f"  {'format':<10} {'bits':>4} {'E[collisions]':>14} {'P(>=1)':>12}")
    for fmt in FORMATS:
        e = expected_collisions(fmt, rate, RUN_SECONDS)
        print(f"  {fmt.name:<10} {fmt.random_bits:>4} {sci(e):>14} {sci(p_any(e)):>12}")
    print()
    n_b = TABLE_RATE * RUN_SECONDS
    print(f"Scenario B: sustained {TABLE_RATE:.0e} IDs/s, 180 days "
          f"({n_b:.3e} IDs, {TABLE_RATE / 1000:.0e} IDs per ms)")
    print(f"  {'format':<10} {'bits':>4} {'E[collisions]':>14} {'P(>=1)':>12}")
    for fmt in FORMATS:
        e = expected_collisions(fmt, TABLE_RATE, RUN_SECONDS)
        print(f"  {fmt.name:<10} {fmt.random_bits:>4} {sci(e):>14} {sci(p_any(e)):>12}")
    print()
    print("Scenario C: sustained 1e+08 IDs/s, one year")
    print(f"  {'format':<10} {'bits':>4} {'E[collisions]':>14} {'P(>=1)':>12}")
    for fmt in FORMATS:
        e = expected_collisions(fmt, 1e8, SECONDS_PER_YEAR)
        print(f"  {fmt.name:<10} {fmt.random_bits:>4} {sci(e):>14} {sci(p_any(e)):>12}")
    print()
    print(f"Years until E[collisions] = 1 at a sustained {TABLE_RATE:.0e} IDs/s")
    print(f"  {'format':<10} {'bits':>4} {'bucket':>8} {'years':>12}")
    for fmt in FORMATS:
        bucket = "none" if fmt.bucket_seconds is None else f"{fmt.bucket_seconds:g} s"
        y = years_to_first_collision(fmt, TABLE_RATE)
        print(f"  {fmt.name:<10} {fmt.random_bits:>4} {bucket:>8} {sci(y):>12}")
    print("  hypothetical:")
    for fmt in HYPOTHETICAL:
        y = years_to_first_collision(fmt, TABLE_RATE)
        print(f"  {fmt.name:<10} {fmt.random_bits:>4} {fmt.bucket_seconds:>6g} s {sci(y):>12}")


def latex() -> None:
    print("% Years-to-collision table rows (sec07), generated by collision.py")
    for fmt in FORMATS:
        y = years_to_first_collision(fmt, TABLE_RATE)
        bucket = "none" if fmt.bucket_seconds is None else (
            "1 ms" if fmt.bucket_seconds == 1e-3 else "1 s")
        print(f"{fmt.name:<9} & {fmt.random_bits:>3} & {bucket:<4} & {tex_sci(y)} \\\\")
    print()
    rate = RUN_IDS / RUN_SECONDS
    print("% Scenario A (sec12): 5e11 IDs over 180 days, "
          f"rate = {tex_sci(rate)} IDs/s, {rate / 1000:.0f} IDs per millisecond")
    for fmt in FORMATS:
        e = expected_collisions(fmt, rate, RUN_SECONDS)
        print(f"% {fmt.name}: E = {tex_sci(e)}, P = {tex_sci(p_any(e))}")
    print("% Scenario B (sec12): 1e9 IDs/s for 180 days, "
          f"N = {tex_sci(TABLE_RATE * RUN_SECONDS)} identifiers, "
          f"{tex_sci(TABLE_RATE / 1000, 0)} per millisecond")
    for fmt in FORMATS:
        e = expected_collisions(fmt, TABLE_RATE, RUN_SECONDS)
        print(f"% {fmt.name}: E = {tex_sci(e)}, P = {tex_sci(p_any(e))}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--latex", action="store_true", help="emit LaTeX table rows")
    args = ap.parse_args()
    if args.latex:
        latex()
    else:
        report()


if __name__ == "__main__":
    main()
