# SPDX-License-Identifier: Apache-2.0

"""Prints the OstrakonMark tables used in SPEC.md / RATIONALE.md (pure math, no keys).

    python3 -B analysis.py          # spec v0.2 tables (SPEC.md §9)
    python3 -B analysis.py --v0     # the v0 tables, with the v0 errors labelled (docs/spec-v0.md)

Spec v0.2 (TMARK-00004) scores candidates over independent segments. The false-match bound for a
candidate with j agreements over L_cov distinct covered segments, out of N scored candidates, is

    min(1, N * P[Bin(L_cov, 1/2) >= j])        (floor N / 2^L_cov: every covered segment agrees)

and every number below is computed from that bound with exact integer arithmetic.
"""
import argparse
import math
from fractions import Fraction

SEGMENTS = (2, 4, 6)
SESSIONS = (10**4, 10**6, 10**7)
ALPHA = Fraction(1, 10**9)  # SPEC §5.5 accusation threshold
CONFIDENCE = Fraction(99, 100)  # probability that the true source reaches the threshold


def fmt_time(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.0f} s"
    if seconds < 7200:
        return f"{seconds / 60:.1f} min"
    return f"{seconds / 3600:.1f} h"


# ---- spec v0.2 (SPEC.md §5.3, §9) ------------------------------------------------------------

def tail_half(l_cov: int, j: int) -> Fraction:
    """P[Bin(l_cov, 1/2) >= j], exact."""
    if j <= 0:
        return Fraction(1)
    if j > l_cov:
        return Fraction(0)
    return Fraction(sum(math.comb(l_cov, i) for i in range(j, l_cov + 1)), 1 << l_cov)


def false_match_bound(n_total: int, l_cov: int, j: int) -> Fraction:
    """SPEC v0.2 §5.3: min(1, N * P[Bin(L_cov, 1/2) >= j]). Floor N / 2^L_cov at j = L_cov."""
    if n_total < 1 or l_cov < 0 or not 0 <= j <= l_cov:
        raise ValueError("BAD_COUNT")
    return min(Fraction(1), n_total * tail_half(l_cov, j))


def threshold(n_total: int, l_cov: int, alpha: Fraction = ALPHA):
    """Smallest j with bound < alpha, or None when even j = L_cov cannot reach alpha.

    Exact: N * #{outcomes >= j} / 2^L_cov < alpha, evaluated in integers from j = L_cov down.
    """
    count, best = 0, None
    for j in range(l_cov, -1, -1):
        count += math.comb(l_cov, j)
        if n_total * count * alpha.denominator < alpha.numerator << l_cov:
            best = j
        else:
            break
    return best


def tail_p(l_cov: int, j: int, p: float) -> float:
    """P[Bin(l_cov, p) >= j] (a power figure, not a bound, so floating point is fine)."""
    return math.fsum(math.comb(l_cov, i) * p**i * (1 - p) ** (l_cov - i)
                     for i in range(max(j, 0), l_cov + 1))


def min_coverage(n_total: int, error_rate: Fraction = Fraction(0), colluders: int = 1):
    """Smallest L_cov at which the source reaches the threshold with probability >= CONFIDENCE.

    colluders = 1: the source agrees on each segment with probability 1 - error_rate.
    colluders = 2: SPEC §5.4 guarantee: the better colluder agrees on at least (L_cov + |A|) / 2
    segments, |A| ~ Bin(L_cov, 1/2) the segments where both colluders hold the same variant.
    Valid only when every segment of a window fixed in advance is read (SPEC §5.1, §5.4.1);
    selective erasure of the agreed segments is outside it (SPEC §8).
    """
    l_cov = 1
    while True:
        j = threshold(n_total, l_cov)
        if j is not None:
            if colluders == 1:
                ok = tail_p(l_cov, j, 1 - float(error_rate)) >= CONFIDENCE
            else:
                ok = tail_half(l_cov, 2 * j - l_cov) >= CONFIDENCE
            if ok:
                return l_cov, j
        l_cov += 1


def tardos_parameters(c0: int, n_total: int, alpha: float = 1e-9):
    """Tardos (2003; J. ACM 2008) proven parameters with per-innocent error eps1 = alpha / N.

    k = ceil(ln(1 / eps1)), m = 100 c0^2 k, Z = 20 c0 k, cutoff t = 1 / (300 c0). Colluder miss
    probability (no colluder accused) <= eps1^(c0 / 4).
    """
    eps1 = alpha / n_total
    k = math.ceil(math.log(1 / eps1))
    return {"k": k, "m": 100 * c0 * c0 * k, "Z": 20 * c0 * k, "t": Fraction(1, 300 * c0),
            "eps2": eps1 ** (c0 / 4)}


def main_v02() -> None:
    print("SPEC v0.2 §9: minimum independent coverage L_cov for false-match < 1e-9 "
          "(source reaches the threshold with probability >= 0.99)")
    print()
    print("| N (candidates scored) | clean: L_cov / j | @2 s | @6 s | 5 % errors: L_cov / j | @2 s "
          "| 10 % errors: L_cov / j | @2 s | 2 colluders: L_cov / j | @2 s |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for n in SESSIONS:
        clean = min_coverage(n)
        e5 = min_coverage(n, Fraction(5, 100))
        e10 = min_coverage(n, Fraction(10, 100))
        col = min_coverage(n, colluders=2)
        row = [f"{n:.0e}", f"{clean[0]} / {clean[1]}", fmt_time(2 * clean[0]), fmt_time(6 * clean[0]),
               f"{e5[0]} / {e5[1]}", fmt_time(2 * e5[0]), f"{e10[0]} / {e10[1]}",
               fmt_time(2 * e10[0]), f"{col[0]} / {col[1]}", fmt_time(2 * col[0])]
        print("| " + " | ".join(row) + " |")
    print()
    print("Floor N / 2^L_cov (clean capture, every covered segment agrees):")
    for n in SESSIONS:
        l_min = min_coverage(n)[0]
        print(f"  N={n:.0e}: L_cov={l_min - 1} -> {float(false_match_bound(n, l_min - 1, l_min - 1)):.1e}"
              f", L_cov={l_min} -> {float(false_match_bound(n, l_min, l_min)):.1e}")
    print()
    print("Tardos profiles (SPEC §5.4; original proven parameters, alpha = 1e-9 over N candidates):")
    print()
    print("| Profile | c0 | N | k | m (segments) | Z | m @2 s | m @6 s | colluder miss <= |")
    print("|---|---|---|---|---|---|---|---|---|")
    for name, c0 in (("MT40-2", 2), ("MT40-4", 4)):
        for n in (10**4, 10**6):
            t = tardos_parameters(c0, n)
            print(f"| {name} | {c0} | {n:.0e} | {t['k']} | {t['m']:,} | {t['Z']:,} | "
                  f"{fmt_time(2 * t['m'])} | {fmt_time(6 * t['m'])} | {t['eps2']:.1e} |")
    print()
    print("Allocation (code width n = 40, a keyed permutation): code collisions within an "
          "(asset, profile, mode, epoch) = 0; capacity 2^40 = 1.1e12 sessions.")


# ---- v0 (docs/spec-v0.md), kept to show what v0.2 corrects ----------------------------------

def binom_tail(n: int, k: int, p: float = 0.5) -> float:
    """P[X >= k] for X ~ Bin(n, p)."""
    return sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k, n + 1))


# v0 profiles (docs/spec-v0.md §2): name, code bits n, check bits c. Retired by spec v0.2; the
# Python codec no longer implements them (TMARK-00009), so the table is kept here for the figures.
V0_PROFILES = (("TM24", 24, 12), ("TM32", 32, 16), ("TM40", 40, 16), ("TM48", 48, 16),
               ("TM64", 64, 16))


def main_v0() -> None:
    print("v0 (docs/spec-v0.md). Its accusation bound counted repeated cycles of the same L-bit word")
    print("as independent observations (mark-design-0); TM32 misses < 1e-9 at N = 1e6.")
    print()
    print("| Profile | L | clean @2 s | P_fa N=1e6 | P_fa N=1e7 |")
    print("|---|---|---|---|---|")
    for name, code_bits, check_bits in V0_PROFILES:
        L = code_bits + check_bits
        fa = [min(1.0, 2.0 ** (-check_bits) * n / 2.0**code_bits) for n in (10**6, 10**7)]
        print(f"| {name} | {L} | {fmt_time(2 * L)} | {fa[0]:.1e} | {fa[1]:.1e} |")
    print()
    print("Random-with-lookup birthday figures: expected colliding pairs N^2 / 2^(n+1), and the")
    print("probability of at least one collision 1 - exp(-N(N-1) / 2^(n+1)):")
    for bits in (32, 40, 48, 64):
        cells = []
        for n in SESSIONS:
            pairs = n * (n - 1) / 2.0 ** (bits + 1)
            cells.append(f"N={n:.0e}: pairs {pairs:.2g}, P {-math.expm1(-pairs):.2g}")
        print(f"  {bits} bits: " + "; ".join(cells))
    print()
    print("v0 §5.2 bound vs the corrected bound for one 48-bit cycle seen k times, 46/48 agreeing:")
    for k in (1, 3, 10):
        v0 = min(1.0, 10**6 * binom_tail(48 * k, 46 * k))
        print(f"  k={k}: v0 {v0:.1e}   corrected {float(false_match_bound(10**6, 48, 46)):.1e}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--v0", action="store_true", help="print the v0 tables instead")
    args = ap.parse_args()
    main_v0() if args.v0 else main_v02()


if __name__ == "__main__":
    main()
