#!/usr/bin/env python3
"""Check the sizing table proposed by ADR 0075 (sizing profile 2).

    python3 -B pubsub-node/docs/experiments/check_sizing_profile_2.py

Python 3, no third-party packages; about half a minute on four cores.

Evaluates the CIP's coverage law with its correction for refused admissions
("Including admission refusals"), at k = 12, with 30% of the nodes silent
(hostile, offline or idle) and each of them asking every node it may, against
a target of at most 1% a year at four epochs a day. Checks every population
within 60 of each row's floor, and a spread of populations over the whole
row, its top included, up to 20,000. Populations of 13 and below are complete
graphs at 12 picks and are not evaluated.

These are model estimates: no simulation and no proof. The correction is too
high where many requests are refused, and the law leaves out groups of two or
more nodes cut off together.
"""

from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
import math

from check_cip_bucket_table import baseline_failure
from m4_synthesis_predictions import (
    cap_composition, hyper_pmf, member_pick_prob, pmf_range)

PICKS = 12
SILENT_PERCENT = 30
EPOCHS_PER_YEAR = 1461
TARGET = 1 - 0.99 ** (1 / EPOCHS_PER_YEAR)
# Members from and to, buckets, admission budget. With one bucket the filter
# is off and a node admits everyone.
ROWS = [(1, 49, 1, 48), (50, 99, 2, 32), (100, 199, 4, 32),
        (200, 399, 8, 32), (400, 899, 16, 32), (900, 1_999, 32, 32),
        (2_000, 5_199, 64, 48), (5_200, 20_000, 128, 80)]


def silent(n):
    return (SILENT_PERCENT * n + 99) // 100  # Rounded up, in whole numbers.


def yearly(p):
    return -math.expm1(EPOCHS_PER_YEAR * math.log1p(-p))


def refused_share(n, buckets, budget):
    """The share of honest requests a node refuses for lack of budget.

    The CIP's rho_C, as `cell` of m4_synthesis_predictions.py computes it:
    refused_h / admitted_h. Sums over the requests that may come once for
    each number of them, which makes it fast enough for whole rows.
    """
    s = silent(n)
    m = member_pick_prob(n, PICKS, buckets)

    @lru_cache(maxsize=None)
    def refused(honest, hostile):
        """Honest requests refused, of `honest` peers and `hostile` ones."""
        if honest + hostile <= budget:
            return 0.0
        return math.fsum(q * f * (1 - budget / (f + hostile))
                         for f, q in pmf_range(honest, m) if f + hostile > budget)

    @lru_cache(maxsize=None)
    def picks(peers, hostile):
        return hyper_pmf(peers, hostile, min(PICKS, peers))

    come = lost = 0.0
    for h, qh in pmf_range(n - s - 1, 1 / buckets):
        for a, qa in pmf_range(s, 1 / buckets):
            if h + a == 0:
                continue
            for hostile, q in picks(h + a, a):
                honest = h - (min(PICKS, h + a) - hostile)
                weight = qh * qa * q
                come += weight * honest * m
                lost += weight * refused(honest, a - hostile)
    return lost / come if come else 0.0


def evaluate(job):
    n, buckets, budget = job
    base = baseline_failure(n, PICKS, buckets, silent(n))
    if n - 1 <= budget:
        return buckets, n, base  # Nobody is ever refused.
    extra = cap_composition(n, PICKS, buckets, silent(n),
                            refused_share(n, buckets, budget))
    return buckets, n, -math.expm1(math.log1p(-base) - extra)


def main():
    jobs = []
    for low, high, buckets, budget in ROWS:
        low = max(low, PICKS + 2)
        near = range(low, min(high, low + 60) + 1)
        spread = range(low, high + 1, max(1, (high - low) // 60))
        jobs += [(n, buckets, budget) for n in sorted({*near, *spread, high})]
    with ProcessPoolExecutor() as pool:
        results = list(pool.map(evaluate, jobs, chunksize=4))
    print(f"target per epoch {TARGET:.3e}, {len(jobs)} populations")
    failed = False
    for low, high, buckets, budget in ROWS:
        row = [(p, n) for b, n, p in results if b == buckets]
        worst, at = max(row)
        top = max(row, key=lambda entry: entry[1])[0]
        ok = worst <= TARGET
        failed |= not ok
        print(f"{low:>6} - {high:<6} B={buckets:<4} C={budget:<3}"
              f" worst {worst:.2e} at {at} ({yearly(worst):.2%} a year),"
              f" at the top {yearly(top):.2%} {'ok' if ok else 'FAILS'}")
    raise SystemExit(failed)


if __name__ == "__main__":
    main()
