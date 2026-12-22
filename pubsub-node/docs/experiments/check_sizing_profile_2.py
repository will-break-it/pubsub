#!/usr/bin/env python3
"""Check the bucket table proposed by ADR 0073 (sizing profile 2).

    python3 -B pubsub-node/docs/experiments/check_sizing_profile_2.py

Python 3, no third-party packages. Uses the CIP's baseline coverage law as
check_cip_bucket_table.py evaluates it, at k = 12 and 30% of the nodes silent
(hostile, offline or idle), against a target of at most 1% a year at four
epochs a day. Checks every population within 60 of each row's floor, and a
spread of populations over the rest of the row, up to 20,000. Populations of
13 and below are complete graphs at 12 picks and are not evaluated.

This is the baseline estimate: it leaves out admission refusals and larger
disconnected components. It is no simulation and no proof.
"""

from concurrent.futures import ProcessPoolExecutor
import math

from check_cip_bucket_table import baseline_failure

PICKS = 12
SILENT_PERCENT = 30
EPOCHS_PER_YEAR = 1461
TARGET = 1 - 0.99 ** (1 / EPOCHS_PER_YEAR)
BANDS = [(1, 49, 1), (50, 99, 2), (100, 199, 4), (200, 399, 8), (400, 899, 16),
         (900, 1_999, 32), (2_000, 5_199, 64), (5_200, 20_000, 128)]


def silent(n):
    return (SILENT_PERCENT * n + 99) // 100  # Rounded up, in whole numbers.


def yearly(p):
    return -math.expm1(EPOCHS_PER_YEAR * math.log1p(-p))


def evaluate(job):
    n, buckets = job
    return buckets, n, baseline_failure(n, PICKS, buckets, silent(n))


def main():
    jobs = []
    for low, high, buckets in BANDS:
        low = max(low, PICKS + 2)
        near = range(low, min(high, low + 60) + 1)
        spread = range(low, high + 1, max(1, (high - low) // 60))
        jobs += [(n, buckets) for n in sorted({*near, *spread, high})]
    with ProcessPoolExecutor() as pool:
        results = list(pool.map(evaluate, jobs, chunksize=8))
    print(f"target per epoch {TARGET:.3e}, {len(jobs)} populations")
    failed = False
    for low, high, buckets in BANDS:
        row = [(p, n) for b, n, p in results if b == buckets]
        worst, at = max(row)
        ok = worst <= TARGET
        failed |= not ok
        print(f"{low:>6} - {high:<6} B={buckets:<4} worst {worst:.2e} at {at}"
              f" ({yearly(worst):.2%} a year) {'ok' if ok else 'FAILS'}")
    raise SystemExit(failed)


if __name__ == "__main__":
    main()
