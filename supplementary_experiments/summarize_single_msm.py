"""Recompute the paired verifier timings for Section 6.4, Table 8."""
import argparse
import csv
import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent
LABELS = ("archived", "single_msm")
SIZES = (128, 256, 512, 1024)


def read_pairs(folder):
    metadata = json.loads((folder / "single_msm_run.json").read_text(encoding="utf-8"))
    if metadata["status"] != "complete":
        raise ValueError(f"Incomplete run in {folder}")
    path = folder / "single_msm.csv"
    with path.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != len(SIZES) * 34 * 2:
        raise ValueError(f"Unexpected row count in {path}")
    records = iter(rows)
    for n in SIZES:
        pairs = []
        for trial in range(-4, 30):
            pair = {}
            for pos in range(2):
                row = next(records)
                key = tuple(int(row[k]) for k in ("ring_size", "k", "round", "position"))
                label = LABELS[(trial + pos) % 2]
                ns = int(row["verify_ns"])
                if key != (n, 4, trial, pos) or row["verifier"] != label or ns <= 0:
                    raise ValueError(f"Invalid measurement in {path} at {(n, trial, pos)}")
                pair[label] = ns
            if trial >= 0:
                pairs.append([pair[label] for label in LABELS])
        yield n, np.array(pairs, dtype=float) / 1e6


def summarize(run, n, times, rng):
    delta = times[:, 0] - times[:, 1]
    q1, med, q3 = np.percentile(times, [25, 50, 75], axis=0, method="linear")
    # Sample whole pairs to retain the within-pair timing dependence.
    indices = rng.integers(0, len(times), (20000, len(times)))
    boot = np.median(times[indices], axis=1)
    result = dict(run=run, N=n, k=4, pairs=len(times), single_msm_faster=int((delta > 0).sum()))
    for j, label in enumerate(LABELS):
        lo, hi = np.percentile(boot[:, j], [2.5, 97.5])
        values = dict(median=med[j], iqr=q3[j] - q1[j], ci_low=lo, ci_high=hi)
        for name, value in values.items():
            result[f"{label}_{name}_ms"] = f"{value:.6f}"
    lo, hi = np.percentile(boot[:, 0] / boot[:, 1], [2.5, 97.5])
    result.update(
        speedup=f"{med[0] / med[1]:.6f}",
        speedup_ci_low=f"{lo:.6f}",
        speedup_ci_high=f"{hi:.6f}",
        paired_saving_median_ms=f"{np.median(delta):.6f}",
        paired_saving_iqr_ms=f"{np.ptp(np.percentile(delta, [25, 75])):.6f}",
    )
    return {key: str(value) for key, value in result.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write the recomputed rows to a new CSV")
    parser.add_argument("--runs", nargs=2, type=Path, metavar=("FIRST", "RECHECK"),
                        help="Summarize two new runs instead of checking the published data")
    args = parser.parse_args()
    folders = args.runs or (ROOT, ROOT / "recheck")
    rng = np.random.default_rng(20261226)
    rows = []
    print("run       N    archived ms (IQR)    single MSM ms (IQR)    speedup    faster")
    for run, folder in zip(("primary", "recheck"), folders):
        for n, times in read_pairs(folder):
            row = summarize(run, n, times, rng)
            rows.append(row)
            print(f"{run:8} {n:4}  "
                  f"{float(row['archived_median_ms']):7.3f} ({float(row['archived_iqr_ms']):.3f})       "
                  f"{float(row['single_msm_median_ms']):6.3f} ({float(row['single_msm_iqr_ms']):.3f})       "
                  f"{float(row['speedup']):.2f}x      {row['single_msm_faster']}/{row['pairs']}")
    if not args.runs:
        with (ROOT / "single_msm_summary.csv").open(newline="", encoding="utf-8") as stream:
            if list(csv.DictReader(stream)) != rows:
                raise ValueError("Recomputed results differ from single_msm_summary.csv")
        print("Both runs match single_msm_summary.csv.")
    if args.output:
        with args.output.open("x", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


if __name__ == "__main__":
    main()
