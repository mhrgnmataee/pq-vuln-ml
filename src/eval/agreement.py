"""Inter-annotator agreement for the pilot labeling round.

Usage:
    python -m src.eval.agreement --a data/labeled/pilot_annotator_A.csv \
        --b data/labeled/pilot_annotator_B.csv --out-dir results/tables --min-kappa 0.7

Nominal columns   -> Cohen's kappa
Ordinal F1..F4    -> (1) kappa on "known vs unknown" and (2) quadratic-weighted kappa on rows
                     where both annotators gave a number 1..5
The --min-kappa threshold is a WORKING HYPOTHESIS: freeze it in research-log.md
before the full labeling round.
"""
from __future__ import annotations

import argparse
import math
from pathlib import Path
from typing import List, Optional

import pandas as pd
from sklearn.metrics import cohen_kappa_score

NOMINAL = ["A_usage", "B_function", "C_l3", "C_unresolved_reason", "D_classic_flag", "D_classic_type",
           "is_test", "is_example", "is_vendored", "is_generated"]
ORDINAL = ["F1a", "F1b", "F2", "F3", "F4"]


def _clean(s: pd.Series) -> pd.Series:
    s = s.astype("string").str.strip().str.upper()
    return s.mask(s == "", pd.NA)


def kappa(x: pd.Series, y: pd.Series, weights: Optional[str] = None) -> Optional[float]:
    if len(x) == 0:
        return None
    labels = sorted(set(x) | set(y))
    if len(labels) < 2:
        return None  # no variation: kappa undefined
    try:
        k = cohen_kappa_score(x, y, labels=labels, weights=weights)
    except ValueError:
        return None
    return None if (k is None or (isinstance(k, float) and math.isnan(k))) else float(k)


def compare(a: pd.DataFrame, b: pd.DataFrame, min_kappa: float):
    m = a.merge(b, on="record_id", suffixes=("_a", "_b"))
    rows, diffs = [], []
    for col in NOMINAL:
        xa, xb = _clean(m[f"{col}_a"]), _clean(m[f"{col}_b"])
        ok = xa.notna() & xb.notna()
        x, y = xa[ok].astype(str), xb[ok].astype(str)
        agree = float((x == y).mean()) if len(x) else None
        k = kappa(x, y)
        rows.append({"column": col, "type": "nominal", "n": int(ok.sum()), "observed_agreement": agree, "kappa": k,
                     "below_threshold": (k is not None and k < min_kappa)})
        for i in m.index[ok & (xa != xb)]:
            diffs.append({"record_id": m.at[i, "record_id"], "column": col, "A": xa[i], "B": xb[i],
                          "repo": m.at[i, "repo_a"], "file": m.at[i, "file_a"], "line": m.at[i, "line_a"]})
    for col in ORDINAL:
        xa, xb = _clean(m[f"{col}_a"]), _clean(m[f"{col}_b"])
        ok = xa.notna() & xb.notna()
        known_a, known_b = (xa[ok] != "UNKNOWN").map({True: "known", False: "unknown"}), (xb[ok] != "UNKNOWN").map({True: "known", False: "unknown"})
        k_unk = kappa(known_a.astype(str), known_b.astype(str))
        rows.append({"column": f"{col}:known_vs_unknown", "type": "nominal", "n": int(ok.sum()),
                     "observed_agreement": float((known_a == known_b).mean()) if ok.sum() else None, "kappa": k_unk,
                     "below_threshold": (k_unk is not None and k_unk < min_kappa)})
        num_a, num_b = pd.to_numeric(xa, errors="coerce"), pd.to_numeric(xb, errors="coerce")
        both = num_a.notna() & num_b.notna()
        x, y = num_a[both].astype(int), num_b[both].astype(int)
        k_w = kappa(x, y, weights="quadratic")
        rows.append({"column": f"{col}:weighted", "type": "ordinal", "n": int(both.sum()),
                     "observed_agreement": float((x == y).mean()) if both.sum() else None, "kappa": k_w,
                     "below_threshold": (k_w is not None and k_w < min_kappa)})
        for i in m.index[both & (num_a != num_b)]:
            diffs.append({"record_id": m.at[i, "record_id"], "column": col, "A": int(num_a[i]), "B": int(num_b[i]),
                          "repo": m.at[i, "repo_a"], "file": m.at[i, "file_a"], "line": m.at[i, "line_a"]})
    return pd.DataFrame(rows), pd.DataFrame(diffs), len(m)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--a", type=Path, required=True)
    ap.add_argument("--b", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, default=Path("results/tables"))
    ap.add_argument("--min-kappa", type=float, default=0.7)
    args = ap.parse_args(argv)
    a = pd.read_csv(args.a, dtype=str, encoding="utf-8-sig").fillna("")
    b = pd.read_csv(args.b, dtype=str, encoding="utf-8-sig").fillna("")
    summary, diffs, n = compare(a, b, args.min_kappa)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    summary.to_csv(args.out_dir / "pilot_agreement.csv", index=False, encoding="utf-8-sig")
    diffs.to_csv(args.out_dir / "pilot_disagreements.csv", index=False, encoding="utf-8-sig")
    print(f"matched records: {n}  (threshold {args.min_kappa}, working hypothesis)")
    with pd.option_context("display.width", 140, "display.max_columns", 20):
        print(summary.to_string(index=False, float_format=lambda v: f"{v:.3f}"))
    print(f"disagreements: {len(diffs)} -> {args.out_dir / 'pilot_disagreements.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
