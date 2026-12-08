"""Build the pilot labeling sample (rubric development) from candidates.jsonl.

Usage:
    python -m src.discovery.make_pilot_sample --candidates data/interim/candidates.jsonl \
        --n 100 --seed 42 --out-dir data/labeled

Outputs (in --out-dir)
    pilot_annotator_A.csv, pilot_annotator_B.csv  same records, independent random order
    pilot_key.jsonl                                full records (rule hints included)

Design decisions (all adjustable, record them in research-log.md):
  * Records from the TEST split are never sampled (the test set stays locked).
  * Vendored and generated files are excluded by default.
  * Rule hints (l3_hint etc.) are HIDDEN from annotators by default to avoid anchoring;
    use --show-hints for a hints-visible variant.
  * Oversampling of QV_SHOR/UNRESOLVED is deliberate: the pilot tests the rubric,
    it is NOT an unbiased estimate of the corpus distribution.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
from collections import defaultdict
from pathlib import Path
from typing import Dict, List

DEFAULT_QUOTA = "QV_SHOR=0.40,UNRESOLVED=0.20,SYMMETRIC_OR_HASH=0.20,NOT_APPLICABLE=0.10,OTHER=0.10"
MAX_CELL = 30000

LABEL_COLUMNS = [
    "A_usage", "B_function", "C_l3", "C_unresolved_reason", "D_classic_flag", "D_classic_type",
    "is_test", "is_example", "is_vendored", "is_generated",
    "F1a", "F1b", "F2", "F3", "F4", "notes",
]


def parse_quota(s: str) -> Dict[str, float]:
    q = {}
    for part in s.split(","):
        k, v = part.split("=")
        q[k.strip()] = float(v)
    tot = sum(q.values())
    return {k: v / tot for k, v in q.items()}


def stratum_of(rec: dict, quota: Dict[str, float]) -> str:
    h = rec["l3_hint"]
    return h if h in quota else "OTHER"


def sample(records: List[dict], n: int, seed: int, quota: Dict[str, float], max_per_repo: int) -> List[dict]:
    rng = random.Random(seed)
    strata: Dict[str, List[dict]] = defaultdict(list)
    for r in records:
        strata[stratum_of(r, quota)].append(r)
    for lst in strata.values():
        lst.sort(key=lambda r: r["id"])
        rng.shuffle(lst)
    chosen: List[dict] = []
    leftovers: List[dict] = []
    for name, share in quota.items():
        want = round(n * share)
        per_repo: Dict[str, int] = defaultdict(int)
        taken = 0
        for r in strata.get(name, []):
            if taken >= want:
                leftovers.append(r)
                continue
            if per_repo[r["repo"]] >= max_per_repo:
                leftovers.append(r)
                continue
            per_repo[r["repo"]] += 1
            chosen.append(r)
            taken += 1
    # top up from leftovers if some strata were too small
    rng.shuffle(leftovers)
    chosen_ids = {r["id"] for r in chosen}
    for r in leftovers:
        if len(chosen) >= n:
            break
        if r["id"] not in chosen_ids:
            chosen.append(r)
            chosen_ids.add(r["id"])
    return chosen[:n]


def numbered_context(rec: dict) -> str:
    ctx = rec["context"]
    out = []
    for i, line in enumerate(ctx["text"].split("\n")):
        no = ctx["start_line"] + i
        marker = ">>" if no == rec["line"] else "  "
        out.append(f"{marker}{no:5d} | {line}")
    text = "\n".join(out)
    return text if len(text) <= MAX_CELL else text[:MAX_CELL] + "\n...[truncated]"


def row_for(rec: dict, show_hints: bool) -> dict:
    row = {
        "record_id": rec["id"], "repo": rec["repo"], "file": rec["file"], "line": rec["line"],
        "language": rec["language"], "library": rec["library"], "api": rec["api"],
        "algorithm_rule": rec["algorithm"],
        "params_rule": json.dumps(rec["params"], ensure_ascii=False),
        "code_context": numbered_context(rec),
    }
    if show_hints:
        row.update({"hint_l3": rec["l3_hint"], "hint_function": rec["function_hint"] or "",
                    "hint_classic": ";".join(rec["classic_hints"])})
    for c in LABEL_COLUMNS:
        row[c] = ""
    for f in ("is_test", "is_example", "is_vendored", "is_generated"):
        row[f] = "yes" if rec["flags"][f] else "no"
    return row


def write_csv(path: Path, rows: List[dict]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:  # utf-8-sig: opens correctly in Excel on Windows
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--candidates", type=Path, default=Path("data/interim/candidates.jsonl"))
    ap.add_argument("--out-dir", type=Path, default=Path("data/labeled"))
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--quota", default=DEFAULT_QUOTA)
    ap.add_argument("--max-per-repo", type=int, default=3)
    ap.add_argument("--include-vendored", action="store_true")
    ap.add_argument("--exclude-tests", action="store_true")
    ap.add_argument("--show-hints", action="store_true")
    a = ap.parse_args(argv)

    recs = [json.loads(l) for l in a.candidates.open(encoding="utf-8")]
    pool = [r for r in recs
            if r.get("split") != "test"
            and (a.include_vendored or not r["flags"]["is_vendored"])
            and not r["flags"]["is_generated"]
            and not (a.exclude_tests and r["flags"]["is_test"])]
    if not pool:
        print("no eligible records")
        return 1
    chosen = sample(pool, a.n, a.seed, parse_quota(a.quota), a.max_per_repo)
    a.out_dir.mkdir(parents=True, exist_ok=True)
    rows = [row_for(r, a.show_hints) for r in chosen]
    rng_a, rng_b = random.Random(a.seed + 1), random.Random(a.seed + 2)
    ra, rb = rows[:], rows[:]
    rng_a.shuffle(ra)
    rng_b.shuffle(rb)
    write_csv(a.out_dir / "pilot_annotator_A.csv", ra)
    write_csv(a.out_dir / "pilot_annotator_B.csv", rb)
    with (a.out_dir / "pilot_key.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for r in chosen:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    by = defaultdict(int)
    for r in chosen:
        by[r["l3_hint"]] += 1
    print(f"pool={len(pool)} sampled={len(chosen)} repos={len({r['repo'] for r in chosen})}")
    for k, v in sorted(by.items()):
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
