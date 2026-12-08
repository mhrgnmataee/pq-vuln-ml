"""Stage 4: rule-based discovery of cryptographic usage (baseline layer).

Usage (from the repo root):
    python -m src.discovery.extract_crypto --repos-root data/raw \
        --repos-csv data/splits/repos.csv --out data/interim/candidates.jsonl

Outputs
    candidates.jsonl      one record per cryptographic usage site
    dependencies.jsonl    crypto-related dependencies from manifests
    discovery_stats.json  per-repo counts and parse errors
Records carry rule-based HINTS only (l3_hint, function_hint, classic_hints);
ground-truth labels come from human annotation (docs/labeling-guide.md).
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

from .common import SKIP_DIRS, file_flags
from .extract_deps import scan_dependencies
from .extract_java import extract_java
from .extract_python import extract_python

MAX_FILE_BYTES = 1_000_000
LANG_BY_EXT = {".py": "python", ".java": "java"}


def load_repo_meta(csv_path: Optional[Path]) -> Dict[str, Dict[str, str]]:
    meta: Dict[str, Dict[str, str]] = {}
    if csv_path and csv_path.exists():
        with csv_path.open(encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                key = row.get("repo") or row.get("name") or (row.get("url", "").rstrip("/").split("/")[-1])
                if key:
                    meta[key] = row
    return meta


def iter_source_files(repo_root: Path) -> Iterator[Path]:
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in LANG_BY_EXT:
            continue
        rel_parts = path.relative_to(repo_root).parts
        if any(p in SKIP_DIRS for p in rel_parts):
            continue
        yield path


def scan_file(path: Path, repo_root: Path, repo: str, ctx_lines: int, stats: Counter, errors: list):
    rel = path.relative_to(repo_root).as_posix()
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            stats["files_skipped_large"] += 1
            return []
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        errors.append({"repo": repo, "file": rel, "error": f"read_error: {e}"})
        return []
    flags = file_flags(rel, text)
    lang = LANG_BY_EXT[path.suffix.lower()]
    stats[f"files_{lang}"] += 1
    try:
        if lang == "python":
            return extract_python(text, repo, rel, flags, ctx_lines)
        return extract_java(text, repo, rel, flags, ctx_lines)
    except SyntaxError as e:
        stats["parse_errors"] += 1
        errors.append({"repo": repo, "file": rel, "error": f"syntax_error: {e.msg} (line {e.lineno})"})
    except Exception as e:  # keep the pipeline going; log for inspection
        stats["parse_errors"] += 1
        errors.append({"repo": repo, "file": rel, "error": f"{type(e).__name__}: {e}"})
    return []


def run(repos_root: Path, out: Path, repos_csv: Optional[Path], ctx_lines: int, only_repo: Optional[str],
        deps_out: Optional[Path], stats_out: Optional[Path], errors_out: Optional[Path]) -> Dict[str, Any]:
    meta = load_repo_meta(repos_csv)
    out.parent.mkdir(parents=True, exist_ok=True)
    all_stats: Dict[str, Any] = {}
    errors: list = []
    total = Counter()
    repos = sorted(p for p in repos_root.iterdir() if p.is_dir() and not p.name.startswith("."))
    if only_repo:
        repos = [p for p in repos if p.name == only_repo]
    deps_f = deps_out.open("w", encoding="utf-8", newline="\n") if deps_out else None
    try:
        with out.open("w", encoding="utf-8", newline="\n") as f:
            for repo_dir in repos:
                repo = repo_dir.name
                info = meta.get(repo, {})
                st: Counter = Counter()
                for path in iter_source_files(repo_dir):
                    for rec in scan_file(path, repo_dir, repo, ctx_lines, st, errors):
                        rec["split"] = info.get("split") or None
                        rec["commit"] = info.get("commit") or None
                        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        st["candidates"] += 1
                        st[f"l3_{rec['l3_hint']}"] += 1
                if deps_f:
                    for d in scan_dependencies(repo_dir, repo, SKIP_DIRS):
                        d["split"] = info.get("split") or None
                        deps_f.write(json.dumps(d, ensure_ascii=False) + "\n")
                        st["dependencies"] += 1
                        st["crypto_dependencies"] += int(d["is_crypto_lib"])
                all_stats[repo] = dict(st)
                total.update(st)
    finally:
        if deps_f:
            deps_f.close()
    summary = {"repos": len(repos), "total": dict(total), "per_repo": all_stats}
    if stats_out:
        stats_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    if errors_out:
        with errors_out.open("w", encoding="utf-8", newline="\n") as ef:
            for e in errors:
                ef.write(json.dumps(e, ensure_ascii=False) + "\n")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repos-root", type=Path, default=Path("data/raw"))
    ap.add_argument("--repos-csv", type=Path, default=Path("data/splits/repos.csv"))
    ap.add_argument("--out", type=Path, default=Path("data/interim/candidates.jsonl"))
    ap.add_argument("--deps-out", type=Path, default=Path("data/interim/dependencies.jsonl"))
    ap.add_argument("--stats-out", type=Path, default=Path("data/interim/discovery_stats.json"))
    ap.add_argument("--errors-out", type=Path, default=Path("data/interim/parse_errors.jsonl"))
    ap.add_argument("--context-lines", type=int, default=10)
    ap.add_argument("--only-repo", default=None)
    a = ap.parse_args(argv)
    if not a.repos_root.exists():
        print(f"repos root not found: {a.repos_root}", file=sys.stderr)
        return 2
    s = run(a.repos_root, a.out, a.repos_csv, a.context_lines, a.only_repo, a.deps_out, a.stats_out, a.errors_out)
    t = s["total"]
    print(f"repos={s['repos']} candidates={t.get('candidates', 0)} parse_errors={t.get('parse_errors', 0)} "
          f"crypto_deps={t.get('crypto_dependencies', 0)}")
    for k in sorted(k for k in t if k.startswith("l3_")):
        print(f"  {k}: {t[k]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
