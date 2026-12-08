"""Stage 3: collect repositories from GitHub with a reproducible, repo-level split.

Pipeline (each step is resumable and writes plain files you can inspect):

  search  ->  data/interim/repo_candidates.jsonl   candidate metadata from GitHub Search
  verify  ->  data/interim/repo_verified.jsonl     shallow clone + crypto-relevance check
  select  ->  data/interim/repo_selected.jsonl     quota-based selection (language x domain)
  split   ->  data/splits/repos.csv + split.lock.json   stratified train/val/test, locked
  check-lock                                         verify repos.csv was not modified

Typical use:
    python -m src.discovery.collect_repos search
    python -m src.discovery.collect_repos verify --target 600
    python -m src.discovery.collect_repos select --prune
    python -m src.discovery.collect_repos split
    python -m src.discovery.collect_repos check-lock

Needs GITHUB_TOKEN (env var or .env). Without a token the Search API allows only ~10 requests/min.

SAMPLING FRAME (state it in the paper): topic-based GitHub search, not a random sample.
Selection bias is reduced (not removed) by star bands, domain/language quotas and seeded
shuffling. Cloned third-party code is only PARSED, never executed.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None
try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

GITHUB_API = "https://api.github.com"

DEFAULTS: Dict[str, Any] = {
    "seed": 42,
    "split": {"train": 0.70, "val": 0.15, "test": 0.15},
    "github": {
        "languages": ["Python", "Java"],
        "min_stars": 20,
        "active_since_years": 2,
        "target_repos": 400,
        "allowed_licenses": ["mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "mpl-2.0", "isc", "unlicense"],
        "max_size_mb": 150,
    },
    "collect": {
        "star_bands": [[20, 100], [101, 500], [501, 3000], [3001, 200000]],
        "per_query_max": 100,
        "min_candidates": 5,
        "overshoot": 1.5,
        "language_share": {"Python": 0.5, "Java": 0.5},
        "max_library_share": 0.15,
        "exclude_name_regex": r"awesome|tutorial|course|leetcode|cheat|interview|homework|assignment|bootcamp|dotfiles",
        "domains": {
            "web": {"share": 0.25, "topics": ["django", "flask", "fastapi", "spring-boot", "spring", "web-application"]},
            "tools": {"share": 0.25, "topics": ["cli", "devops", "automation", "ssh", "vpn", "password-manager", "pentest"]},
            "fintech": {"share": 0.15, "topics": ["fintech", "payments", "banking", "blockchain", "trading"]},
            "iot": {"share": 0.15, "topics": ["iot", "mqtt", "embedded", "raspberry-pi", "home-automation"]},
            "library": {"share": 0.15, "topics": ["cryptography", "encryption", "jwt", "oauth", "tls"]},
            "other": {"share": 0.05, "topics": ["security", "authentication"]},
        },
    },
    "paths": {
        "candidates": "data/interim/repo_candidates.jsonl",
        "queries_done": "data/interim/repo_queries_done.jsonl",
        "verified": "data/interim/repo_verified.jsonl",
        "selected": "data/interim/repo_selected.jsonl",
        "raw_root": "data/raw",
        "repos_csv": "data/splits/repos.csv",
        "lock": "data/splits/split.lock.json",
    },
}


# ----------------------------------------------------------------- config
def _deep_update(base: dict, new: dict) -> dict:
    for k, v in new.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_update(base[k], v)
        else:
            base[k] = v
    return base


def load_config(paths: Iterable[Path] = (Path("configs/config.yaml"), Path("configs/collect.yaml"))) -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    if yaml is not None:
        for p in paths:
            if p.exists():
                _deep_update(cfg, yaml.safe_load(p.read_text(encoding="utf-8")) or {})
    return cfg


def load_token() -> Optional[str]:
    tok = os.environ.get("GITHUB_TOKEN")
    if tok:
        return tok.strip()
    env = Path(".env")
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\s*GITHUB_TOKEN\s*=\s*(\S+)", line)
            if m and m.group(1) != "put_your_token_here":
                return m.group(1).strip("'\"")
    return None


# ----------------------------------------------------------------- GitHub client
class GitHubClient:
    def __init__(self, token: Optional[str] = None, session: Any = None, sleep: Callable[[float], None] = time.sleep,
                 max_retries: int = 6, log: Callable[[str], None] = lambda m: print(m, file=sys.stderr)):
        if session is None:
            if requests is None:
                raise RuntimeError("pip install requests")
            session = requests.Session()
        self.s, self.sleep, self.max_retries, self.log = session, sleep, max_retries, log
        self.s.headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                               "User-Agent": "pq-vuln-ml-research"})
        if token:
            self.s.headers["Authorization"] = f"Bearer {token}"

    def get(self, path: str, params: Optional[dict] = None) -> Tuple[dict, Any]:
        url = path if path.startswith("http") else GITHUB_API + path
        for attempt in range(self.max_retries):
            r = self.s.get(url, params=params, timeout=60)
            remaining = r.headers.get("X-RateLimit-Remaining")
            if r.status_code == 200:
                if remaining is not None and remaining.isdigit() and int(remaining) == 0:
                    reset = int(r.headers.get("X-RateLimit-Reset", "0"))
                    wait = max(0, reset - int(time.time())) + 1
                    self.log(f"rate limit exhausted, sleeping {wait}s")
                    self.sleep(min(wait, 3700))
                return r.json(), r
            if r.status_code in (403, 429):
                retry = r.headers.get("Retry-After")
                if retry and retry.isdigit():
                    wait = int(retry) + 1
                elif remaining == "0":
                    wait = max(0, int(r.headers.get("X-RateLimit-Reset", "0")) - int(time.time())) + 1
                else:
                    wait = min(60 * (attempt + 1), 300)  # secondary limit: back off
                self.log(f"HTTP {r.status_code}, waiting {wait}s (attempt {attempt + 1}/{self.max_retries})")
                self.sleep(min(wait, 3700))
                continue
            if r.status_code == 422:
                raise ValueError(f"invalid search query: {params}")
            r.raise_for_status()
        raise RuntimeError(f"GitHub API failed after {self.max_retries} attempts: {url}")

    def search_repos(self, q: str, max_results: int = 100) -> List[dict]:
        out: List[dict] = []
        page = 1
        while len(out) < max_results:
            per_page = min(100, max_results - len(out))
            data, _ = self.get("/search/repositories", {"q": q, "sort": "stars", "order": "desc",
                                                         "per_page": per_page, "page": page})
            items = data.get("items", [])
            out.extend(items)
            if len(items) < per_page or page >= 10:
                break
            page += 1
        return out[:max_results]


# ----------------------------------------------------------------- stage: search
def build_query(language: str, topic: str, lo: int, hi: int, pushed_since: str) -> str:
    return f"language:{language} topic:{topic} stars:{lo}..{hi} pushed:>={pushed_since} fork:false archived:false"


def repo_ok(item: dict, cfg: dict, language: str) -> Tuple[bool, str]:
    g, c = cfg["github"], cfg["collect"]
    if item.get("fork"):
        return False, "fork"
    if item.get("archived") or item.get("disabled"):
        return False, "archived"
    if item.get("is_template"):
        return False, "template"
    if (item.get("language") or "").lower() != language.lower():
        return False, "language"
    lic = ((item.get("license") or {}).get("key") or "").lower()
    if lic not in [x.lower() for x in g["allowed_licenses"]]:
        return False, "license"
    if item.get("size", 0) > g["max_size_mb"] * 1024:
        return False, "too_large"
    if item.get("stargazers_count", 0) < g["min_stars"]:
        return False, "stars"
    if re.search(c["exclude_name_regex"], item.get("full_name", ""), re.I):
        return False, "name_filter"
    return True, ""


def candidate_record(item: dict, language: str, domain: str, topic: str, band: List[int]) -> dict:
    return {
        "repo": item["full_name"].replace("/", "__"), "full_name": item["full_name"], "url": item["html_url"],
        "language": language, "stars": item.get("stargazers_count"),
        "license": ((item.get("license") or {}).get("key") or "").lower(),
        "pushed_at": item.get("pushed_at"), "size_kb": item.get("size"),
        "default_branch": item.get("default_branch"), "topics": item.get("topics", []),
        "domain": domain, "matched_topic": topic, "star_band": f"{band[0]}-{band[1]}",
        "description": (item.get("description") or "")[:200],
    }


def read_jsonl(path: Path) -> List[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def append_jsonl(path: Path, rec: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def run_search(cfg: dict, client: GitHubClient, max_queries: Optional[int] = None, today: Optional[datetime] = None,
               log: Callable[[str], None] = print) -> dict:
    P = {k: Path(v) for k, v in cfg["paths"].items()}
    today = today or datetime.now(timezone.utc)
    since = (today - timedelta(days=365 * cfg["github"]["active_since_years"])).strftime("%Y-%m-%d")
    done = {r["query"] for r in read_jsonl(P["queries_done"])}
    have = {r["repo"] for r in read_jsonl(P["candidates"])}
    stats = Counter()
    n_queries = 0
    for lang in cfg["github"]["languages"]:
        for domain, spec in cfg["collect"]["domains"].items():
            for topic in spec["topics"]:
                for band in cfg["collect"]["star_bands"]:
                    q = build_query(lang, topic, band[0], band[1], since)
                    if q in done:
                        stats["queries_skipped"] += 1
                        continue
                    if max_queries is not None and n_queries >= max_queries:
                        return dict(stats)
                    items = client.search_repos(q, cfg["collect"]["per_query_max"])
                    n_queries += 1
                    stats["queries"] += 1
                    for it in items:
                        ok, why = repo_ok(it, cfg, lang)
                        if not ok:
                            stats[f"rejected_{why}"] += 1
                            continue
                        rec = candidate_record(it, lang, domain, topic, band)
                        if rec["repo"] in have:
                            stats["duplicates"] += 1
                            continue
                        have.add(rec["repo"])
                        append_jsonl(P["candidates"], rec)
                        stats["added"] += 1
                    append_jsonl(P["queries_done"], {"query": q, "returned": len(items)})
                    log(f"[{n_queries}] {lang}/{domain}/{topic}/{band}: returned={len(items)} total_candidates={len(have)}")
    return dict(stats)


# ----------------------------------------------------------------- stage: verify
def _rmtree(path: Path) -> None:
    def onerror(func, p, exc):  # Windows: .git files are read-only
        os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onerror=onerror)


def git_clone(url: str, dest: Path, timeout: int = 300) -> str:
    """Shallow clone and return the HEAD commit hash."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-c", "core.longpaths=true", "clone", "--depth", "1", "--quiet", url, str(dest)],
                   check=True, timeout=timeout, capture_output=True)
    out = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    return out.stdout.strip()


def scan_relevance(repo_dir: Path, repo: str) -> Dict[str, int]:
    """Count non-test/non-vendored candidate crypto usages with the stage-4 extractor."""
    from .extract_crypto import iter_source_files, scan_file
    st: Counter = Counter()
    errors: list = []
    relevant = qv = 0
    for path in iter_source_files(repo_dir):
        for rec in scan_file(path, repo_dir, repo, 3, st, errors):
            f = rec["flags"]
            if f["is_test"] or f["is_example"] or f["is_vendored"] or f["is_generated"]:
                continue
            relevant += 1
            qv += int(rec["l3_hint"] == "QV_SHOR")
    return {"relevant": relevant, "qv_hints": qv, "parse_errors": st["parse_errors"]}


def round_robin(cands: List[dict], seed: int) -> List[dict]:
    rng = random.Random(seed)
    groups: Dict[Tuple[str, str], List[dict]] = defaultdict(list)
    for c in sorted(cands, key=lambda r: r["repo"]):
        groups[(c["language"], c["domain"])].append(c)
    for g in groups.values():
        rng.shuffle(g)
    order, keys = [], sorted(groups)
    while any(groups[k] for k in keys):
        for k in keys:
            if groups[k]:
                order.append(groups[k].pop())
    return order


def run_verify(cfg: dict, target: int, cloner: Callable[[str, Path], str] = git_clone,
               scanner: Callable[[Path, str], Dict[str, int]] = scan_relevance,
               log: Callable[[str], None] = print) -> dict:
    P = {k: Path(v) for k, v in cfg["paths"].items()}
    cands = read_jsonl(P["candidates"])
    done = {r["repo"]: r for r in read_jsonl(P["verified"])}
    passed = sum(1 for r in done.values() if r["passed"])
    stats = Counter()
    for c in round_robin(cands, cfg["seed"]):
        if passed >= target:
            break
        if c["repo"] in done:
            continue
        dest = Path(cfg["paths"]["raw_root"]) / c["repo"]
        rec = dict(c)
        try:
            if dest.exists():
                _rmtree(dest)
            rec["commit"] = cloner(c["url"] + ".git" if not c["url"].endswith(".git") else c["url"], dest)
            rec.update(scanner(dest, c["repo"]))
            rec["passed"] = rec["relevant"] >= cfg["collect"]["min_candidates"]
            rec["error"] = None
        except Exception as e:  # network, timeout, disk
            rec.update({"commit": None, "relevant": 0, "qv_hints": 0, "passed": False, "error": f"{type(e).__name__}: {e}"[:300]})
        rec["verified_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        append_jsonl(P["verified"], rec)
        done[c["repo"]] = rec
        if rec["passed"]:
            passed += 1
            stats["passed"] += 1
        else:
            stats["failed"] += 1
            if dest.exists():
                _rmtree(dest)
        log(f"{c['repo']}: relevant={rec['relevant']} passed={rec['passed']} ({passed}/{target})")
    return dict(stats, total_passed=passed)


# ----------------------------------------------------------------- stage: select
def allocate(n: int, shares: Dict[str, float]) -> Dict[str, int]:
    tot = sum(shares.values())
    raw = {k: n * v / tot for k, v in shares.items()}
    out = {k: int(v) for k, v in raw.items()}
    rest = n - sum(out.values())
    for k in sorted(raw, key=lambda k: raw[k] - out[k], reverse=True)[:rest]:
        out[k] += 1
    return out


def run_select(cfg: dict, n: int, prune: bool = False, log: Callable[[str], None] = print) -> dict:
    P = {k: Path(v) for k, v in cfg["paths"].items()}
    ver = [r for r in read_jsonl(P["verified"]) if r["passed"]]
    rng = random.Random(cfg["seed"])
    by_cell: Dict[Tuple[str, str], List[dict]] = defaultdict(list)
    for r in sorted(ver, key=lambda r: r["repo"]):
        by_cell[(r["language"], r["domain"])].append(r)
    for lst in by_cell.values():
        rng.shuffle(lst)
    lang_n = allocate(n, cfg["collect"]["language_share"])
    chosen: List[dict] = []
    for lang, ln in lang_n.items():
        domains = {d: s["share"] for d, s in cfg["collect"]["domains"].items()}
        dom_n = allocate(ln, domains)
        cap_lib = int(cfg["collect"]["max_library_share"] * ln)
        dom_n["library"] = min(dom_n.get("library", 0), cap_lib)
        picked: List[dict] = []
        for d, dn in dom_n.items():
            picked.extend(by_cell.get((lang, d), [])[:dn])
        # top up shortfall from remaining repos of the same language (library domain stays capped)
        have = {r["repo"] for r in picked}
        lib_count = sum(1 for r in picked if r["domain"] == "library")
        pool = [r for (lg, d), lst in sorted(by_cell.items()) if lg == lang for r in lst if r["repo"] not in have]
        rng.shuffle(pool)
        for r in pool:
            if len(picked) >= ln:
                break
            if r["domain"] == "library" and lib_count >= cap_lib:
                continue
            picked.append(r)
            lib_count += int(r["domain"] == "library")
        chosen.extend(picked)
    P["selected"].parent.mkdir(parents=True, exist_ok=True)
    P["selected"].write_text("", encoding="utf-8")
    for r in sorted(chosen, key=lambda r: r["repo"]):
        append_jsonl(P["selected"], r)
    pruned = 0
    if prune:
        keep = {r["repo"] for r in chosen}
        raw = Path(cfg["paths"]["raw_root"])
        for rec in ver:
            d = raw / rec["repo"]
            if rec["repo"] not in keep and d.exists():
                _rmtree(d)
                pruned += 1
    short = n - len(chosen)
    log(f"selected={len(chosen)} (requested {n}) pruned_clones={pruned}")
    if short > 0:
        log(f"WARNING: only {len(chosen)} verified repos available; run `verify` with a larger --target")
    return {"selected": len(chosen), "requested": n, "pruned": pruned,
            "by_language": dict(Counter(r["language"] for r in chosen)),
            "by_domain": dict(Counter(r["domain"] for r in chosen))}


# ----------------------------------------------------------------- stage: split + lock
CSV_FIELDS = ["repo", "url", "language", "domain", "stars", "license", "commit", "pushed_at", "size_kb",
              "default_branch", "star_band", "matched_topic", "relevant", "qv_hints", "split"]


def assign_splits(repos: List[dict], ratios: Dict[str, float], seed: int) -> Dict[str, str]:
    """Stratified (language x domain) split at REPOSITORY level."""
    rng = random.Random(seed)
    strata: Dict[Tuple[str, str], List[dict]] = defaultdict(list)
    for r in sorted(repos, key=lambda r: r["repo"]):
        strata[(r["language"], r["domain"])].append(r)
    out: Dict[str, str] = {}
    names = ["train", "val", "test"]
    for key in sorted(strata):
        lst = strata[key]
        rng.shuffle(lst)
        n = len(lst)
        counts = allocate(n, {k: ratios[k] for k in names})
        if n >= 3:
            for k in names:  # every split gets at least one repo from a stratum of size >= 3
                if counts[k] == 0:
                    donor = max(counts, key=counts.get)
                    counts[donor] -= 1
                    counts[k] += 1
        i = 0
        for k in names:
            for r in lst[i:i + counts[k]]:
                out[r["repo"]] = k
            i += counts[k]
    return out


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_split(cfg: dict, force: bool = False, log: Callable[[str], None] = print) -> dict:
    P = {k: Path(v) for k, v in cfg["paths"].items()}
    if P["lock"].exists() and not force:
        raise SystemExit(f"{P['lock']} exists: the split is LOCKED. Use --force only if you accept invalidating results "
                         "(and record it in research-log.md).")
    sel = read_jsonl(P["selected"])
    if not sel:
        raise SystemExit("no selected repos: run `select` first")
    ratios = cfg["split"]
    if abs(sum(ratios.values()) - 1) > 1e-9:
        raise SystemExit("split ratios must sum to 1")
    split = assign_splits(sel, ratios, cfg["seed"])
    P["repos_csv"].parent.mkdir(parents=True, exist_ok=True)
    with P["repos_csv"].open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in sorted(sel, key=lambda r: r["repo"]):
            w.writerow({**r, "split": split[r["repo"]]})
    counts = Counter(split.values())
    lock = {"created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "seed": cfg["seed"],
            "ratios": ratios, "n_repos": len(sel), "counts": dict(counts), "repos_csv_sha256": file_sha256(P["repos_csv"]),
            "note": "Do not edit repos.csv. The test split must stay untouched until final evaluation."}
    P["lock"].write_text(json.dumps(lock, indent=2), encoding="utf-8")
    log(f"split written: {dict(counts)}; lock created ({P['lock']})")
    return lock


def check_lock(cfg: dict) -> bool:
    P = {k: Path(v) for k, v in cfg["paths"].items()}
    if not P["lock"].exists() or not P["repos_csv"].exists():
        print("lock or repos.csv missing")
        return False
    lock = json.loads(P["lock"].read_text(encoding="utf-8"))
    ok = file_sha256(P["repos_csv"]) == lock["repos_csv_sha256"]
    print("OK: repos.csv matches the lock" if ok else "MISMATCH: repos.csv was modified after the split was locked")
    return ok


def license_report(cfg: dict) -> Dict[str, int]:
    rows = read_jsonl(Path(cfg["paths"]["selected"]))
    return dict(Counter(r["license"] for r in rows))


# ----------------------------------------------------------------- CLI
def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("search")
    s.add_argument("--max-queries", type=int, default=None, help="stop after N new queries (resume later)")
    v = sub.add_parser("verify")
    v.add_argument("--target", type=int, default=None, help="verified repos to reach (default: target_repos x overshoot)")
    sel = sub.add_parser("select")
    sel.add_argument("--n", type=int, default=None)
    sel.add_argument("--prune", action="store_true", help="delete clones of non-selected repos")
    sp = sub.add_parser("split")
    sp.add_argument("--force", action="store_true")
    sub.add_parser("check-lock")
    sub.add_parser("licenses")
    a = ap.parse_args(argv)
    cfg = load_config()
    if a.cmd == "search":
        client = GitHubClient(load_token())
        if not load_token():
            print("WARNING: no GITHUB_TOKEN; search is limited to ~10 requests/min", file=sys.stderr)
        print(json.dumps(run_search(cfg, client, a.max_queries), indent=2))
    elif a.cmd == "verify":
        target = a.target or int(cfg["github"]["target_repos"] * cfg["collect"]["overshoot"])
        print(json.dumps(run_verify(cfg, target), indent=2))
    elif a.cmd == "select":
        print(json.dumps(run_select(cfg, a.n or cfg["github"]["target_repos"], a.prune), indent=2))
    elif a.cmd == "split":
        run_split(cfg, a.force)
    elif a.cmd == "check-lock":
        return 0 if check_lock(cfg) else 1
    elif a.cmd == "licenses":
        print(json.dumps(license_report(cfg), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
