import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.discovery import collect_repos as cr

FX = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------- fakes
class FakeResp:
    def __init__(self, status=200, payload=None, headers=None):
        self.status_code, self._p, self.headers = status, payload or {}, headers or {}

    def json(self):
        return self._p

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeSession:
    def __init__(self, responses):
        self.headers, self.calls, self._r = {}, [], list(responses)

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, params))
        r = self._r.pop(0) if len(self._r) > 1 else self._r[0]
        return r(params) if callable(r) else r


def item(name, lang="Python", stars=100, lic="mit", fork=False, size=500, archived=False):
    return {"full_name": name, "html_url": f"https://github.com/{name}", "fork": fork, "archived": archived,
            "language": lang, "stargazers_count": stars, "license": {"key": lic} if lic else None,
            "pushed_at": "2026-10-01T00:00:00Z", "size": size, "default_branch": "main", "topics": ["x"],
            "description": "d"}


def mini_cfg(tmp_path, **over):
    cfg = cr.load_config(paths=())
    cfg["paths"] = {k: str(tmp_path / v) for k, v in cfg["paths"].items()}
    cfg["collect"]["domains"] = {"web": {"share": 0.5, "topics": ["flask"]}, "tools": {"share": 0.5, "topics": ["cli"]}}
    cfg["collect"]["star_bands"] = [[20, 500]]
    cfg["collect"]["max_library_share"] = 0.15
    cfg["github"]["languages"] = ["Python", "Java"]
    cfg["collect"]["min_candidates"] = 2
    cfg.update(over)
    return cfg


# ---------------------------------------------------------------- tests
def test_build_query_and_filters():
    q = cr.build_query("Python", "flask", 20, 100, "2024-11-30")
    assert q == "language:Python topic:flask stars:20..100 pushed:>=2024-11-30 fork:false archived:false"
    cfg = cr.load_config(paths=())
    assert cr.repo_ok(item("a/b"), cfg, "Python")[0]
    assert cr.repo_ok(item("a/b", fork=True), cfg, "Python") == (False, "fork")
    assert cr.repo_ok(item("a/b", lic="gpl-3.0"), cfg, "Python") == (False, "license")
    assert cr.repo_ok(item("a/b", lic=None), cfg, "Python") == (False, "license")
    assert cr.repo_ok(item("a/b", lang="Go"), cfg, "Python") == (False, "language")
    assert cr.repo_ok(item("a/b", size=10**7), cfg, "Python") == (False, "too_large")
    assert cr.repo_ok(item("x/awesome-flask"), cfg, "Python") == (False, "name_filter")
    assert cr.repo_ok(item("a/b", stars=3), cfg, "Python") == (False, "stars")
    assert cr.repo_ok(item("a/b", archived=True), cfg, "Python") == (False, "archived")


def test_client_retries_on_rate_limit_and_uses_retry_after():
    sleeps = []
    ok = FakeResp(200, {"items": []}, {"X-RateLimit-Remaining": "5"})
    sess = FakeSession([FakeResp(403, {}, {"Retry-After": "7"}), ok])
    c = cr.GitHubClient(token="t", session=sess, sleep=sleeps.append, log=lambda m: None)
    data, _ = c.get("/search/repositories", {"q": "x"})
    assert data == {"items": []} and sleeps == [8]
    assert sess.headers["Authorization"] == "Bearer t"


def test_client_sleeps_until_reset_when_quota_is_zero():
    sleeps = []
    import time as _t
    reset = int(_t.time()) + 30
    sess = FakeSession([FakeResp(200, {"items": []}, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(reset)})])
    c = cr.GitHubClient(session=sess, sleep=sleeps.append, log=lambda m: None)
    c.get("/x")
    assert sleeps and 25 <= sleeps[0] <= 32


def test_search_pagination_and_resume(tmp_path):
    cfg = mini_cfg(tmp_path)
    cfg["github"]["languages"] = ["Python"]
    items = [item(f"o/r{i}", stars=100 + i) for i in range(3)] + [item("o/forked", fork=True), item("o/gpl", lic="gpl-3.0")]
    sess = FakeSession([FakeResp(200, {"items": items}, {"X-RateLimit-Remaining": "50"})])
    client = cr.GitHubClient(session=sess, sleep=lambda s: None, log=lambda m: None)
    st = cr.run_search(cfg, client, log=lambda m: None, today=datetime(2026, 11, 30, tzinfo=timezone.utc))
    cands = cr.read_jsonl(Path(cfg["paths"]["candidates"]))
    assert st["queries"] == 2 and st["rejected_fork"] == 2 and st["rejected_license"] == 2
    assert {c["repo"] for c in cands} == {"o__r0", "o__r1", "o__r2"}          # duplicates across domains dropped
    assert {c["domain"] for c in cands} == {"web"}                              # first domain that found it wins
    n_calls = len(sess.calls)
    st2 = cr.run_search(cfg, client, log=lambda m: None, today=datetime(2026, 11, 30, tzinfo=timezone.utc))
    assert st2.get("queries", 0) == 0 and len(sess.calls) == n_calls            # resumable, no repeated queries
    assert "pushed:>=2024-12-01" in sess.calls[0][1]["q"] or "pushed:>=2024-11-30" in sess.calls[0][1]["q"]


def make_candidates(tmp_path, cfg, n_per_cell=6):
    for lang in ("Python", "Java"):
        for dom in ("web", "tools"):
            for i in range(n_per_cell):
                name = f"{lang.lower()}_{dom}_{i}"
                cr.append_jsonl(Path(cfg["paths"]["candidates"]), {
                    "repo": name, "url": f"https://github.com/o/{name}", "language": lang, "domain": dom,
                    "stars": 50, "license": "mit", "pushed_at": "2026-10-01", "size_kb": 10, "default_branch": "main",
                    "star_band": "20-500", "matched_topic": "t"})


def test_verify_keeps_relevant_repos_and_deletes_the_rest(tmp_path):
    cfg = mini_cfg(tmp_path)
    cfg["paths"]["raw_root"] = str(tmp_path / "raw")
    make_candidates(tmp_path, cfg, 3)

    def cloner(url, dest):
        name = url.rsplit("/", 1)[-1].replace(".git", "")
        src = FX / ("repo_py" if name.startswith("python") else "repo_java")
        if name.endswith("_2"):
            dest.mkdir(parents=True)                 # an empty repo: must fail the relevance check
            (dest / "README.md").write_text("x")
        else:
            shutil.copytree(src, dest)
        return "c" * 40

    st = cr.run_verify(cfg, target=100, cloner=cloner, log=lambda m: None)
    ver = {r["repo"]: r for r in cr.read_jsonl(Path(cfg["paths"]["verified"]))}
    assert len(ver) == 12 and st["passed"] == 8 and st["failed"] == 4
    assert ver["python_web_0"]["passed"] and ver["python_web_0"]["relevant"] >= 2 and ver["python_web_0"]["commit"] == "c" * 40
    assert not ver["java_tools_2"]["passed"]
    assert not (tmp_path / "raw" / "java_tools_2").exists() and (tmp_path / "raw" / "python_web_0").exists()
    st2 = cr.run_verify(cfg, target=100, cloner=cloner, log=lambda m: None)        # resume: nothing re-cloned
    assert st2.get("passed", 0) == 0 and len(cr.read_jsonl(Path(cfg["paths"]["verified"]))) == 12


def test_verify_records_clone_errors(tmp_path):
    cfg = mini_cfg(tmp_path)
    cfg["paths"]["raw_root"] = str(tmp_path / "raw")
    make_candidates(tmp_path, cfg, 1)

    def boom(url, dest):
        raise TimeoutError("slow")

    cr.run_verify(cfg, target=10, cloner=boom, log=lambda m: None)
    rows = cr.read_jsonl(Path(cfg["paths"]["verified"]))
    assert rows and all(not r["passed"] and "TimeoutError" in r["error"] for r in rows)


def fake_verified(cfg, n_per_cell=20, domains=("web", "tools", "library")):
    for lang in ("Python", "Java"):
        for dom in domains:
            for i in range(n_per_cell):
                name = f"{lang.lower()}_{dom}_{i}"
                cr.append_jsonl(Path(cfg["paths"]["verified"]), {
                    "repo": name, "url": f"https://github.com/o/{name}", "language": lang, "domain": dom, "stars": 10,
                    "license": "mit", "commit": "a" * 40, "relevant": 9, "qv_hints": 3, "passed": True,
                    "pushed_at": "x", "size_kb": 1, "default_branch": "main", "star_band": "1-2", "matched_topic": "t"})


def test_select_quotas_library_cap_and_determinism(tmp_path):
    cfg = mini_cfg(tmp_path)
    cfg["collect"]["domains"] = {"web": {"share": 0.4, "topics": []}, "tools": {"share": 0.4, "topics": []},
                                 "library": {"share": 0.2, "topics": []}}
    fake_verified(cfg)
    r1 = cr.run_select(cfg, 40, log=lambda m: None)
    first = Path(cfg["paths"]["selected"]).read_text()
    assert r1["selected"] == 40 and r1["by_language"] == {"Python": 20, "Java": 20}
    lib = r1["by_domain"].get("library", 0)
    assert lib <= int(0.15 * 20) * 2                      # library cap per language
    r2 = cr.run_select(cfg, 40, log=lambda m: None)
    assert Path(cfg["paths"]["selected"]).read_text() == first   # same seed -> same selection


def test_select_warns_when_pool_too_small(tmp_path):
    cfg = mini_cfg(tmp_path)
    fake_verified(cfg, n_per_cell=1, domains=("web",))
    msgs = []
    r = cr.run_select(cfg, 50, log=msgs.append)
    assert r["selected"] == 2 and any("WARNING" in m for m in msgs)


def test_split_is_repo_level_stratified_and_locked(tmp_path):
    cfg = mini_cfg(tmp_path)
    cfg["collect"]["domains"] = {"web": {"share": 0.5, "topics": []}, "tools": {"share": 0.5, "topics": []}}
    fake_verified(cfg, 20, domains=("web", "tools"))
    cr.run_select(cfg, 80, log=lambda m: None)
    lock = cr.run_split(cfg, log=lambda m: None)
    rows = list(__import__("csv").DictReader(open(cfg["paths"]["repos_csv"], encoding="utf-8")))
    assert len(rows) == 80 and len({r["repo"] for r in rows}) == 80
    counts = {s: sum(1 for r in rows if r["split"] == s) for s in ("train", "val", "test")}
    assert counts == {"train": 56, "val": 12, "test": 12} == lock["counts"]
    for lang in ("Python", "Java"):
        for dom in ("web", "tools"):
            assert {r["split"] for r in rows if r["language"] == lang and r["domain"] == dom} == {"train", "val", "test"}
    # second run refuses (locked); --force allowed
    with pytest.raises(SystemExit):
        cr.run_split(cfg, log=lambda m: None)
    assert cr.check_lock(cfg) is True
    csv_path = Path(cfg["paths"]["repos_csv"])
    csv_path.write_text(csv_path.read_text().replace("train", "test", 1))
    assert cr.check_lock(cfg) is False
    cr.run_split(cfg, force=True, log=lambda m: None)
    assert cr.check_lock(cfg) is True


def test_allocate_sums_exactly():
    for n in range(0, 50):
        a = cr.allocate(n, {"a": 0.7, "b": 0.15, "c": 0.15})
        assert sum(a.values()) == n


def test_split_deterministic_across_runs(tmp_path):
    cfg = mini_cfg(tmp_path)
    fake_verified(cfg, 10, domains=("web",))
    cr.run_select(cfg, 20, log=lambda m: None)
    sel = cr.read_jsonl(Path(cfg["paths"]["selected"]))
    a = cr.assign_splits(sel, cfg["split"], 42)
    b = cr.assign_splits(list(reversed(sel)), cfg["split"], 42)
    assert a == b                                           # independent of input order
