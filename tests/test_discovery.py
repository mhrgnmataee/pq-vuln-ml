import csv
import json
from pathlib import Path

import pandas as pd
import pytest

from src.discovery.common import file_flags
from src.discovery.crypto_rules import classify, classify_jwt
from src.discovery.extract_crypto import main as discovery_main
from src.discovery.extract_deps import parse_gradle, parse_pom, parse_pyproject, parse_requirements
from src.discovery.extract_java import blank_comments, extract_java, mask_strings, parse_args
from src.discovery.extract_python import extract_python
from src.discovery.make_pilot_sample import main as sample_main
from src.eval.agreement import compare

FX = Path(__file__).parent / "fixtures"


def _py(name="repo_py/app/keys.py"):
    p = FX / name
    return extract_python(p.read_text(), "repo_py", name, file_flags(name, p.read_text()))


def _java():
    name = "repo_java/src/main/java/shop/Demo.java"
    p = FX / name
    return extract_java(p.read_text(), "repo_java", name, file_flags(name, p.read_text()))


def by_line(recs, line, **kw):
    out = [r for r in recs if r["line"] == line]
    for k, v in kw.items():
        out = [r for r in out if r.get(k) == v]
    return out


# ---------------- rules ----------------
@pytest.mark.parametrize("name,l3,family", [
    ("RSA", "QV_SHOR", "RSA"), ("SHA256withRSA", "QV_SHOR", "RSA"), ("SHA256withECDSA", "QV_SHOR", "ECDSA"),
    ("Ed25519", "QV_SHOR", "EdDSA"), ("X25519", "QV_SHOR", "X25519"), ("secp256r1", "QV_SHOR", "EC"),
    ("AES-256-GCM", "SYMMETRIC_OR_HASH", "AES"), ("SHA-256", "SYMMETRIC_OR_HASH", "SHA-2"),
    ("MD5", "NOT_APPLICABLE", "MD5"), ("SHA-1", "NOT_APPLICABLE", "SHA1"), ("DESede", "NOT_APPLICABLE", "3DES"),
    ("ML-KEM-768", "PQ_STANDARD", "ML-KEM"), ("MLDSA65", "PQ_STANDARD", "ML-DSA"),
    ("Kyber512", "UNRESOLVED", "Kyber"), ("Falcon-512", "PQ_PENDING", "FN-DSA"),
    ("TLSv1.3", "UNRESOLVED", "TLS"), ("totally-unknown", "UNRESOLVED", "totally-unknown"),
])
def test_classify(name, l3, family):
    c = classify(name)
    assert (c.l3_hint, c.family) == (l3, family)


def test_weak_protocols_flagged_but_tls12_not():
    assert any(h.startswith("weak_protocol") for h in classify("TLSv1").classic_hints)
    assert any(h.startswith("weak_protocol") for h in classify("TLSv1.1").classic_hints)
    assert not classify("TLSv1.2").classic_hints
    assert not classify("TLSv1_2").classic_hints


def test_jwt_algorithms():
    assert classify_jwt("RS256").l3_hint == "QV_SHOR"
    assert classify_jwt("ES384").family == "ECDSA"
    assert classify_jwt("HS256").l3_hint == "SYMMETRIC_OR_HASH"
    assert "jwt_alg_none" in classify_jwt("none").classic_hints


# ---------------- python ----------------
def test_python_basic_records_and_small_key_via_constant():
    r = by_line(_py(), 16)[0]
    assert r["algorithm"] == "RSA" and r["l3_hint"] == "QV_SHOR"
    assert r["params"]["key_size"] == 1024 and "small_key:1024" in r["classic_hints"]
    assert r["resolution"]["via_constant"] is True


def test_python_ignores_unresolved_receivers():
    recs = _py()
    assert not by_line(recs, 56) and not by_line(recs, 57)  # obj.sign / obj.generate_private_key


def test_python_dynamic_and_constant_hash_names():
    recs = _py()
    assert by_line(recs, 37)[0]["algorithm"] == "SHA1"          # hashlib.new(ALGO) with ALGO="sha1"
    dyn = by_line(recs, 38)[0]
    assert dyn["l3_hint"] == "UNRESOLVED" and dyn["resolution"]["reason"] == "dynamic_param"


def test_python_ecb_and_weak_cipher():
    recs = _py()
    assert "ECB_MODE" in by_line(recs, 25)[0]["classic_hints"]
    assert "ECB_MODE" in by_line(recs, 30)[0]["classic_hints"]
    assert "weak_cipher:DES" in by_line(recs, 31)[0]["classic_hints"]


def test_python_tls_and_jwt():
    recs = _py()
    ssl_rec = by_line(recs, 44)[0]
    assert ssl_rec["algorithm"] == "TLS" and any(h.startswith("weak_protocol") for h in ssl_rec["classic_hints"])
    assert len(by_line(recs, 44)) == 1                          # constant not double counted
    assert {r["algorithm"] for r in by_line(recs, 51)} == {"HMAC", "ECDSA"}
    assert by_line(recs, 52)[0]["params"].get("algorithm_is_default") is True


def test_python_unique_ids_and_flags():
    recs = _py() + _py("repo_py/app/test_keys.py")
    assert len({r["id"] for r in recs}) == len(recs)
    assert _py("repo_py/app/test_keys.py")[0]["flags"]["is_test"] is True


def test_python_syntax_error_is_raised_for_caller_to_log():
    with pytest.raises(SyntaxError):
        extract_python('print "x"', "r", "f.py", file_flags("f.py", ""))


# ---------------- java ----------------
def test_java_comments_and_strings_ignored():
    recs = _java()
    assert not by_line(recs, 11) and not by_line(recs, 12)


def test_java_constants_and_unresolved_reasons():
    recs = _java()
    assert by_line(recs, 14)[0]["resolution"]["via_constant"] is True and by_line(recs, 14)[0]["algorithm"] == "RSA"
    assert by_line(recs, 21)[0]["resolution"]["reason"] == "dynamic_param"
    assert by_line(recs, 22)[0]["resolution"]["reason"] == "external_config"


def test_java_key_window_does_not_leak_between_generators():
    recs = _java()
    assert by_line(recs, 14)[0]["params"] == {"key_size": 1024}
    assert by_line(recs, 16)[0]["params"] == {"curve": "secp256r1"}


def test_java_ecb_hints():
    recs = _java()
    assert "ECB_MODE" in by_line(recs, 18)[0]["classic_hints"]
    assert "ECB_DEFAULT_MODE" in by_line(recs, 19)[0]["classic_hints"]
    assert not by_line(recs, 20)[0]["classic_hints"]            # RSA/ECB is a JCA artifact, not a misuse


def test_java_signature_digest_tls_bc_jwt():
    recs = _java()
    assert by_line(recs, 23)[0]["params"]["digest"] == "SHA256"
    assert any(h.startswith("weak_protocol") for h in by_line(recs, 28)[0]["classic_hints"])
    assert len(by_line(recs, 29)) == 2
    assert by_line(recs, 30)[0]["library"] == "BouncyCastle"
    assert by_line(recs, 31)[0]["algorithm"] == "RSA" and by_line(recs, 31)[0]["operation"] == "JWT"


def test_java_lexer_helpers():
    assert "Cipher" not in blank_comments('// Cipher.getInstance("DES")\nint x;')
    inner = "Cipher.getInstance("
    assert mask_strings(f'f("{inner}")') == f'f("{" " * len(inner)}")'
    args, end = parse_args('foo(a, bar(1, 2), "x,y")', 3)
    assert args == ["a", "bar(1, 2)", '"x,y"']


# ---------------- dependencies ----------------
def test_dependency_parsers():
    assert ("cryptography", "==41.0.0") in parse_requirements("cryptography==41.0.0  # c\n-r other.txt\n")
    assert parse_pom("<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
                     "<version>1</version></dependency></dependencies></project>") == [("g:a", "1")]
    assert ("org.bouncycastle:bcprov-jdk18on", "1.78") in parse_gradle("implementation 'org.bouncycastle:bcprov-jdk18on:1.78'")
    assert any(n == "cryptography" for n, _ in parse_pyproject('[project]\ndependencies = ["cryptography>=41"]\n'))


# ---------------- end to end ----------------
def test_cli_end_to_end(tmp_path):
    out = tmp_path / "c.jsonl"
    rc = discovery_main(["--repos-root", str(FX), "--repos-csv", str(tmp_path / "none.csv"), "--out", str(out),
                         "--deps-out", str(tmp_path / "d.jsonl"), "--stats-out", str(tmp_path / "s.json"),
                         "--errors-out", str(tmp_path / "e.jsonl")])
    assert rc == 0
    recs = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
    assert len(recs) > 30 and len({r["id"] for r in recs}) == len(recs)
    errs = [json.loads(l) for l in (tmp_path / "e.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(e["file"].endswith("broken_py2.py") for e in errs)
    deps = [json.loads(l) for l in (tmp_path / "d.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(d["package"].startswith("org.bouncycastle") and d["is_crypto_lib"] for d in deps)
    assert any(d["package"] == "junit:junit" and not d["is_crypto_lib"] for d in deps)


def test_split_column_propagates_and_test_split_never_sampled(tmp_path):
    csv_path = tmp_path / "repos.csv"
    csv_path.write_text("repo,commit,split\nrepo_py,abc,test\nrepo_java,def,train\n", encoding="utf-8")
    out = tmp_path / "c.jsonl"
    discovery_main(["--repos-root", str(FX), "--repos-csv", str(csv_path), "--out", str(out),
                    "--deps-out", str(tmp_path / "d.jsonl"), "--stats-out", str(tmp_path / "s.json"),
                    "--errors-out", str(tmp_path / "e.jsonl")])
    recs = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
    assert {r["split"] for r in recs if r["repo"] == "repo_py"} == {"test"}
    lab = tmp_path / "lab"
    assert sample_main(["--candidates", str(out), "--out-dir", str(lab), "--n", "10", "--seed", "1"]) == 0
    key = [json.loads(l) for l in (lab / "pilot_key.jsonl").read_text(encoding="utf-8").splitlines()]
    assert key and all(r["repo"] == "repo_java" for r in key)   # test-split repo excluded


def test_pilot_csvs_blind_and_same_records(tmp_path):
    out = tmp_path / "c.jsonl"
    discovery_main(["--repos-root", str(FX), "--repos-csv", str(tmp_path / "x.csv"), "--out", str(out),
                    "--deps-out", str(tmp_path / "d.jsonl"), "--stats-out", str(tmp_path / "s.json"),
                    "--errors-out", str(tmp_path / "e.jsonl")])
    lab = tmp_path / "lab"
    sample_main(["--candidates", str(out), "--out-dir", str(lab), "--n", "20", "--seed", "7"])
    a = pd.read_csv(lab / "pilot_annotator_A.csv", dtype=str, encoding="utf-8-sig").fillna("")
    b = pd.read_csv(lab / "pilot_annotator_B.csv", dtype=str, encoding="utf-8-sig").fillna("")
    assert set(a.record_id) == set(b.record_id) and len(a) == 20
    assert "hint_l3" not in a.columns                           # hints hidden by default
    assert list(a.record_id) != list(b.record_id)               # independent order
    assert ">>" in a.code_context.iloc[0]


# ---------------- agreement ----------------
def test_agreement_perfect_and_partial():
    base = {"record_id": [str(i) for i in range(8)], "repo": ["r"] * 8, "file": ["f"] * 8, "line": ["1"] * 8}
    cols = ["A_usage", "B_function", "C_l3", "C_unresolved_reason", "D_classic_flag", "D_classic_type",
            "is_test", "is_example", "is_vendored", "is_generated", "F1a", "F1b", "F2", "F3", "F4", "notes"]
    a = pd.DataFrame({**base, **{c: [""] * 8 for c in cols}})
    b = a.copy()
    a["C_l3"] = ["QV_SHOR", "QV_SHOR", "SYMMETRIC_OR_HASH", "QV_SHOR", "UNRESOLVED", "QV_SHOR", "SYMMETRIC_OR_HASH", "QV_SHOR"]
    b["C_l3"] = a["C_l3"]
    a["F2"] = ["1", "2", "3", "4", "5", "unknown", "2", "3"]
    b["F2"] = ["1", "2", "3", "4", "5", "unknown", "2", "3"]
    summary, diffs, n = compare(a, b, 0.7)
    row = summary[summary.column == "C_l3"].iloc[0]
    assert n == 8 and row.kappa == pytest.approx(1.0)
    assert summary[summary.column == "F2:weighted"].iloc[0].kappa == pytest.approx(1.0)
    b.loc[0, "C_l3"] = "UNRESOLVED"
    summary, diffs, _ = compare(a, b, 0.7)
    assert summary[summary.column == "C_l3"].iloc[0].kappa < 1.0
    assert (diffs.column == "C_l3").sum() == 1
