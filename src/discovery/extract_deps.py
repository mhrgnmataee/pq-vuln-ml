"""Extract crypto-related dependencies from Python and Java manifests."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

PY_CRYPTO = {
    "cryptography": "cryptography", "pycryptodome": "pycryptodome", "pycryptodomex": "pycryptodome",
    "pycrypto": "pycrypto", "pyopenssl": "pyOpenSSL", "paramiko": "paramiko", "pynacl": "PyNaCl",
    "rsa": "python-rsa", "ecdsa": "ecdsa", "pyjwt": "PyJWT", "python-jose": "python-jose",
    "jwcrypto": "jwcrypto", "authlib": "Authlib", "liboqs-python": "liboqs-python", "oqs": "liboqs-python",
    "pqcrypto": "pqcrypto", "bcrypt": "bcrypt", "passlib": "passlib", "argon2-cffi": "argon2",
}
JAVA_CRYPTO_SUBSTR = {
    "bcprov": "BouncyCastle", "bcpkix": "BouncyCastle", "bcutil": "BouncyCastle", "bctls": "BouncyCastle",
    "bouncycastle": "BouncyCastle", "nimbus-jose-jwt": "nimbus-jose-jwt", "jjwt": "jjwt", "java-jwt": "java-jwt",
    "tink": "Tink", "conscrypt": "Conscrypt", "spring-security-crypto": "spring-security-crypto",
    "jsch": "JSch", "sshj": "sshj", "commons-codec": "commons-codec", "jasypt": "jasypt", "wolfcrypt": "wolfSSL",
}


def _py_name(spec: str) -> Optional[str]:
    m = re.match(r"\s*([A-Za-z0-9_.\-]+)", spec)
    return m.group(1).lower().replace("_", "-") if m else None


def _record(repo: str, file: str, ecosystem: str, package: str, version: Optional[str], family: Optional[str]) -> Dict[str, Any]:
    return {"repo": repo, "file": file, "ecosystem": ecosystem, "package": package,
            "version_spec": version, "is_crypto_lib": family is not None, "lib_family": family}


def parse_requirements(text: str) -> List[tuple]:
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        name = _py_name(re.sub(r"\[.*?\]", "", line))
        ver = re.search(r"(?:==|>=|<=|~=|!=|>|<)\s*[\w.\-*]+.*", line)
        if name:
            out.append((name, ver.group(0).strip() if ver else None))
    return out


def parse_pyproject(text: str) -> List[tuple]:
    out = []
    try:
        import tomllib  # Python 3.11+
        data = tomllib.loads(text)
        deps = list(data.get("project", {}).get("dependencies", []))
        for group in data.get("project", {}).get("optional-dependencies", {}).values():
            deps += list(group)
        poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        for k, v in poetry.items():
            if k.lower() != "python":
                deps.append(f"{k}{'' if not isinstance(v, str) else '==' + v}")
        for d in deps:
            name = _py_name(re.sub(r"\[.*?\]", "", d))
            if name:
                out.append((name, d))
    except Exception:
        for m in re.finditer(r"[\"']([A-Za-z0-9_.\-]+)\s*(?:\[.*?\])?\s*([<>=!~][^\"']*)?[\"']", text):
            out.append((m.group(1).lower().replace("_", "-"), (m.group(2) or None)))
    return out


def parse_pom(text: str) -> List[tuple]:
    out = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return out
    for dep in root.iter():
        if dep.tag.split("}")[-1] != "dependency":
            continue
        g = a = v = None
        for ch in dep:
            tag = ch.tag.split("}")[-1]
            if tag == "groupId":
                g = (ch.text or "").strip()
            elif tag == "artifactId":
                a = (ch.text or "").strip()
            elif tag == "version":
                v = (ch.text or "").strip()
        if a:
            out.append((f"{g}:{a}" if g else a, v))
    return out


def parse_gradle(text: str) -> List[tuple]:
    out = []
    for m in re.finditer(r"[\"']([\w.\-]+):([\w.\-]+)(?::([^\"']+))?[\"']", text):
        out.append((f"{m.group(1)}:{m.group(2)}", m.group(3)))
    return out


def scan_dependencies(repo_root: Path, repo: str, skip_dirs: set) -> Iterator[Dict[str, Any]]:
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file() or any(p in skip_dirs for p in path.relative_to(repo_root).parts):
            continue
        name = path.name.lower()
        rel = path.relative_to(repo_root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if name.startswith("requirements") and name.endswith(".txt"):
            for pkg, ver in parse_requirements(text):
                yield _record(repo, rel, "pypi", pkg, ver, PY_CRYPTO.get(pkg))
        elif name == "pyproject.toml":
            for pkg, ver in parse_pyproject(text):
                yield _record(repo, rel, "pypi", pkg, ver, PY_CRYPTO.get(pkg))
        elif name == "pom.xml":
            for pkg, ver in parse_pom(text):
                fam = next((v for k, v in JAVA_CRYPTO_SUBSTR.items() if k in pkg.lower()), None)
                yield _record(repo, rel, "maven", pkg, ver, fam)
        elif name in ("build.gradle", "build.gradle.kts"):
            for pkg, ver in parse_gradle(text):
                fam = next((v for k, v in JAVA_CRYPTO_SUBSTR.items() if k in pkg.lower()), None)
                yield _record(repo, rel, "maven", pkg, ver, fam)
