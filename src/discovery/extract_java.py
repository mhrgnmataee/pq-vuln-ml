"""Rule-based discovery of cryptographic usage in Java source (lexical).

No full parser is used (keeps the tool dependency-free and Windows-friendly):
comments are blanked, string literals are kept, and call arguments are
extracted with a balanced-parenthesis scanner. File-level `String X = "..."`
constants are resolved; everything else is UNRESOLVED with a reason code.
Limitations are documented in docs/discovery-rules.md.
"""
from __future__ import annotations

import bisect
import re
from typing import Any, Dict, List, Optional, Tuple

from .common import make_record
from .crypto_rules import Classified, classify, classify_jwt, parse_transformation

_EXTERNAL = re.compile(r"getProperty|getenv|environment|config|settings|props|properties|@Value|\.get\(", re.I)

JCA = {
    "Cipher": "CIPHER", "Signature": "SIGN_VERIFY", "KeyPairGenerator": "KEY_GEN",
    "KeyAgreement": "KEY_EXCHANGE", "KeyFactory": "KEY_LOAD", "MessageDigest": "HASH",
    "Mac": "MAC", "KeyGenerator": "KEY_GEN", "SecretKeyFactory": "KDF", "SSLContext": "TLS_CONFIG",
}
JCA_RE = re.compile(r"\b(" + "|".join(JCA) + r")\s*\.\s*getInstance\s*\(")

BC_CLASSES = {
    "RSAKeyPairGenerator": "RSA", "RSAEngine": "RSA", "RSAKeyGenerationParameters": "RSA",
    "ECKeyPairGenerator": "EC", "ECDSASigner": "ECDSA", "DSASigner": "DSA", "DSAKeyPairGenerator": "DSA",
    "Ed25519Signer": "Ed25519", "Ed25519PrivateKeyParameters": "Ed25519", "Ed448Signer": "Ed448",
    "X25519Agreement": "X25519", "X25519PrivateKeyParameters": "X25519", "X448Agreement": "X448",
    "ECDHBasicAgreement": "ECDH", "ECDHCBasicAgreement": "ECDH", "DHBasicAgreement": "DH",
    "DHKeyPairGenerator": "DH", "AESEngine": "AES", "AESFastEngine": "AES", "DESEngine": "DES", "DESedeEngine": "3DES",
    "RC4Engine": "RC4", "MD5Digest": "MD5", "SHA1Digest": "SHA1", "SHA256Digest": "SHA256",
    "SHA384Digest": "SHA384", "SHA512Digest": "SHA512",
}
BC_RE = re.compile(r"\bnew\s+(" + "|".join(BC_CLASSES) + r")\s*\(")
PQ_CLASS_RE = re.compile(r"\bnew\s+\w*(Kyber|Dilithium|Falcon|SPHINCSPlus|MLKEM|MLDSA|SLHDSA|XMSS|LMS)\w*\s*\(")

JWT_PATTERNS = [
    (re.compile(r"\bSignatureAlgorithm\.(RS|PS|ES|HS)(256|384|512)\b"), "jjwt"),
    (re.compile(r"\bJwts\.SIG\.(RS|PS|ES|HS)(256|384|512)\b|\bJwts\.SIG\.(EdDSA)\b"), "jjwt"),
    (re.compile(r"\bJWSAlgorithm\.(RS|PS|ES|HS)(256|384|512)\b|\bJWSAlgorithm\.(EdDSA)\b"), "nimbus-jose-jwt"),
    (re.compile(r"\bAlgorithm\.(RSA|ECDSA|HMAC)(256|384|512)\s*\("), "java-jwt"),
]
SET_PROTOCOLS_RE = re.compile(r"\.setEnabledProtocols\s*\(")
STR_CONST_RE = re.compile(r"\b(?:static\s+)?(?:final\s+)?String\s+(\w+)\s*=\s*((?:\"(?:[^\"\\]|\\.)*\"\s*\+?\s*)+);")
INIT_RE = re.compile(r"\.\s*(?:initialize|init)\s*\(\s*(\d+)")
ECSPEC_RE = re.compile(r"new\s+ECGenParameterSpec\s*\(\s*\"([^\"]+)\"")
RSASPEC_RE = re.compile(r"new\s+RSAKeyGenParameterSpec\s*\(\s*(\d+)")
STR_LIT_RE = re.compile(r"^\"((?:[^\"\\]|\\.)*)\"$")


def blank_comments(src: str) -> str:
    """Replace // and /* */ comments with spaces, keep newlines and string literals."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif c == "'":
            j = i + 1
            while j < n and src[j] != "'":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
        elif c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def mask_strings(src: str) -> str:
    """Blank the *contents* of string literals (same length) so patterns never match inside strings."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == '"' or c == "'":
            q, j = c, i + 1
            while j < n and src[j] != q:
                j += 2 if src[j] == "\\" else 1
            inner = src[i + 1:j]
            out.append(q + "".join(ch if ch == "\n" else " " for ch in inner) + (q if j < n else ""))
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def parse_args(text: str, open_idx: int) -> Tuple[List[str], int]:
    """Parse comma separated args of the call whose '(' is at open_idx."""
    depth, i, n = 0, open_idx, len(text)
    args: List[str] = []
    cur: List[str] = []
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            cur.append(text[i:j + 1])
            i = j + 1
            continue
        if c in "([{":
            depth += 1
            if depth > 1:
                cur.append(c)
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                tail = "".join(cur).strip()
                if tail or args:
                    args.append(tail)
                return args, i
            cur.append(c)
        elif c == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    return args, n


class JavaExtractor:
    def __init__(self, source: str, repo: str, relpath: str, flags: Dict[str, bool], ctx_lines: int = 10):
        self.source = source
        self.lines = source.splitlines()
        self.text = blank_comments(source)
        self.masked = mask_strings(self.text)
        self.repo, self.relpath, self.flags, self.ctx = repo, relpath, flags, ctx_lines
        self.nl = [m.start() for m in re.finditer("\n", self.text)]
        self.consts = self._consts()
        self.records: List[Dict[str, Any]] = []

    def line_of(self, idx: int) -> int:
        return bisect.bisect_right(self.nl, idx - 1) + 1

    def col_of(self, idx: int) -> int:
        k = bisect.bisect_right(self.nl, idx - 1)
        start = self.nl[k - 1] + 1 if k > 0 else 0
        return idx - start

    def _consts(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for m in STR_CONST_RE.finditer(self.text):
            parts = re.findall(r"\"((?:[^\"\\]|\\.)*)\"", m.group(2))
            out[m.group(1)] = "".join(parts)
        return out

    def resolve(self, expr: str) -> Tuple[Optional[str], bool, Optional[str]]:
        expr = expr.strip()
        lit = STR_LIT_RE.match(expr)
        if lit:
            return lit.group(1), False, None
        if "+" in expr and re.fullmatch(r"(?:\"(?:[^\"\\]|\\.)*\"\s*\+\s*)+\"(?:[^\"\\]|\\.)*\"", expr):
            return "".join(re.findall(r"\"((?:[^\"\\]|\\.)*)\"", expr)), False, None
        if re.fullmatch(r"[A-Za-z_]\w*", expr) and expr in self.consts:
            return self.consts[expr], True, None
        return None, False, ("external_config" if _EXTERNAL.search(expr) else "dynamic_param")

    def _push(self, idx, end_idx, library, api, rule_id, op, cls, params, resolution, extra=(), raw=None):
        self.records.append(make_record(
            repo=self.repo, file=self.relpath, language="java", line=self.line_of(idx),
            end_line=self.line_of(end_idx), library=library, api=api, rule_id=rule_id, operation=op,
            cls=cls, params=params, resolution=resolution, flags=self.flags, lines=self.lines,
            ctx_lines=self.ctx, extra_classic=extra, algorithm_raw=raw, col=self.col_of(idx),
        ))

    def run(self) -> List[Dict[str, Any]]:
        self._jca()
        self._bouncycastle()
        self._jwt()
        self._protocols()
        self.records.sort(key=lambda r: (r["line"], r["rule_id"]))
        return self.records

    # ---------- JCA ----------
    def _jca(self) -> None:
        matches = list(JCA_RE.finditer(self.masked))
        for mi_idx, m in enumerate(matches):
            service = m.group(1)
            next_start = matches[mi_idx + 1].start() if mi_idx + 1 < len(matches) else len(self.text)
            open_idx = m.end() - 1
            args, end = parse_args(self.text, open_idx)
            if not args:
                continue
            val, via, reason = self.resolve(args[0])
            op = JCA[service]
            rule_id = f"java-jca-{service.lower()}"
            api = f"{service}.getInstance"
            params: Dict[str, Any] = {}
            if len(args) > 1:
                prov, _, _ = self.resolve(args[1])
                if prov:
                    params["provider"] = prov
            if val is None:
                cls = Classified("UNKNOWN", "UNRESOLVED", None, (), reason)
                self._push(m.start(), end, "JCA", api, rule_id, op, cls, params,
                           {"status": "unresolved", "reason": reason, "via_constant": False})
                continue
            extra: tuple = ()
            alg = val
            if service == "Cipher":
                alg, mode, pad = parse_transformation(val)
                params.update({"transformation": val, "mode": mode, "padding": pad})
                ks = re.search(r"(128|192|256)", alg or "")
                if ks:
                    params["key_size"] = int(ks.group(1))
            elif service == "Signature":
                dm = re.match(r"(?i)(sha-?\d+|sha3-\d+|md5|none)with", val)
                if dm:
                    params["digest"] = dm.group(1).upper()
            elif service == "Mac":
                dm = re.match(r"(?i)hmac(.+)", val)
                if dm:
                    params["digest"] = dm.group(1).upper()
            elif service == "KeyPairGenerator" or service == "KeyGenerator":
                window = self.text[end:min(end + 500, next_start)]
                mi = INIT_RE.search(window)
                if mi:
                    params["key_size"] = int(mi.group(1))
                me = ECSPEC_RE.search(window)
                if me:
                    params["curve"] = me.group(1)
                mr = RSASPEC_RE.search(window)
                if mr:
                    params["key_size"] = int(mr.group(1))
            cls = classify(alg or val)
            if service == "Cipher":
                mode = params.get("mode")
                if mode and mode.upper() == "ECB" and cls.family != "RSA":
                    extra += ("ECB_MODE",)
                if mode is None and cls.family == "AES":
                    extra += ("ECB_DEFAULT_MODE",)
            if cls.family in ("EC", "ECDSA", "ECDH"):
                params.pop("key_size", None)
            else:
                params.pop("curve", None)
            res = {"status": "resolved", "reason": None, "via_constant": via}
            if cls.l3_hint == "UNRESOLVED":
                res = {"status": "unresolved", "reason": cls.reason, "via_constant": via}
            self._push(m.start(), end, "JCA", api, rule_id, op, cls, params, res, extra, val)

    # ---------- BouncyCastle ----------
    def _bouncycastle(self) -> None:
        for m in BC_RE.finditer(self.masked):
            algo = BC_CLASSES[m.group(1)]
            args, end = parse_args(self.text, m.end() - 1)
            op = "HASH" if "Digest" in m.group(1) else "KEY_GEN" if "Generator" in m.group(1) else "CIPHER"
            if "Signer" in m.group(1):
                op = "SIGN_VERIFY"
            if "Agreement" in m.group(1):
                op = "KEY_EXCHANGE"
            params: Dict[str, Any] = {"class": m.group(1)}
            for a in args:
                if re.fullmatch(r"\d{3,5}", a.strip()):
                    params["key_size"] = int(a.strip())
            cls = classify(algo)
            self._push(m.start(), end, "BouncyCastle", f"new {m.group(1)}", "java-bouncycastle", op, cls, params,
                       {"status": "resolved", "reason": None, "via_constant": False}, raw=algo)
        for m in PQ_CLASS_RE.finditer(self.masked):
            name = m.group(1)
            _, end = parse_args(self.text, m.end() - 1)
            cls = classify({"MLKEM": "ML-KEM", "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA", "SPHINCSPlus": "SPHINCS+"}.get(name, name))
            res = {"status": "resolved" if cls.l3_hint != "UNRESOLVED" else "unresolved",
                   "reason": cls.reason, "via_constant": False}
            self._push(m.start(), end, "BouncyCastle", "new " + m.group(0).split()[1].rstrip("("), "java-bouncycastle-pq",
                       "PQ_API", cls, {}, res, raw=name)

    # ---------- JWT libraries ----------
    def _jwt(self) -> None:
        for rx, lib in JWT_PATTERNS:
            for m in rx.finditer(self.masked):
                groups = [g for g in m.groups() if g]
                if not groups:
                    continue
                kind, bits = groups[0], (groups[1] if len(groups) > 1 else "")
                raw = {"RSA": "RS", "ECDSA": "ES", "HMAC": "HS"}.get(kind, kind) + bits
                cls = classify_jwt(raw)
                self._push(m.start(), m.end(), lib, m.group(0), f"java-{lib}", "JWT", cls, {},
                           {"status": "resolved", "reason": None, "via_constant": False}, raw=raw)

    # ---------- TLS protocol settings ----------
    def _protocols(self) -> None:
        for m in SET_PROTOCOLS_RE.finditer(self.masked):
            args, end = parse_args(self.text, m.end() - 1)
            protos = re.findall(r"\"([^\"]+)\"", " ".join(args))
            if not protos:
                cls = Classified("TLS", "UNRESOLVED", "TLS_CONFIG", (), "dynamic_param")
                self._push(m.start(), end, "JSSE", "setEnabledProtocols", "java-jsse-protocols", "TLS_CONFIG", cls, {},
                           {"status": "unresolved", "reason": "dynamic_param", "via_constant": False})
                continue
            for p in protos:
                cls = classify(p)
                self._push(m.start(), end, "JSSE", "setEnabledProtocols", "java-jsse-protocols", "TLS_CONFIG", cls,
                           {"version": p}, {"status": "unresolved", "reason": "protocol_config", "via_constant": False}, raw=p)


def extract_java(source: str, repo: str, relpath: str, flags: Dict[str, bool], ctx_lines: int = 10) -> List[Dict[str, Any]]:
    return JavaExtractor(source, repo, relpath, flags, ctx_lines).run()
