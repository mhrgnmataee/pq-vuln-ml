"""Normalization of cryptographic algorithm names and rule-based HINTS.

Everything returned here is a *rule-based suggestion* (the baseline layer),
never a ground-truth label. Human annotators assign the real labels.

L3 hints follow docs/risk-scoring.md (v0.2.x):
  QV_SHOR, PQ_STANDARD, PQ_PENDING, HYBRID, SYMMETRIC_OR_HASH,
  NOT_APPLICABLE, UNRESOLVED
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Classified:
    family: str
    l3_hint: str
    function_hint: Optional[str] = None
    classic_hints: tuple = ()
    reason: Optional[str] = None  # only when l3_hint == UNRESOLVED


def _norm(name: str) -> str:
    s = name.strip().lower()
    s = re.sub(r"(?<=\d)_(?=\d)", ".", s)      # TLSv1_2 -> tlsv1.2
    s = re.sub(r"[\s_]+", "-", s)
    return s


# (regex applied with re.match on the normalized name, family or None,
#  l3_hint, function_hint, classic_hints, reason)
_RULES = [
    # ---- post-quantum ----
    (r"ml-?kem", "ML-KEM", "PQ_STANDARD", "KEY_EXCHANGE", (), None),
    (r"ml-?dsa", "ML-DSA", "PQ_STANDARD", "SIGNATURE", (), None),
    (r"slh-?dsa", "SLH-DSA", "PQ_STANDARD", "SIGNATURE", (), None),
    (r"(lms|hss|xmss)", None, "PQ_STANDARD", "SIGNATURE", (), None),
    (r"(hqc)", "HQC", "PQ_PENDING", "KEY_EXCHANGE", (), None),
    (r"(falcon|fn-dsa)", "FN-DSA", "PQ_PENDING", "SIGNATURE", (), None),
    (r"(crystals-)?kyber", "Kyber", "UNRESOLVED", "KEY_EXCHANGE", (), "pre_standard_pq_name"),
    (r"(crystals-)?dilithium", "Dilithium", "UNRESOLVED", "SIGNATURE", (), "pre_standard_pq_name"),
    (r"sphincs", "SPHINCS+", "UNRESOLVED", "SIGNATURE", (), "pre_standard_pq_name"),
    (r"(frodo|mceliece|bike|ntru|sntrup|saber|rainbow|sike)", None, "UNRESOLVED", None, (), "other_pq"),
    # ---- classical public-key (Shor) ----
    (r"rsa|pkcs1|pss$|oaep", "RSA", "QV_SHOR", None, (), None),
    (r"ecdsa", "ECDSA", "QV_SHOR", "SIGNATURE", (), None),
    (r"ecdh", "ECDH", "QV_SHOR", "KEY_EXCHANGE", (), None),
    (r"ecies", "ECIES", "QV_SHOR", "ENCRYPTION", (), None),
    (r"(ed25519|ed448|eddsa)", "EdDSA", "QV_SHOR", "SIGNATURE", (), None),
    (r"(x25519|x448|curve25519|curve448|xdh)", "X25519", "QV_SHOR", "KEY_EXCHANGE", (), None),
    (r"dss", "DSS", "QV_SHOR", "SIGNATURE", (), None),
    (r"dsa$", "DSA", "QV_SHOR", "SIGNATURE", (), None),
    (r"(dh|dhe|diffie-?hellman|ffdhe\d*)$", "DH", "QV_SHOR", "KEY_EXCHANGE", (), None),
    (r"elgamal", "ElGamal", "QV_SHOR", "ENCRYPTION", (), None),
    (r"(secp\d+[rk]1|prime\d+v\d|nist-?p-?\d+|p-?(224|256|384|521)$|brainpool|sect\d+[rk]1)",
     "EC", "QV_SHOR", None, (), None),
    (r"ecc?(-.*)?$", "EC", "QV_SHOR", None, (), None),
    # ---- classically weak primitives (NOT quantum issues) ----
    (r"(3des|des-?ede|desede|triple-?des|des3|tdes)", "3DES", "NOT_APPLICABLE", "ENCRYPTION", ("weak_cipher:3DES",), None),
    (r"des(?!ede)", "DES", "NOT_APPLICABLE", "ENCRYPTION", ("weak_cipher:DES",), None),
    (r"(rc4|arc4|arcfour)", "RC4", "NOT_APPLICABLE", "ENCRYPTION", ("weak_cipher:RC4",), None),
    (r"(rc2|arc2)", "RC2", "NOT_APPLICABLE", "ENCRYPTION", ("weak_cipher:RC2",), None),
    (r"(blowfish|idea$|cast5|cast-128|cast$)", None, "NOT_APPLICABLE", "ENCRYPTION", ("weak_cipher",), None),
    (r"md[245]", "MD5", "NOT_APPLICABLE", "HASH_OR_MAC", ("weak_hash:MD5",), None),
    (r"sha-?1(?!\d)", "SHA1", "NOT_APPLICABLE", "HASH_OR_MAC", ("weak_hash:SHA1",), None),
    # ---- symmetric / hash / KDF (no PQC migration expected) ----
    (r"fernet", "AES", "SYMMETRIC_OR_HASH", "ENCRYPTION", (), None),
    (r"aes", "AES", "SYMMETRIC_OR_HASH", "ENCRYPTION", (), None),
    (r"(chacha|salsa|xsalsa|poly1305|camellia|aria$|sm4|twofish|serpent|ascon)", None, "SYMMETRIC_OR_HASH", "ENCRYPTION", (), None),
    (r"sha-?(224|256|384|512)|sha-?512-?(224|256)|sha-?2", "SHA-2", "SYMMETRIC_OR_HASH", "HASH_OR_MAC", (), None),
    (r"(sha-?3|shake|keccak)", "SHA-3", "SYMMETRIC_OR_HASH", "HASH_OR_MAC", (), None),
    (r"(blake|ripemd|whirlpool|sm3)", None, "SYMMETRIC_OR_HASH", "HASH_OR_MAC", (), None),
    (r"hmac", "HMAC", "SYMMETRIC_OR_HASH", "HASH_OR_MAC", (), None),
    (r"(pbkdf|scrypt|argon|bcrypt|hkdf|concatkdf|x963kdf|kbkdf|kdf)", "KDF", "SYMMETRIC_OR_HASH", "KDF_OR_PASSWORD", (), None),
    # ---- protocol configuration (must be mapped to underlying algorithms) ----
    (r"(tls|ssl)", "TLS", "UNRESOLVED", "TLS_CONFIG", (), "protocol_config"),
]

_WEAK_PROTO = re.compile(r"^(ssl-?v?[123]|ssl$|tls-?v?1(\.0)?$|tls-?v?1\.1$|tlsv1$|tlsv1\.0|tlsv1\.1)")


def classify(name: str) -> Classified:
    s = _norm(name)
    m = re.fullmatch(r"(?:sha-?\d+|sha3-\d+|md5|none)with(.+)", s)
    if m:
        return classify(m.group(1))
    if s.startswith("pbewith"):
        hints = []
        if "md5" in s:
            hints.append("weak_hash:MD5")
        if re.search(r"sha-?1(?!\d)", s):
            hints.append("weak_hash:SHA1")
        if re.search(r"(des(?!ede)|desede|3des|rc2|rc4)", s):
            hints.append("weak_cipher")
        return Classified("PBE", "NOT_APPLICABLE" if hints else "SYMMETRIC_OR_HASH",
                          "KDF_OR_PASSWORD", tuple(hints))
    for pat, fam, l3, fn, hints, reason in _RULES:
        if re.match(pat, s):
            family = fam if fam else s.upper()
            hints = tuple(hints)
            if family == "HMAC" and ("md5" in s):
                hints += ("weak_hash_in_hmac:MD5",)
            if family == "TLS":
                t = s.replace("protocol-", "").replace("-method", "")
                if _WEAK_PROTO.match(t):
                    hints += (f"weak_protocol:{t}",)
            return Classified(family, l3, fn, hints, reason)
    return Classified(name.strip(), "UNRESOLVED", None, (), "unknown_algorithm")


def classify_jwt(alg: str) -> Classified:
    a = alg.strip().lower()
    if a == "none":
        return Classified("none", "NOT_APPLICABLE", "SIGNATURE", ("jwt_alg_none",))
    m = re.fullmatch(r"(rs|ps|es|hs)(256|384|512)k?", a)
    if m:
        kind = m.group(1)
        fam = {"rs": "RSA", "ps": "RSA", "es": "ECDSA", "hs": "HMAC"}[kind]
        if fam == "HMAC":
            return Classified("HMAC", "SYMMETRIC_OR_HASH", "HASH_OR_MAC")
        return Classified(fam, "QV_SHOR", "SIGNATURE")
    if a in ("eddsa", "ed25519", "ed448"):
        return Classified("EdDSA", "QV_SHOR", "SIGNATURE")
    return classify(alg)


def parse_transformation(t: str):
    """'RSA/ECB/PKCS1Padding' -> ('RSA', 'ECB', 'PKCS1Padding'). Missing parts are None."""
    parts = [p.strip() for p in t.split("/")]
    parts += [None] * (3 - len(parts))
    return parts[0], parts[1], parts[2]


def key_size_hints(family: str, key_size) -> tuple:
    if isinstance(key_size, int) and family in ("RSA", "DSA", "DH") and key_size < 2048:
        return (f"small_key:{key_size}",)
    return ()
