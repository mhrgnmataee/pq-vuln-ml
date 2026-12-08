"""Rule-based discovery of cryptographic usage in Python source (AST based).

Precision strategy: a call is only matched when its root name resolves
through the file's imports (so `obj.sign()` on an arbitrary object is ignored).
Module-level and function-level string/int constants are propagated; anything
else is reported as UNRESOLVED with a reason code.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .common import make_record
from .crypto_rules import Classified, classify, classify_jwt

_EXTERNAL = re.compile(r"environ|getenv|config|settings|\.get\(|argv|args\.", re.I)

P = "cryptography.hazmat.primitives"
PA = P + ".asymmetric"
PC = r"(?:Crypto|Cryptodome)"


@dataclass
class Rule:
    id: str
    pat: "re.Pattern[str]"
    lib: str
    op: str
    algo: Optional[str] = None
    args: tuple = ()
    algo_arg: Optional[str] = None
    kind: str = "call"          # call | attr
    special: Optional[str] = None  # tls | cipher | jwt
    strip: tuple = ()
    default_algo: Optional[str] = None


def _r(id, pat, lib, op, **kw) -> Rule:
    return Rule(id=id, pat=re.compile(pat), lib=lib, op=op, **kw)


RULES: List[Rule] = [
    # ---------------- cryptography ----------------
    _r("py-cryptography-rsa-keygen", rf"^{re.escape(PA)}\.rsa\.generate_private_key$", "cryptography", "KEY_GEN",
       algo="RSA", args=("public_exponent", "key_size")),
    _r("py-cryptography-ec-keygen", rf"^{re.escape(PA)}\.ec\.generate_private_key$", "cryptography", "KEY_GEN",
       algo="EC", args=("curve",)),
    _r("py-cryptography-dsa-keygen", rf"^{re.escape(PA)}\.dsa\.generate_private_key$", "cryptography", "KEY_GEN",
       algo="DSA", args=("key_size",)),
    _r("py-cryptography-dh-params", rf"^{re.escape(PA)}\.dh\.generate_parameters$", "cryptography", "KEY_GEN",
       algo="DH", args=("generator", "key_size")),
    _r("py-cryptography-okp", rf"^{re.escape(PA)}\.(?P<algo>ed25519|ed448|x25519|x448)\.\w+(?:Private|Public)Key\.(?:generate|from_\w+)$",
       "cryptography", "KEY_GEN"),
    _r("py-cryptography-ecdsa-ecdh", rf"^{re.escape(PA)}\.ec\.(?P<algo>ECDSA|ECDH)$", "cryptography", "SIGN_VERIFY",
       args=("algorithm",)),
    _r("py-cryptography-rsa-padding", rf"^{re.escape(PA)}\.padding\.(?P<padding>OAEP|PSS|PKCS1v15)$", "cryptography", "PADDING",
       algo="RSA"),
    _r("py-cryptography-cipher", rf"^{re.escape(P)}\.ciphers\.Cipher$", "cryptography", "CIPHER", special="cipher"),
    _r("py-cryptography-aead", rf"^{re.escape(P)}\.ciphers\.aead\.(?P<algo>AESGCM|AESCCM|AESGCMSIV|AESSIV|AESOCB3|ChaCha20Poly1305)$",
       "cryptography", "CIPHER"),
    _r("py-cryptography-fernet", r"^cryptography\.fernet\.Fernet$", "cryptography", "CIPHER", algo="Fernet"),
    _r("py-cryptography-hash",
       rf"^{re.escape(P)}\.hashes\.(?P<algo>MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_\d+|SHA512_\d+|SHAKE\d+|BLAKE2[bs]|SM3)$",
       "cryptography", "HASH"),
    _r("py-cryptography-hmac", rf"^{re.escape(P)}\.hmac\.HMAC$", "cryptography", "MAC", algo="HMAC",
       args=("key", "algorithm")),
    _r("py-cryptography-kdf",
       rf"^{re.escape(P)}\.kdf\.\w+\.(?P<algo>PBKDF2HMAC|Scrypt|HKDF|HKDFExpand|ConcatKDF\w*|X963KDF|KBKDF\w*)$",
       "cryptography", "KDF"),
    # ---------------- pycryptodome ----------------
    _r("py-pycryptodome-rsa-gen", rf"^{PC}\.PublicKey\.RSA\.generate$", "pycryptodome", "KEY_GEN", algo="RSA", args=("key_size",)),
    _r("py-pycryptodome-ecc-gen", rf"^{PC}\.PublicKey\.ECC\.generate$", "pycryptodome", "KEY_GEN", algo="EC", args=()),
    _r("py-pycryptodome-dsa-gen", rf"^{PC}\.PublicKey\.DSA\.generate$", "pycryptodome", "KEY_GEN", algo="DSA", args=("key_size",)),
    _r("py-pycryptodome-elgamal-gen", rf"^{PC}\.PublicKey\.ElGamal\.generate$", "pycryptodome", "KEY_GEN", algo="ElGamal", args=("key_size",)),
    _r("py-pycryptodome-rsa-cipher", rf"^{PC}\.Cipher\.(?P<padding>PKCS1_OAEP|PKCS1_v1_5)\.new$", "pycryptodome", "CIPHER",
       algo="RSA", args=("key",)),
    _r("py-pycryptodome-cipher",
       rf"^{PC}\.Cipher\.(?P<algo>AES|DES|DES3|ARC4|ARC2|Blowfish|CAST|ChaCha20|Salsa20)\.new$", "pycryptodome", "CIPHER",
       args=("key", "mode")),
    _r("py-pycryptodome-signature", rf"^{PC}\.Signature\.(?P<algo>pkcs1_15|pss|DSS|eddsa|PKCS1_v1_5|PKCS1_PSS)\.new$",
       "pycryptodome", "SIGN_VERIFY", args=("key", "mode")),
    _r("py-pycryptodome-hmac", rf"^{PC}\.Hash\.HMAC\.new$", "pycryptodome", "MAC", algo="HMAC", args=("key", "msg", "digestmod")),
    _r("py-pycryptodome-hash",
       rf"^{PC}\.Hash\.(?P<algo>MD2|MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_\d+|SHAKE\d+|BLAKE2[bs]|RIPEMD160|keccak)\.new$",
       "pycryptodome", "HASH"),
    _r("py-pycryptodome-kdf", rf"^{PC}\.Protocol\.KDF\.(?P<algo>PBKDF1|PBKDF2|scrypt|bcrypt|HKDF)$", "pycryptodome", "KDF"),
    # ---------------- stdlib ----------------
    _r("py-hashlib-fn", r"^hashlib\.(?P<algo>md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|shake_\d+|blake2[bs]|sm3|ripemd160)$",
       "hashlib", "HASH"),
    _r("py-hashlib-new", r"^hashlib\.new$", "hashlib", "HASH", args=("name",), algo_arg="name"),
    _r("py-hashlib-pbkdf2", r"^hashlib\.pbkdf2_hmac$", "hashlib", "KDF", algo="PBKDF2", args=("hash_name", "password", "salt", "iterations")),
    _r("py-hashlib-scrypt", r"^hashlib\.scrypt$", "hashlib", "KDF", algo="scrypt"),
    _r("py-hmac", r"^hmac\.(?:new|digest)$", "hmac", "MAC", algo="HMAC", args=("key", "msg", "digestmod")),
    _r("py-ssl-context", r"^ssl\.(?P<ctor>SSLContext|create_default_context|wrap_socket)$", "ssl", "TLS_CONFIG",
       special="tls", args=("protocol",), strip=("PROTOCOL_",)),
    _r("py-ssl-attr", r"^ssl\.(?:PROTOCOL_(?P<proto>\w+)|TLSVersion\.(?P<ver>\w+))$", "ssl", "TLS_CONFIG",
       special="tls", kind="attr"),
    _r("py-pyopenssl-context", r"^OpenSSL\.SSL\.Context$", "pyOpenSSL", "TLS_CONFIG",
       special="tls", args=("method",), strip=("_METHOD",)),
    _r("py-pyopenssl-keygen", r"^OpenSSL\.crypto\.PKey\(\)\.generate_key$", "pyOpenSSL", "KEY_GEN",
       args=("type", "bits"), algo_arg="type", strip=("TYPE_",)),
    # ---------------- other libraries ----------------
    _r("py-paramiko-keygen", r"^paramiko\.(?P<algo>RSAKey|ECDSAKey|Ed25519Key|DSSKey)\.generate$", "paramiko", "KEY_GEN",
       args=("key_size",)),
    _r("py-pynacl-signing", r"^nacl\.signing\.SigningKey(?:\.generate)?$", "PyNaCl", "KEY_GEN", algo="Ed25519"),
    _r("py-pynacl-public", r"^nacl\.public\.(?:PrivateKey(?:\.generate)?|Box|SealedBox)$", "PyNaCl", "KEY_EXCHANGE", algo="X25519"),
    _r("py-pynacl-secretbox", r"^nacl\.secret\.SecretBox$", "PyNaCl", "CIPHER", algo="XSalsa20"),
    _r("py-python-rsa", r"^rsa\.(?P<fn>newkeys|encrypt|decrypt|sign|verify)$", "python-rsa", "KEY_GEN", algo="RSA", args=("key_size",)),
    _r("py-ecdsa-keygen", r"^ecdsa\.(?:SigningKey|VerifyingKey)\.generate$", "ecdsa", "KEY_GEN", algo="ECDSA", args=("curve",)),
    _r("py-pyjwt-encode", r"^jwt\.encode$", "PyJWT", "JWT", special="jwt", args=("payload", "key", "algorithm"),
       algo_arg="algorithm", default_algo="HS256"),
    _r("py-pyjwt-decode", r"^jwt\.decode$", "PyJWT", "JWT", special="jwt", args=("token", "key", "algorithms"),
       algo_arg="algorithms"),
    _r("py-oqs-kem", r"^oqs\.KeyEncapsulation$", "liboqs-python", "KEY_EXCHANGE", args=("alg_name",), algo_arg="alg_name"),
    _r("py-oqs-sig", r"^oqs\.Signature$", "liboqs-python", "SIGN_VERIFY", args=("alg_name",), algo_arg="alg_name"),
]

_FN_OP = {"newkeys": "KEY_GEN", "encrypt": "CIPHER", "decrypt": "CIPHER", "sign": "SIGN_VERIFY", "verify": "SIGN_VERIFY"}


def dotted(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Call):
        base = dotted(node.func)
        return f"{base}()" if base else None
    return None


class PyExtractor(ast.NodeVisitor):
    def __init__(self, source: str, repo: str, relpath: str, flags: Dict[str, bool], ctx_lines: int = 10):
        self.tree = ast.parse(source)
        self.source = source
        self.lines = source.splitlines()
        self.repo, self.relpath, self.flags, self.ctx = repo, relpath, flags, ctx_lines
        self.aliases = self._collect_aliases()
        self.scopes: List[Dict[str, Any]] = [self._module_consts()]
        self.consumed: set = set()
        self.records: List[Dict[str, Any]] = []

    # ---------- preparation ----------
    def _collect_aliases(self) -> Dict[str, str]:
        al: Dict[str, str] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        al[a.asname] = a.name
                    else:
                        al.setdefault(a.name.split(".")[0], a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level or not node.module:
                    continue
                for a in node.names:
                    if a.name != "*":
                        al[a.asname or a.name] = f"{node.module}.{a.name}"
        return al

    def _module_consts(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for node in self.tree.body:
            self._maybe_const(node, out)
        return out

    @staticmethod
    def _maybe_const(node: ast.AST, scope: Dict[str, Any]) -> None:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            v = node.value
            if isinstance(v, ast.Constant) and isinstance(v.value, (str, int)) and not isinstance(v.value, bool):
                scope[node.targets[0].id] = v.value

    def canon(self, path: Optional[str]) -> Optional[str]:
        if not path:
            return None
        root, _, rest = path.partition(".")
        suffix = "()" if root.endswith("()") else ""
        name = root[:-2] if suffix else root
        base = self.aliases.get(name)
        if base is None:
            return None
        return base + suffix + ("." + rest if rest else "")

    # ---------- evaluation ----------
    def ev(self, node: ast.AST) -> Tuple[Any, bool, Optional[str]]:
        if isinstance(node, ast.Constant):
            v = node.value
            return ("<bytes>" if isinstance(v, bytes) else v), False, None
        if isinstance(node, ast.Name):
            for sc in reversed(self.scopes):
                if node.id in sc:
                    return sc[node.id], True, None
            return None, False, "dynamic_param"
        if isinstance(node, ast.Attribute):
            return node.attr, False, None
        if isinstance(node, ast.Call):
            return (dotted(node.func) or "").split(".")[-1].replace("()", ""), False, None
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            vals, via = [], False
            for e in node.elts:
                v, vc, r = self.ev(e)
                if v is None:
                    return None, False, r or "dynamic_param"
                vals.append(v)
                via = via or vc
            return vals, via, None
        try:
            src = ast.unparse(node)
        except Exception:  # pragma: no cover
            src = ""
        return None, False, ("external_config" if _EXTERNAL.search(src) else "dynamic_param")

    @staticmethod
    def _strip(val: Any, strip: tuple) -> Any:
        if isinstance(val, str):
            for p in strip:
                if val.upper().startswith(p.upper()):
                    val = val[len(p):]
                if val.upper().endswith(p.upper()) and p.startswith("_"):
                    val = val[:-len(p)]
        return val

    # ---------- traversal ----------
    def visit_FunctionDef(self, node):  # noqa: N802
        self.scopes.append({})
        self.generic_visit(node)
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # noqa: N815

    def visit_Assign(self, node):  # noqa: N802
        self._maybe_const(node, self.scopes[-1])
        self.generic_visit(node)

    def visit_Call(self, node):  # noqa: N802
        canon = self.canon(dotted(node.func))
        if canon:
            for rule in RULES:
                if rule.kind != "call":
                    continue
                m = rule.pat.match(canon)
                if m:
                    self._emit(rule, m, node, canon)
                    break
        self.generic_visit(node)

    def visit_Attribute(self, node):  # noqa: N802
        if id(node) not in self.consumed:
            canon = self.canon(dotted(node))
            if canon:
                for rule in RULES:
                    if rule.kind == "attr":
                        m = rule.pat.match(canon)
                        if m:
                            self._emit(rule, m, node, canon)
                            break
        self.generic_visit(node)

    # ---------- emission ----------
    def _emit(self, rule: Rule, m: "re.Match[str]", node: ast.AST, canon: str) -> None:
        groups = {k: v for k, v in m.groupdict().items() if v}
        algo = rule.algo or groups.pop("algo", None)
        evals: Dict[str, Tuple[Any, bool, Optional[str]]] = {}
        if isinstance(node, ast.Call):
            for i, a in enumerate(node.args):
                if i < len(rule.args):
                    evals[rule.args[i]] = self.ev(a)
                    if isinstance(a, ast.Attribute):
                        self.consumed.add(id(a))
            for kw in node.keywords:
                if kw.arg:
                    evals[kw.arg] = self.ev(kw.value)
                    if isinstance(kw.value, ast.Attribute):
                        self.consumed.add(id(kw.value))
        params: Dict[str, Any] = {}
        via = False
        for k, (v, vc, _r) in evals.items():
            if k == rule.algo_arg or k in ("digestmod",):
                continue
            if v is not None:
                params[k] = v
            via = via or vc
        for k, v in groups.items():
            if k == "fn":
                continue
            params[k] = v
        if "digestmod" in evals and evals["digestmod"][0] is not None:
            params["digest"] = evals["digestmod"][0]
        for kname in ("mode", "padding"):
            if isinstance(params.get(kname), str):
                params[kname] = re.sub(r"^MODE_", "", params[kname])
        op = rule.op
        if "fn" in groups:
            op = _FN_OP.get(groups["fn"], op)
            params["fn"] = groups["fn"]
        extra: tuple = ()
        resolution = {"status": "resolved", "reason": None, "via_constant": via}

        algo_values: List[Optional[str]] = []
        reason: Optional[str] = None
        if rule.special == "cipher":
            alg_node = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "algorithm"), None)
            mode_node = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
            alg_name = None
            if isinstance(alg_node, ast.Call):
                cpath = self.canon(dotted(alg_node.func)) or ""
                if cpath.startswith(P + ".ciphers.algorithms."):
                    alg_name = cpath.rsplit(".", 1)[-1]
            mode_name = self.ev(mode_node)[0] if mode_node is not None else None
            if isinstance(alg_name, str):
                algo_values = [alg_name]
                ks = re.search(r"(128|192|256)", alg_name)
                if ks:
                    params["key_size"] = int(ks.group(1))
            else:
                reason = "dynamic_param"
            if mode_name:
                params["mode"] = str(mode_name)
        elif rule.special == "tls":
            ver = evals.get("protocol", evals.get("method", (None, False, None)))[0]
            ver = ver or groups.get("proto") or groups.get("ver")
            ver = self._strip(ver, rule.strip)
            algo_values = [ver if isinstance(ver, str) else "TLS"]
            if isinstance(ver, str):
                params["version"] = ver
        elif rule.algo_arg:
            val, vc, r = evals.get(rule.algo_arg, (None, False, "missing_arg"))
            if val is None and rule.default_algo:
                algo_values = [rule.default_algo]
                params["algorithm_is_default"] = True
            elif val is None:
                reason = r or "dynamic_param"
            else:
                vals = val if isinstance(val, list) else [val]
                algo_values = [str(self._strip(x, rule.strip)) for x in vals]
                resolution["via_constant"] = resolution["via_constant"] or vc
        else:
            algo_values = [algo]

        if reason is not None or not algo_values:
            cls = Classified(algo or "UNKNOWN", "UNRESOLVED", None, (), reason or "dynamic_param")
            resolution = {"status": "unresolved", "reason": cls.reason, "via_constant": via}
            self._push(rule, node, canon, op, cls, params, resolution, extra, None)
            return
        for a in algo_values:
            cls = classify_jwt(a) if rule.special == "jwt" else classify(a)
            ex = extra
            if str(params.get("mode", "")).upper() == "ECB":
                ex += ("ECB_MODE",)
            res = dict(resolution)
            if cls.l3_hint == "UNRESOLVED":
                res = {"status": "unresolved", "reason": cls.reason, "via_constant": resolution["via_constant"]}
            self._push(rule, node, canon, op, cls, dict(params), res, ex, a)

    def _push(self, rule, node, canon, op, cls, params, resolution, extra, raw) -> None:
        self.records.append(make_record(
            repo=self.repo, file=self.relpath, language="python",
            line=getattr(node, "lineno", 1), end_line=getattr(node, "end_lineno", getattr(node, "lineno", 1)),
            library=rule.lib, api=canon, rule_id=rule.id, operation=op, cls=cls, params=params,
            resolution=resolution, flags=self.flags, lines=self.lines, ctx_lines=self.ctx,
            extra_classic=extra, algorithm_raw=raw, col=getattr(node, "col_offset", 0),
        ))


def extract_python(source: str, repo: str, relpath: str, flags: Dict[str, bool], ctx_lines: int = 10) -> List[Dict[str, Any]]:
    ex = PyExtractor(source, repo, relpath, flags, ctx_lines)
    ex.visit(ex.tree)
    return ex.records
