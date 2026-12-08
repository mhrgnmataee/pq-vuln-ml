import hashlib
import hmac
import ssl
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, ed25519, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, DES

KEY_BITS = 1024
ALGO = "sha1"


def gen():
    k = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    e = ec.generate_private_key(ec.SECP256R1())
    ed = ed25519.Ed25519PrivateKey.generate()
    x = x25519.X25519PrivateKey.generate()
    pad = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return k, e, ed, x, pad


def sym(key, iv):
    return Cipher(algorithms.AES(key), modes.ECB())


def legacy(iv):
    r = RSA.generate(2048)
    a = AES.new(b"k" * 16, AES.MODE_ECB)
    d = DES.new(b"8bytes!!", DES.MODE_CBC, iv)
    return r, a, d


def digests(data, name):
    h1 = hashlib.md5(data)
    h2 = hashlib.new(ALGO)
    h3 = hashlib.new(name)
    m = hmac.new(b"k", data, hashlib.sha256)
    return h1, h2, h3, m


def tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    ctx2 = ssl.create_default_context()
    return ctx, ctx2


def tokens(t):
    a = jwt.encode({"a": 1}, "k", algorithm="RS256")
    b = jwt.decode(t, "k", algorithms=["HS256", "ES256"])
    c = jwt.encode({"a": 1}, "k")
    return a, b, c


def unrelated(obj):
    obj.sign(b"x")
    obj.generate_private_key(key_size=1024)
