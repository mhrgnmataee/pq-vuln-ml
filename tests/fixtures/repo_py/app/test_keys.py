import hashlib

def test_hash():
    assert hashlib.sha256(b"a").hexdigest()
