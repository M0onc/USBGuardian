import hashlib
import secrets

ITERS = 120_000


def make_record(password):
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("root 口令至少 8 位")
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), ITERS).hex()
    return {"adminUser": "root", "adminSalt": salt, "adminHash": hashed, "adminIters": ITERS}


def verify_password(password, record):
    if not record or not password:
        return False
    salt = str(record.get("adminSalt") or "")
    hashed = str(record.get("adminHash") or "")
    iters = int(record.get("adminIters") or ITERS)
    if not salt or not hashed or iters < 10_000 or iters > 2_000_000:
        return False
    got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iters).hex()
    if len(got) != len(hashed):
        return False
    return secrets.compare_digest(got, hashed)
