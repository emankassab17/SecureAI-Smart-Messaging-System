"""SHA-256 integrity helpers."""
import hashlib
import hmac


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_integrity(text, expected_hash):
    return hmac.compare_digest(sha256_hex(text), expected_hash.strip().lower())
