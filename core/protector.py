"""Adaptive protection: pick the encryption strategy from the message's risk level
and wrap the result in a Secure Envelope (JSON) with a SHA-256 integrity hash."""
import json
from datetime import datetime

from core.risk import HIGH, LOW, MEDIUM, PLANS, analyze
from crypto.hashing import sha256_hex, verify_integrity
from crypto.modern import aes_decrypt, aes_encrypt, hybrid_decrypt, hybrid_encrypt


class IntegrityError(ValueError):
    """The envelope was modified after it was created."""


def _canon(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def protect(text, password=None, public_pem=None, analysis=None):
    if not text.strip():
        raise ValueError("Please enter a message first.")
    analysis = analysis or analyze(text)
    level = analysis["level"]
    need_password = level in (LOW, HIGH)
    need_key = level in (MEDIUM, HIGH)

    if need_password and not password:
        raise ValueError(f"This message is {level} risk: enter a password to protect it.")
    if need_key and not public_pem:
        raise ValueError(f"This message is {level} risk: select the recipient's RSA key.")

    if level == LOW:
        payload = {"ciphertext": aes_encrypt(text, password)}
    elif level == MEDIUM:
        payload = hybrid_encrypt(text, public_pem)
    else:
        payload = hybrid_encrypt(aes_encrypt(text, password), public_pem)

    return {
        "app": "SecureAI",
        "version": 1,
        "created": datetime.now().isoformat(timespec="seconds"),
        "risk": {"score": analysis["score"], "level": level},
        "scheme": PLANS[level]["scheme"],
        "payload": payload,
        "sha256": sha256_hex(_canon(payload)),
    }


def open_envelope(envelope, password=None, private_pem=None):
    if isinstance(envelope, str):
        try:
            envelope = json.loads(envelope)
        except json.JSONDecodeError:
            raise ValueError("This is not a valid SecureAI envelope.")
    try:
        payload, expected = envelope["payload"], envelope["sha256"]
        level, score = envelope["risk"]["level"], envelope["risk"]["score"]
    except (KeyError, TypeError):
        raise ValueError("This is not a valid SecureAI envelope.")

    # 1) integrity first: detect tampering before touching any key
    if not verify_integrity(_canon(payload), expected):
        raise IntegrityError("Integrity check failed: the envelope was modified.")

    # 2) decrypt according to the level stored in the envelope
    if level in (LOW, HIGH) and not password:
        raise ValueError("This envelope needs the password.")
    if level in (MEDIUM, HIGH) and not private_pem:
        raise ValueError("This envelope needs your private RSA key (select it).")

    try:
        if level == LOW:
            text = aes_decrypt(payload["ciphertext"], password)
        elif level == MEDIUM:
            text = hybrid_decrypt(payload, private_pem)
        else:
            text = aes_decrypt(hybrid_decrypt(payload, private_pem), password)
    except KeyError:
        raise ValueError("This is not a valid SecureAI envelope.")

    return {"text": text, "risk": {"score": score, "level": level}, "created": envelope.get("created", "")}
