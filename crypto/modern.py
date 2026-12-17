"""Modern ciphers: AES-256-GCM (password based) and RSA-2048 (OAEP)."""
import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


# --------------------------------------------------------------------- AES
def _derive_key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode("utf-8"))


def aes_encrypt(text, password):
    if not password:
        raise ValueError("AES password cannot be empty.")
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_derive_key(password, salt)).encrypt(nonce, text.encode("utf-8"), None)
    return base64.b64encode(salt + nonce + ct).decode()


def aes_decrypt(token, password):
    try:
        raw = base64.b64decode(token)
        salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
        return AESGCM(_derive_key(password, salt)).decrypt(nonce, ct, None).decode("utf-8")
    except Exception:
        raise ValueError("Decryption failed: wrong password or corrupted/tampered data.")


# --------------------------------------------------------------------- RSA
def generate_rsa_keypair():
    """Returns (private_pem, public_pem) as strings."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def rsa_encrypt(text, public_pem):
    data = text.encode("utf-8")
    if len(data) > 190:  # 2048-bit key, OAEP-SHA256
        raise ValueError("RSA can only encrypt up to 190 bytes. Use AES for longer messages.")
    public = serialization.load_pem_public_key(public_pem.encode())
    return base64.b64encode(public.encrypt(data, _OAEP)).decode()


def rsa_decrypt(token, private_pem):
    try:
        private = serialization.load_pem_private_key(private_pem.encode(), password=None)
        return private.decrypt(base64.b64decode(token), _OAEP).decode("utf-8")
    except Exception:
        raise ValueError("Decryption failed: wrong private key or corrupted data.")


# ------------------------------------------------- hybrid (RSA + AES-GCM)
def hybrid_encrypt(text, public_pem):
    """Random AES-256 session key encrypts the message; RSA wraps the session key."""
    session_key, nonce = os.urandom(32), os.urandom(12)
    ct = AESGCM(session_key).encrypt(nonce, text.encode("utf-8"), None)
    public = serialization.load_pem_public_key(public_pem.encode())
    wrapped = public.encrypt(session_key, _OAEP)
    return {
        "wrapped_key": base64.b64encode(wrapped).decode(),
        "ciphertext": base64.b64encode(nonce + ct).decode(),
    }


def hybrid_decrypt(payload, private_pem):
    try:
        private = serialization.load_pem_private_key(private_pem.encode(), password=None)
        session_key = private.decrypt(base64.b64decode(payload["wrapped_key"]), _OAEP)
        raw = base64.b64decode(payload["ciphertext"])
        return AESGCM(session_key).decrypt(raw[:12], raw[12:], None).decode("utf-8")
    except Exception:
        raise ValueError("Decryption failed: wrong private key or corrupted data.")
