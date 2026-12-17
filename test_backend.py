import tempfile, os
from crypto.classical import *
from crypto.modern import *
from crypto.hashing import *
from core.storage import Storage

msg = "Hello, World! Meet me at 5pm."
assert caesar_decrypt(caesar_encrypt(msg, 3), 3) == msg
assert vigenere_decrypt(vigenere_encrypt(msg, "KEY"), "KEY") == msg
assert vigenere_encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"
assert hill_encrypt("HELP", "DDCF") == "HIAT", hill_encrypt("HELP", "DDCF")
assert hill_decrypt(hill_encrypt("MEETME", "DDCF"), "DDCF") == "MEETME"
assert aes_decrypt(aes_encrypt(msg, "pw123"), "pw123") == msg
try: aes_decrypt(aes_encrypt(msg, "pw123"), "bad"); assert False
except ValueError: pass
priv, pub = generate_rsa_keypair()
assert rsa_decrypt(rsa_encrypt(msg, pub), priv) == msg
h = sha256_hex(msg); assert verify_integrity(msg, h) and not verify_integrity(msg + "!", h)
db = Storage(os.path.join(tempfile.mkdtemp(), "t.db"))
db.save_key("k1", "RSA", pub, priv); db.log("Encrypt AES", "ok")
assert db.get_key("k1")["public_key"] == pub and len(db.get_history()) == 2
print("ALL OK")
