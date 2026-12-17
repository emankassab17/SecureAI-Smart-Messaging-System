"""Classical ciphers: Caesar, Vigenere, Hill (2x2)."""
from math import gcd

A = ord("A")


# ------------------------------------------------------------------ Caesar
def _shift_char(ch, shift):
    if ch.isascii() and ch.isalpha():
        base = ord("A") if ch.isupper() else ord("a")
        return chr((ord(ch) - base + shift) % 26 + base)
    return ch


def caesar_encrypt(text, shift):
    return "".join(_shift_char(c, int(shift)) for c in text)


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -int(shift))


# ---------------------------------------------------------------- Vigenere
def _vigenere(text, key, sign):
    key_shifts = [ord(k) - A for k in key.upper() if k.isascii() and k.isalpha()]
    if not key_shifts:
        raise ValueError("Vigenère key must contain at least one letter.")
    out, i = [], 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            out.append(_shift_char(ch, sign * key_shifts[i % len(key_shifts)]))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_encrypt(text, key):
    return _vigenere(text, key, +1)


def vigenere_decrypt(text, key):
    return _vigenere(text, key, -1)


# -------------------------------------------------------------------- Hill
def _hill_key(key):
    """Key = 4 letters, e.g. 'GYBN' -> [[6, 24], [1, 13]]."""
    nums = [ord(c) - A for c in key.upper() if c.isascii() and c.isalpha()]
    if len(nums) != 4:
        raise ValueError("Hill key must be exactly 4 letters (2x2 matrix).")
    a, b, c, d = nums
    det = (a * d - b * c) % 26
    if gcd(det, 26) != 1:
        raise ValueError("Invalid Hill key: matrix is not invertible mod 26. Try another key.")
    return a, b, c, d, det


def _hill_apply(letters, a, b, c, d):
    out = []
    for i in range(0, len(letters), 2):
        p1, p2 = letters[i], letters[i + 1]
        out.append((a * p1 + b * p2) % 26)
        out.append((c * p1 + d * p2) % 26)
    return out


def hill_encrypt(text, key):
    """Letters only; other characters are dropped, odd length padded with X."""
    a, b, c, d, _ = _hill_key(key)
    letters = [ord(ch) - A for ch in text.upper() if ch.isascii() and ch.isalpha()]
    if len(letters) % 2:
        letters.append(ord("X") - A)
    return "".join(chr(n + A) for n in _hill_apply(letters, a, b, c, d))


def hill_decrypt(text, key):
    a, b, c, d, det = _hill_key(key)
    inv = pow(det, -1, 26)
    ia, ib, ic, id_ = (d * inv) % 26, (-b * inv) % 26, (-c * inv) % 26, (a * inv) % 26
    letters = [ord(ch) - A for ch in text.upper() if ch.isascii() and ch.isalpha()]
    if len(letters) % 2:
        raise ValueError("Hill ciphertext must have an even number of letters.")
    return "".join(chr(n + A) for n in _hill_apply(letters, ia, ib, ic, id_))
