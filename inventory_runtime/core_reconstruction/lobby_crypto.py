"""Per-packet AES-CBC with the observed random-fill/footer padding.

Not PKCS#7: a five-byte footer precedes one padding-length byte, and each
packet starts with the fixed protocol IV rather than a chained cipher state.
"""
import os
from Crypto.Cipher import AES

IV = bytes(range(16))
FOOTER = b"tsf4g"


class LobbyCipher:
    def __init__(self, key):
        if not isinstance(key, bytes) or len(key) != 16:
            raise ValueError("Expected 16-byte negotiated key")
        self.key = key

    def encrypt(self, data):
        padding = 16 - len(data) % 16
        if padding < 6:
            padding += 16
        raw = data + os.urandom(padding - 6) + FOOTER + bytes([padding])
        return AES.new(self.key, AES.MODE_CBC, iv=IV).encrypt(raw)

    def decrypt(self, ciphertext):
        if not ciphertext or len(ciphertext) % 16:
            raise ValueError("Invalid encrypted block length")
        raw = AES.new(self.key, AES.MODE_CBC, iv=IV).decrypt(ciphertext)
        padding = raw[-1]
        if raw[-6:-1] != FOOTER or not 6 <= padding <= 21 or padding > len(raw):
            raise ValueError("Invalid lobby cipher padding/footer")
        return raw[:-padding]
