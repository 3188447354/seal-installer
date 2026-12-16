"""The cryptography Seal uses, on the `cryptography` package a-Shell's
Python ships (3.4.8, built without Rust: only what that version has is
used, and `backend` is always given, as versions before 3.1 need)."""

import hashlib
import hmac

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

BACKEND = default_backend()


def hkdf(hash_name, ikm, salt, info, length=32):
    prk = hmac.new(salt, ikm, hash_name).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hash_name).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf_sha512(ikm, salt, info, length=32):
    return hkdf("sha512", ikm, salt, info, length)


def aes_cbc(key, iv, data, encrypt):
    """AES-CBC without padding (`data` a whole number of blocks)."""
    c = Cipher(algorithms.AES(key), modes.CBC(iv), backend=BACKEND)
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data) + op.finalize()


def des3_cbc_decrypt(key, iv, data):
    """Triple DES (a 24- or 16-byte key) in CBC, without padding: what older
    .p12 files lock their key with. In newer `cryptography` it lives in its
    `decrepit` module; a 16-byte key is given as the 24 bytes it stands for."""
    if len(key) == 16:
        key += key[:8]
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:
        TripleDES = algorithms.TripleDES
    d = Cipher(TripleDES(key), modes.CBC(iv), backend=BACKEND).decryptor()
    return d.update(data) + d.finalize()


def pkcs7_pad(data, block=16):
    n = block - len(data) % block
    return data + bytes((n,)) * n


def pkcs7_unpad(data, block=16):
    n = data[-1] if data else 0
    if not 1 <= n <= block or data[-n:] != bytes((n,)) * n:
        raise ValueError("bad padding")
    return data[:-n]


def aes_gcm_open(key, nonce, sealed, aad=b""):
    """`sealed` is ciphertext + 16-byte tag. Raises ValueError."""
    try:
        return AESGCM(key).decrypt(nonce, sealed, aad)
    except Exception as e:
        raise ValueError("authentication failed") from e


def chacha_seal(key, nonce, plain, aad=b""):
    return ChaCha20Poly1305(key).encrypt(nonce, plain, aad)


def chacha_open(key, nonce, sealed, aad=b""):
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, sealed, aad)
    except Exception as e:
        raise ValueError("authentication failed") from e


def ed25519_public(seed):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed25519_sign(seed, message):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def x25519_pair():
    """(private key object, its 32-byte public key)."""
    k = x25519.X25519PrivateKey.generate()
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_shared(private, peer_public):
    return private.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public))


def rsa_generate(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits, backend=BACKEND)


def rsa_from_der(der):
    """A PKCS#8 or PKCS#1 DER private key."""
    return serialization.load_der_private_key(der, password=None, backend=BACKEND)


def rsa_to_der(key):
    """PKCS#8 DER (how Seal keeps signing-key.der)."""
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def rsa_public_pkcs1(key):
    """RSAPublicKey DER (what a certificate's SubjectPublicKeyInfo wraps)."""
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)


def rsa_sign_sha256(key, data):
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def sha256(data):
    return hashlib.sha256(data).digest()
