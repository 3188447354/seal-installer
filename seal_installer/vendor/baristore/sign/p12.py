"""PKCS#12 (RFC 7292) for the certificate AltStore-family apps sign with:
SideStore and AltStore read `ALTCertificate.p12` from their bundle (with
`ALTCertificateID` in Info.plist naming the certificate) and open it with
the certificate's portal machine identifier as the password; without it they
ask Apple for a new certificate or to revoke one. The key bag uses PBES2
(PBKDF2-HMAC-SHA256, AES-256-CBC), the MAC HMAC-SHA256, as current OpenSSL
and Apple's Security framework write them (LiveContainer's OpenSSL 3 opens
it; the `cryptography` a-Shell ships would write 3DES/RC2, which it does
not). `open_p12` reads such a file back (Options › Apple ID › Certificates ›
Import, an enterprise certificate), and the older encryption too: SHA-1
key derivation with Triple DES or RC2 (RFC 7292 appendix C), as Keychain
Access, OpenSSL 1.x and certificate sellers write it (1.3.3 read only
PBES2: a user's Kravasign .p12 did not open)."""

import hashlib
import hmac
import os

from .. import crypto, der

ITERATIONS = 2048
DATA = "1.2.840.113549.1.7.1"
ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
KEY_BAG = "1.2.840.113549.1.12.10.1.1"
SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
CERT_BAG = "1.2.840.113549.1.12.10.1.3"
# pkcs-12PbeIds: (cipher, key length). The RC4 ones (.1, .2) are not used for keys and certificates.
LEGACY = {"1.2.840.113549.1.12.1.3": ("3des", 24), "1.2.840.113549.1.12.1.4": ("3des", 16),
          "1.2.840.113549.1.12.1.5": ("rc2", 16), "1.2.840.113549.1.12.1.6": ("rc2", 5)}
# The MAC's digest.
DIGESTS = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.4": "sha224", "2.16.840.1.101.3.4.2.1": "sha256",
           "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
OLD_ENCRYPTION = "This .p12 uses an encryption Seal cannot open. Export it again with another tool."
NOT_P12 = "That is not a .p12 file Seal can read."
WRONG_PASSWORD = "Wrong password for the .p12."


class P12Error(Exception):
    pass


def _bmp(s):
    return s.encode("utf-16-be")


def _secrets(password):
    """The password as PKCS#12's key derivation takes it: BMPString with two
    zero bytes. An empty one may have been written as nothing at all, as
    OpenSSL does for no password: both are tried."""
    return [_bmp(password) + b"\0\0"] + ([b""] if password == "" else [])


def pkcs12_kdf(secret, salt, id, iterations, n, hash_name="sha256"):
    """RFC 7292 appendix B.2 key derivation; `secret` from `_secrets`."""
    v = hashlib.new(hash_name).block_size

    def fill(src):
        if not src:
            return b""
        size = v * ((len(src) + v - 1) // v)
        return (src * (size // len(src) + 1))[:size]

    i = bytearray(fill(salt) + fill(secret))
    out = b""
    while len(out) < n:
        a = hashlib.new(hash_name, bytes((id,)) * v + bytes(i)).digest()
        for _ in range(1, iterations):
            a = hashlib.new(hash_name, a).digest()
        b = int.from_bytes((a * (v // len(a) + 1))[:v], "big")
        for at in range(0, len(i), v):
            block = (int.from_bytes(i[at:at + v], "big") + b + 1) % (1 << (8 * v))
            i[at:at + v] = block.to_bytes(v, "big")
        out += a[:n - len(out)]
    return out


# RC2 (RFC 2268), decryption only: no library a-Shell has offers it.
_PITABLE = bytes.fromhex(
    "d978f9c419ddb5ed28e9fd794aa0d89d" "c67e37832b76538e624c6488448bfba2" "179a59f587b34f1361456d8d09817d32"
    "bd8f40eb86b77b0bf09521225c6b4e82" "54d66593ce60b21c7356c014a78cf1dc" "1275ca1f3bbee4d1423dd430a33cb626"
    "6fbf0eda4669075727f21d9bbc944303" "f811c7f690ef3ee706c3d52fc8661ed7" "08e8eade8052eef784aa72ac354d6a2a"
    "961ad2715a1549744b9fd05e0418a4ec" "c2e0416e0f51cbcc2491af50a1f47039" "997c3a8523b8b47afc02365b25559731"
    "2d5dfa98e38a92ae05df2910676cbac9" "d300e6cfe19ea82c6316013f58e289a9" "0d38341bab33ffb0bb480c5fb9b1cd2e"
    "c5f3db47e5a59c770aa62068fe7fc1ad")


def _rc2_key(key, bits):
    """The 64 words of RC2's expanded key, `bits` its effective key length."""
    t, t8 = len(key), (bits + 7) // 8
    lk = bytearray(128)
    lk[:t] = key
    for i in range(t, 128):
        lk[i] = _PITABLE[(lk[i - 1] + lk[i - t]) & 255]
    lk[128 - t8] = _PITABLE[lk[128 - t8] & (255 % (1 << (8 + bits - 8 * t8)))]
    for i in range(127 - t8, -1, -1):
        lk[i] = _PITABLE[lk[i + 1] ^ lk[i + t8]]
    return [lk[2 * i] | lk[2 * i + 1] << 8 for i in range(64)]


def rc2_decrypt_block(k, block):
    r = [block[2 * i] | block[2 * i + 1] << 8 for i in range(4)]
    j = 63
    for rounds in (5, -1, 6, -1, 5):
        if rounds < 0:      # one mashing round, reversed
            for i in (3, 2, 1, 0):
                r[i] = (r[i] - k[r[i - 1] & 63]) & 0xFFFF
            continue
        for _ in range(rounds):     # mixing rounds, reversed
            for i, s in ((3, 5), (2, 3), (1, 2), (0, 1)):
                x = ((r[i] >> s) | (r[i] << (16 - s))) & 0xFFFF
                r[i] = (x - k[j] - (r[i - 1] & r[i - 2]) - (~r[i - 1] & r[i - 3])) & 0xFFFF
                j -= 1
    return b"".join(w.to_bytes(2, "little") for w in r)


def rc2_cbc_decrypt(key, bits, iv, data):
    k, out, prev = _rc2_key(key, bits), bytearray(), iv
    for at in range(0, len(data), 8):
        block = data[at:at + 8]
        out += bytes(a ^ b for a, b in zip(rc2_decrypt_block(k, block), prev))
        prev = block
    return bytes(out)


def _content_info_data(content):
    return der.seq(der.oid(DATA), der.ctx(0, der.octets(content)))


def _attributes(local_key_id, name):
    return der.set_of(der.seq(der.oid("1.2.840.113549.1.9.20"), der.set_of(der.tlv(0x1E, _bmp(name)))),
                      der.seq(der.oid("1.2.840.113549.1.9.21"), der.set_of(der.octets(local_key_id))))


def pkcs12(cert, key, password, name):
    """The certificate (DER) and its key as a .p12 protected by `password`."""
    attrs = _attributes(hashlib.sha1(cert).digest(), name)
    cert_bag = der.seq(der.oid(CERT_BAG),
                       der.ctx(0, der.seq(der.oid("1.2.840.113549.1.9.22.1"), der.ctx(0, der.octets(cert)))), attrs)
    salt, iv = os.urandom(16), os.urandom(16)
    aes_key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS, 32)
    sealed = crypto.aes_cbc(aes_key, iv, crypto.pkcs7_pad(crypto.rsa_to_der(key)), True)
    pbes2 = der.seq(der.oid("1.2.840.113549.1.5.13"), der.seq(
        der.seq(der.oid("1.2.840.113549.1.5.12"),
                der.seq(der.octets(salt), der.integer(ITERATIONS), der.seq(der.oid("1.2.840.113549.2.9"), der.null()))),
        der.seq(der.oid("2.16.840.1.101.3.4.1.42"), der.octets(iv))))
    key_bag = der.seq(der.oid(SHROUDED_KEY_BAG), der.ctx(0, der.seq(pbes2, der.octets(sealed))), attrs)
    auth_safe = der.seq(_content_info_data(der.seq(cert_bag)), _content_info_data(der.seq(key_bag)))
    mac_salt = os.urandom(16)
    mac_key = pkcs12_kdf(_secrets(password)[0], mac_salt, 3, ITERATIONS, 32)
    digest = hmac.new(mac_key, auth_safe, hashlib.sha256).digest()
    mac_data = der.seq(der.seq(der.seq(der.oid("2.16.840.1.101.3.4.2.1"), der.null()), der.octets(digest)),
                       der.octets(mac_salt), der.integer(ITERATIONS))
    return der.seq(der.integer(3), _content_info_data(auth_safe), mac_data)


def _is(t, dotted):
    return t.raw == der.oid(dotted)


def _parts(t):
    """The parts of a SEQUENCE (or of an explicit [n] wrapper)."""
    if t.tag & 0x20 == 0:
        raise P12Error(NOT_P12)
    return der.children(t.content)


def _first(content):
    return der.read(content)[0]


PRFS = {"1.2.840.113549.2.7": "sha1", "1.2.840.113549.2.8": "sha224", "1.2.840.113549.2.9": "sha256",
        "1.2.840.113549.2.10": "sha384", "1.2.840.113549.2.11": "sha512"}
# PBES2's ciphers: (cipher, key length, IV length).
CIPHERS = {"2.16.840.1.101.3.4.1.2": ("aes", 16, 16), "2.16.840.1.101.3.4.1.22": ("aes", 24, 16),
           "2.16.840.1.101.3.4.1.42": ("aes", 32, 16), "1.2.840.113549.3.7": ("3des", 24, 8)}


def _oid_in(t, table):
    return next((v for dotted, v in table.items() if _is(t, dotted)), None)


def _iterations(t):
    if t.tag != 0x02 or len(t.content) > 4:
        raise P12Error(OLD_ENCRYPTION)
    n = int.from_bytes(t.content, "big")
    if not 0 < n <= 1 << 24:
        raise P12Error(OLD_ENCRYPTION)
    return n


def _unseal(cipher, key, iv, data):
    """Decrypted and unpadded; WRONG_PASSWORD when the padding says so."""
    block = 16 if cipher == "aes" else 8
    if not data or len(data) % block:
        raise P12Error(OLD_ENCRYPTION)
    if cipher == "aes":
        plain = crypto.aes_cbc(key, iv, data, False)
    elif cipher == "3des":
        plain = crypto.des3_cbc_decrypt(key, iv, data)
    else:
        plain = rc2_cbc_decrypt(key, len(key) * 8, iv, data)
    try:
        return crypto.pkcs7_unpad(plain, block)
    except ValueError:
        raise P12Error(WRONG_PASSWORD)


def _decrypt(alg, data, password, secrets):
    """PBES2 (PBKDF2 with HMAC-SHA1/224/256/384/512; AES-128/192/256-CBC or
    Triple DES) or PKCS#12's own (SHA-1, Triple DES or RC2)."""
    alg = _parts(alg)
    legacy = _oid_in(alg[0], LEGACY) if alg else None
    if legacy:
        params = _parts(alg[1]) if len(alg) > 1 else []
        if len(params) < 2 or params[0].tag != 0x04:
            raise P12Error(OLD_ENCRYPTION)
        salt, iterations = params[0].content, _iterations(params[1])
        cipher, size = legacy
        for secret in secrets:
            key = pkcs12_kdf(secret, salt, 1, iterations, size, "sha1")
            iv = pkcs12_kdf(secret, salt, 2, iterations, 8, "sha1")
            try:
                return _unseal(cipher, key, iv, data)
            except P12Error as e:
                if str(e) != WRONG_PASSWORD or secret is secrets[-1]:
                    raise
    if len(alg) < 2 or not _is(alg[0], "1.2.840.113549.1.5.13"):
        raise P12Error(OLD_ENCRYPTION)
    scheme = _parts(alg[1])
    if len(scheme) < 2:
        raise P12Error(OLD_ENCRYPTION)
    kdf, enc = _parts(scheme[0]), _parts(scheme[1])
    if len(kdf) < 2 or not _is(kdf[0], "1.2.840.113549.1.5.12") or len(enc) < 2:
        raise P12Error(OLD_ENCRYPTION)
    params = _parts(kdf[1])
    if len(params) < 2 or params[0].tag != 0x04:
        raise P12Error(OLD_ENCRYPTION)
    salt, iterations = params[0].content, _iterations(params[1])
    prf = next((t for t in params if t.tag == 0x30), None)
    hash_name = _oid_in(_parts(prf)[0], PRFS) if prf is not None and _parts(prf) else "sha1"
    cipher = _oid_in(enc[0], CIPHERS)
    if hash_name is None or cipher is None or enc[1].tag != 0x04 or len(enc[1].content) != cipher[2]:
        raise P12Error(OLD_ENCRYPTION)
    key = hashlib.pbkdf2_hmac(hash_name, password.encode(), salt, iterations, cipher[1])
    return _unseal(cipher[0], key, enc[1].content, data)


def _mac_secrets(pfx, auth_safe, password):
    """The password's forms (`_secrets`) the file's MAC takes; WRONG_PASSWORD
    when it takes none. A file without a MAC, or with one Seal does not
    know, keeps them all."""
    secrets = _secrets(password)
    if len(pfx) < 3 or pfx[2].tag != 0x30:
        return secrets
    mac = _parts(pfx[2])
    info = _parts(mac[0]) if mac and mac[0].tag == 0x30 else []
    alg = _parts(info[0]) if info and info[0].tag == 0x30 else []
    hash_name = _oid_in(alg[0], DIGESTS) if alg else None
    if hash_name is None or len(info) < 2 or len(mac) < 2 or mac[1].tag != 0x04:
        return secrets
    iterations = _iterations(mac[2]) if len(mac) > 2 else 1
    digest = info[1].content
    good = [s for s in secrets if hmac.compare_digest(digest, hmac.new(
        pkcs12_kdf(s, mac[1].content, 3, iterations, len(digest), hash_name), auth_safe, hash_name).digest())]
    if not good:
        raise P12Error(WRONG_PASSWORD)
    return good


def _data_content(info):
    """The content of a ContentInfo of type data: [0] { OCTET STRING }."""
    if len(info) >= 2 and _is(info[0], DATA) and info[1].tag == 0xA0:
        octets = _first(info[1].content)
        if octets.tag == 0x04:
            return octets.content
    raise P12Error(NOT_P12)


def open_p12(p12, password):
    """(certificate DER, RSA key) a .p12 holds."""
    try:
        return _open(p12, password)
    except ValueError as e:
        raise P12Error(NOT_P12) from e


def _open(p12, password):
    pfx = _parts(_first(p12))
    if len(pfx) < 2:
        raise P12Error(NOT_P12)
    auth_safe = _data_content(_parts(pfx[1]))
    secrets = _mac_secrets(pfx, auth_safe, password)
    certs, keys = [], []
    for info in _parts(_first(auth_safe)):
        info = _parts(info)
        if info and _is(info[0], ENCRYPTED_DATA):
            # [0] { EncryptedData { version, { type, algorithm, [0] IMPLICIT content } } }
            if len(info) < 2:
                raise P12Error(OLD_ENCRYPTION)
            encrypted = _parts(_first(info[1].content))
            if len(encrypted) < 2:
                raise P12Error(OLD_ENCRYPTION)
            content = _parts(encrypted[1])
            if len(content) < 3 or content[2].tag != 0x80:
                raise P12Error(OLD_ENCRYPTION)
            bags = _decrypt(content[1], content[2].content, password, secrets)
        else:
            bags = _data_content(info)
        for bag in _parts(_first(bags)):
            bag = _parts(bag)
            if len(bag) < 2:
                continue
            kind, value = bag[0], _first(bag[1].content)
            if _is(kind, CERT_BAG):
                cert = _parts(value)
                if len(cert) > 1:
                    certs.append(_first(cert[1].content).content)
            elif _is(kind, KEY_BAG):
                keys.append(value.raw)
            elif _is(kind, SHROUDED_KEY_BAG):
                shrouded = _parts(value)
                if len(shrouded) < 2:
                    raise P12Error(NOT_P12)
                keys.append(_decrypt(shrouded[0], shrouded[1].content, password, secrets))
    if not keys:
        raise P12Error("The .p12 holds no private key.")
    try:
        key = crypto.rsa_from_der(keys[0])
        public = crypto.rsa_public_pkcs1(key)
    except Exception:
        raise P12Error("Wrong password, or not an RSA key.")
    for c in certs:
        try:
            if public in der.cert_info(c).spki:
                return c, key
        except ValueError:
            pass
    raise P12Error("The .p12 holds no certificate for its key.")
