"""SRP-6a (RFC 5054 groups), both roles:
* server, for Apple pair-setup (3072-bit group, SHA-512, user "Pair-Setup");
* client, for Apple's GrandSlam sign-in (2048-bit group, SHA-256).

Conventions (as Apple's CoreUtils and the RustCrypto `srp` crate use them):
k = H(N | PAD(g)), u = H(PAD(A) | PAD(B)), K = H(S),
M1 = H(H(N) xor H(g') | H(I) | s | A | B | K), M2 = H(A | M1 | K),
numbers hashed as minimal big-endian bytes unless padded (PAD = |N| bytes).
g' is g for pair-setup (device-proven) and PAD(g) for GrandSlam (srp
0.7.0-rc.3 `compute_m1_rfc5054(g_no_pad = false)`, which isideload signs in
with; H(g) there makes Apple answer -22406 "enter the correct password")."""

import hashlib
import hmac
import os

N_2048 = int(
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73", 16)

N_3072 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)


def minimal(v):
    return v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")


def same(a, b):
    """Constant-time comparison."""
    return hmac.compare_digest(bytes(a), bytes(b))


class Group:
    def __init__(self, n, g, hash_name, pad_g_in_m1):
        self.n, self.g, self.hash_name, self.pad_g_in_m1 = n, g, hash_name, pad_g_in_m1
        self.len = (n.bit_length() + 7) // 8
        self.k = self.hn(minimal(n), self.pad(g))

    def digest(self, *parts):
        h = hashlib.new(self.hash_name)
        for p in parts:
            h.update(p)
        return h.digest()

    def hn(self, *parts):
        return int.from_bytes(self.digest(*parts), "big")

    def pad(self, v):
        return v.to_bytes(self.len, "big")

    def u(self, a, b):
        return self.hn(self.pad(a), self.pad(b))

    def m1(self, user, salt, a, b_bytes, key):
        """`b_bytes` as the peer sent it (srp 0.7 hashes B's bytes as received)."""
        g = self.pad(self.g) if self.pad_g_in_m1 else minimal(self.g)
        xor = bytes(x ^ y for x, y in zip(self.digest(minimal(self.n)), self.digest(g)))
        return self.digest(xor, self.digest(user), salt, minimal(a), b_bytes, key)

    def m2(self, a, m1, key):
        return self.digest(minimal(a), m1, key)


GRANDSLAM = Group(N_2048, 2, "sha256", True)
PAIR_SETUP = Group(N_3072, 5, "sha512", False)


def x_with_user(group, salt, user, password):
    """x = H(s | H(I ":" P)): the pair-setup convention."""
    return group.hn(salt, group.digest(user, b":", password))


def x_without_user(group, salt, password):
    """x = H(s | H(":" P)): GrandSlam leaves the user out of x."""
    return group.hn(salt, group.digest(b":", password))


class Session:
    def __init__(self, key, client_proof, server_proof, premaster=b""):
        self.key, self.client_proof, self.server_proof, self.premaster = key, client_proof, server_proof, premaster


class Server:
    def __init__(self, group, user, salt, x):
        self.group, self.user, self.salt = group, user, salt
        self.v = pow(group.g, x, group.n)
        while True:
            self.b = int.from_bytes(os.urandom(32), "big")
            self.big_b = (group.k * self.v + pow(group.g, self.b, group.n)) % group.n
            # Apple's side expects B to fill the whole group width.
            if len(minimal(self.big_b)) == group.len:
                break

    def public(self):
        return minimal(self.big_b)

    def process(self, client_public):
        g = self.group
        a = int.from_bytes(client_public, "big")
        if a % g.n == 0:
            raise ValueError("invalid SRP client public value")
        s = pow(a * pow(self.v, g.u(a, self.big_b), g.n) % g.n, self.b, g.n)
        key = g.digest(minimal(s))
        m1 = g.m1(self.user, self.salt, a, minimal(self.big_b), key)
        return Session(key, m1, g.m2(a, m1, key), minimal(s))


class Client:
    def __init__(self, group, a=None):
        self.group = group
        while True:
            self.a = a if a is not None else int.from_bytes(os.urandom(32), "big")
            self.big_a = pow(group.g, self.a, group.n)
            # A full-width A makes padded and unpadded hashing agree.
            if a is not None or len(minimal(self.big_a)) == group.len:
                break

    def public(self):
        return minimal(self.big_a)

    def process(self, user, salt, server_public, x):
        """A Session: `premaster` is S (minimal bytes; GrandSlam derives its
        session data's key from S itself), `client_proof` ours, and
        `server_proof` the one to expect."""
        g = self.group
        big_b = int.from_bytes(server_public, "big")
        if big_b % g.n == 0:
            raise ValueError("invalid SRP server public value")
        u = g.u(self.big_a, big_b)
        kv = g.k * pow(g.g, x, g.n) % g.n
        s = pow((big_b + g.n - kv) % g.n, self.a + u * x, g.n)
        premaster = minimal(s)
        key = g.digest(premaster)
        m1 = g.m1(user, salt, self.big_a, server_public, key)
        return Session(key, m1, g.m2(self.big_a, m1, key), premaster)
