"""Anisette v3: device-identity headers minted by a remote server that runs
Apple's ADI. The server never sees the Apple ID or password: it gets a
random keychain identifier and relays Apple's provisioning blobs.

What Apple accepts changed in October/November 2026 (SideInstaller's
`client_info_to_use`, siboot 0.20): servers on Apple's Android ADI library
lead to -80046 at the token request, so only macOS- and Windows-library
servers are used; the Mac older than 10.13 the macOS-library servers name
is answered with -23782/-22406 for some accounts and refused the text
message for others, so sign-in reports a current Mac first. An identity is
provisioned under the client info it signs in with, so each (server,
client info) pair keeps its own identity.

The v3 servers keep nothing: an identity is its keychain identifier and
`adi_pb`, kept here, and a server on the same ADI computes the same machine
from them (2026-12-12: one made on ani3.stikstore.app gave the same
X-Apple-I-MD-M on five of the other six servers, and Apple took their
headers). So when the server that made an identity does not answer, another
one is asked for its headers and the saved session goes on (issue 53: ani3
did not answer, and every task said so)."""

import base64
import hashlib
import json
import os
import plistlib
import time
import uuid

from .. import http, state
from ..log import line as log

# Servers on Apple's macOS or Windows library from SideStore's live list,
# iloader's and SideInstaller's, in the order they answered on 2026-12-10
# (four sign-in checks of each claim from a fresh identity: the first four
# every time in about 4 s; ani.iloader.app and mac-ani.jkcoxson.com timed out
# or answered 502 twice, ani.jkcoxson.com took up to 26 s). Left out:
# new.ani.sidestore.io (it did not answer a user's signing on 1.4.0, nor
# here on 2026-12-10) and win.ani.sidestore.io (HTTP 502 since 2026-11-30,
# issue 40); SideStore's live list still brings them if they are back.
SERVERS = [
    # 与 Seal 官方默认列表一致（AnisetteServer.swift）：mac-ani 默认，
    # 排除 Windows 身份 ani.jkcoxson.com / ani2.stikstore.app。
    "https://mac-ani.jkcoxson.com",
    "https://ani.iloader.app",
    "https://new.ani.sidestore.io",
    "https://ani3.stikstore.app",
]

AKD_USER_AGENT = "akd/1.0 CFNetwork/808.1.4"
# "Mac OS X", not "macOS": since 2026-11-19 Apple answers a client info with
# `<macOS;` with HTTP 503 (iloader #1203/#1205), the same Mac as
# `<Mac OS X;26.6;25F84>` is taken.
CURRENT_MAC_CLIENT_INFO = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
CURRENT_MAC_USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
# Stock client infos of anisette-v3-server/omnisette: every public server
# that still hands them out runs Apple's Android library.
STOCK_CLIENTS = ("<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>")


def chosen():
    """The server chosen in Options › Anisette server, if any: sign-in then
    uses only it."""
    url = str(state.settings().get("anisette") or "").strip().rstrip("/")
    return url if url.startswith("https://") else None


def added():
    """The servers the user added (with one chosen before that list existed)."""
    out = [u.rstrip("/") for u in state.settings().get("anisette_servers") or []
           if isinstance(u, str) and u.startswith("https://")]
    c = chosen()
    if c and c not in SERVERS and c not in out:
        out.append(c)
    return out


def fallbacks(server):
    """No silent fallback: one anisette identity is disclosed to one
    operator only. When its server does not answer, sign-in rotates to a
    fresh identity on another fixed server instead of handing this
    identity's adi_pb to a second operator."""
    return []


def android_adi(info):
    c = info["client_info"].strip()
    return any(c.startswith(s) for s in STOCK_CLIENTS) or "<Android;" in c


def mac_version(client):
    """The macOS version a client info names, as (major, minor), or None."""
    for marker in ("<macOS;", "<Mac OS X;"):
        if marker in client:
            rest = client.split(marker, 1)[1]
            text = rest.replace(">", ";").split(";")[0].strip().split(".")
            try:
                return int(text[0]), int(text[1]) if len(text) > 1 and text[1].isdigit() else 0
            except ValueError:
                return None
    return None


# Which client GrandSlam is told it is talking to: a current Mac (as
# SideStore and SideInstaller report), or exactly what the server
# advertises. Apple's front end has answered one or another with HTTP 503 at
# different times, so sign-in rotates through them (gsa.login).
CURRENT_MAC, ADVERTISED = "current-mac", "advertised"
CLAIMS = (CURRENT_MAC, ADVERTISED)


def fits(adv, claim):
    """Only a server naming a Mac can claim another."""
    return claim != CURRENT_MAC or mac_version(adv["client_info"]) is not None


def claim_info(claim, advertised):
    if claim == ADVERTISED:
        ua = advertised["user_agent"].strip()
        return {"client_info": advertised["client_info"].strip(), "user_agent": ua or AKD_USER_AGENT}
    return {"client_info": CURRENT_MAC_CLIENT_INFO, "user_agent": CURRENT_MAC_USER_AGENT}


def advertised(client, server):
    """What `server` advertises (/v3/client_info). Servers on Apple's Android
    library are refused: Apple turns down their token (-80046)."""
    try:
        try:
            r = client.get(server + "/v3/client_info", timeout=30)
        except http.HttpError:
            time.sleep(1)
            r = client.get(server + "/v3/client_info", timeout=30)
        if not r.ok:
            raise http.HttpError("HTTP %d" % r.status)
        info = r.json()
    except http.HttpError as e:
        raise RuntimeError("%s: %s" % (server, e)) from e
    if not isinstance(info, dict) or not isinstance(info.get("client_info"), str):
        raise RuntimeError("%s: bad client_info" % server)
    info = {"client_info": info["client_info"], "user_agent": str(info.get("user_agent") or "")}
    if android_adi(info) or not info["client_info"].strip():
        raise RuntimeError("%s runs Apple's Android ADI library, which Apple refuses (-80046)" % server)
    return info


def advertised_for(client, server, claim):
    """What `server` advertises, for a saved session from before its route
    kept it; when it does not answer, what a fallback advertises if `claim`
    with it gives an identity `server` made here."""
    try:
        return advertised(client, server)
    except RuntimeError as e:
        first = e
    log("anisette: %s" % first)
    for other in fallbacks(server):
        try:
            adv = advertised(client, other)
        except RuntimeError as e:
            log("anisette: %s" % e)
            continue
        if fits(adv, claim) and Anisette(server, claim_info(claim, adv)).adi_pb is not None:
            return adv
    raise first


class Headers:
    def __init__(self, machine_id, otp, routing_info, device_id):
        self.machine_id, self.otp, self.routing_info, self.device_id = machine_id, otp, routing_info, device_id

    def pairs(self):
        return [("X-Mme-Device-Id", self.device_id), ("X-Apple-I-MD", self.otp), ("X-Apple-I-MD-M", self.machine_id)]

    def cpd(self):
        """The cpd ("client provided data") dictionary GrandSlam requests carry."""
        d = {"bootstrap": "true", "icscrec": "true", "loc": "en_US", "pbe": "false", "prkgen": "true",
             "svct": "iCloud"}
        d.update(dict(self.pairs()))
        return d


class Anisette:
    def __init__(self, server, info):
        self.server = server      # made the identity, names its file, provisions
        self.via = server         # the server that answered last, kept with the identity
        self.info = info
        self.keychain_id = os.urandom(16)
        self.adi_pb = None
        try:
            with open(self.state_path(), "rb") as f:
                d = plistlib.load(f)
            if len(d["keychain_identifier"]) == 16 and d["adi_pb"]:
                self.keychain_id, self.adi_pb = bytes(d["keychain_identifier"]), bytes(d["adi_pb"])
            if d.get("via") in fallbacks(server):
                self.via = d["via"]
        except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException):
            pass

    @classmethod
    def for_claim(cls, server, adv, claim):
        """None when the claim does not fit: only a server naming a Mac can
        claim another."""
        if not fits(adv, claim):
            return None
        return cls(server, claim_info(claim, adv))

    def state_path(self):
        host = self.server.removeprefix("https://").replace("/", "_").replace(":", "_")
        kind = hashlib.sha256(self.info["client_info"].encode()).hexdigest()[:8]
        return state.path("anisette-%s-%s.plist" % (host, kind))

    def device_id(self):
        return str(uuid.UUID(bytes=self.keychain_id))

    def local_user(self):
        return hashlib.sha256(self.keychain_id).hexdigest()

    def forget(self):
        self.keychain_id, self.adi_pb = os.urandom(16), None
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def _save(self):
        d = {"keychain_identifier": self.keychain_id}
        if self.adi_pb:
            d["adi_pb"] = self.adi_pb
        if self.via != self.server:
            d["via"] = self.via
        try:
            state.write_private(self.state_path(), plistlib.dumps(d, fmt=plistlib.FMT_XML))
        except OSError:
            pass

    def headers(self, client, gs, sim=None):
        """Fresh headers, provisioning first when needed. With `sim`, the
        server first applies the resync data GrandSlam sent with an hsc 434."""
        for _ in range(3):
            if self.adi_pb is None:
                self._provision(gs)
            body = {"identifier": base64.b64encode(self.keychain_id).decode(),
                    "adi_pb": base64.b64encode(self.adi_pb).decode()}
            if sim is not None:
                body.update({"sim": sim, "device_id": self.device_id(), "md_lu": self.local_user()})
            reply = self._ask(client, body)
            if reply.get("result") == "Headers":
                return Headers(str(reply.get("X-Apple-I-MD-M") or ""), str(reply.get("X-Apple-I-MD") or ""),
                               str(reply.get("X-Apple-I-MD-RINFO") or "17106176"), self.device_id())
            message = str(reply.get("message") or json.dumps(reply))
            log("anisette: %s get_headers: %s" % (self.server, message))
            if "-45061" in message:
                self.forget()
                continue
            raise RuntimeError("anisette server refused: %s" % message)
        raise RuntimeError("anisette provisioning kept failing")

    def _ask(self, client, body):
        """The reply of the server that answered last, else of the identity's
        own server, else of a fallback, which stays the one asked (kept with
        the identity, so the next run asks it first). Only the identity's own
        server can say it is lost (-45061): another that refuses it (a
        different ADI) is passed over."""
        order = [self.via] + [s for s in [self.server] + fallbacks(self.server) if s != self.via]
        first = None
        for server in order:
            try:
                reply = self._get_headers(client, server, body)
            except RuntimeError as e:
                log("anisette: %s" % e)
                first = first or e
                continue
            if server != self.server and reply.get("result") != "Headers":
                log("anisette: %s cannot use this identity: %s" % (server, reply.get("message") or reply))
                continue
            if server != self.via:
                log("anisette: %s answers for %s's identity" % (server, self.server))
                self.via = server
                if self.adi_pb is not None:
                    self._save()
            return reply
        raise first

    def _get_headers(self, client, server, body):
        """POST /v3/get_headers; a 5xx is asked again twice (servers have
        answered one request in three with 502 at times)."""
        for asked in range(1, 4):
            try:
                r = client.post(server + "/v3/get_headers", json=body, timeout=20)
                if r.status >= 500 and asked < 3:
                    r.read()
                    log("anisette: %s answered %d; asking again" % (server, r.status))
                    time.sleep(1)
                    continue
                if not r.ok:
                    raise http.HttpError("HTTP %d" % r.status)
                reply = r.json()
                return reply if isinstance(reply, dict) else {}
            except http.HttpError as e:
                if asked < 3:
                    log("anisette: %s: %s; asking again" % (server, e))
                    time.sleep(1)
                    continue
                raise RuntimeError("%s: %s" % (server, e)) from e
        raise RuntimeError("%s: no answer" % server)

    def _provision(self, gs):
        start, finish = gs.url("midStartProvisioning"), gs.url("midFinishProvisioning")
        if not self.server.startswith("https://"):
            raise RuntimeError("anisette server must use https: %s" % self.server)
        ws_url = "wss" + self.server[len("https"):] + "/v3/provisioning_session"
        try:
            ws = http.websocket(ws_url, timeout=30)
        except http.HttpError as e:
            raise RuntimeError("anisette provisioning socket: %s" % e) from e
        extra = {"X-Apple-I-MD-LU": self.local_user(), "X-Mme-Device-Id": self.device_id()}
        try:
            while True:
                try:
                    text = ws.next_text(30)
                except http.HttpError as e:
                    raise RuntimeError("anisette provisioning: %s" % e) from e
                if text is None:
                    raise RuntimeError("anisette provisioning socket closed")
                m = json.loads(text)
                result = m.get("result")
                if result == "GiveIdentifier":
                    reply = {"identifier": base64.b64encode(self.keychain_id).decode()}
                elif result == "GiveStartProvisioningData":
                    r = gs.plist_post(start, {"Header": {}, "Request": {}}, extra)
                    reply = {"spim": str(r.get("spim") or "")}
                elif result == "GiveEndProvisioningData":
                    r = gs.plist_post(finish, {"Header": {}, "Request": {"cpim": str(m.get("cpim") or "")}}, extra)
                    reply = {"ptm": str(r.get("ptm") or ""), "tk": str(r.get("tk") or "")}
                elif result == "ProvisioningSuccess":
                    self.adi_pb = base64.b64decode(m.get("adi_pb") or "")
                    self._save()
                    log("anisette: provisioned with %s" % self.server)
                    return
                else:
                    raise RuntimeError("anisette provisioning failed: %s %s" % (result, m.get("message") or ""))
                ws.send_text(json.dumps(reply))
        finally:
            ws.close()
