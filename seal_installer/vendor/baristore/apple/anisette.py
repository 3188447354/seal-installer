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
import re
import secrets
import threading
import time
import uuid

from .. import http, state
from ..log import line as log

# Seal's own server always goes first; the upstream feed list follows
# as fallback (public servers go down in batches, ours is the one we
# can fix). Last-resort defaults when feed and cache are unavailable.
OFFICIAL_SERVER = "https://ani.749863.xyz"
SERVERS = ["https://ani.iloader.app", "https://mac-ani.jkcoxson.com",
           "https://ani.sidestore.io", "https://ani.sidestore.app"]
SERVER_LIST = "https://raw.githubusercontent.com/barismd/BariStore/anisette/servers.json"
_feed_lock = threading.Lock()
_last_attempt = None


class IdentityLost(RuntimeError):
    """The servers answer and none takes the identity the sign-in was made
    with: only a new sign-in, which makes another, helps. `own`: the server
    that made it is one that refused it."""

    def __init__(self, message, own=False):
        super().__init__(message)
        self.own = own


class Unanswered(RuntimeError):
    """A server that did not answer, or only its front end did: nothing is known of what it is."""


class Unusable(RuntimeError):
    """No server allowed gave what was asked, in words for the page; the log has each one's own."""


NO_ANSWER = "No anisette server answered. Check the internet, the VPN or the proxy, then try again."
NO_USE = "No anisette server could be used. Try again later."
ALONE_NO_ANSWER = "%s did not answer. Choose Automatic in Options › Apple ID › Anisette server."
ALONE_NO_USE = "%s could not be used. Choose Automatic in Options › Apple ID › Anisette server."


def words(answered):
    """What the page says when no server allowed was of use. `answered`: one answered, but not with what was asked."""
    selected, allow = policy()
    if selected and not allow:
        return (ALONE_NO_USE if answered else ALONE_NO_ANSWER) % selected
    return NO_USE if answered else NO_ANSWER


def in_words(e):
    """The Unusable an error comes from, else None."""
    while e is not None and not isinstance(e, Unusable):
        e = e.__cause__
    return e


def valid_feed(data, now):
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        return False
    stamp, urls = data.get("checked_at"), data.get("servers")
    if type(stamp) is not int or not -300 <= now - stamp <= 86400:
        return False
    if not isinstance(urls, list) or not 1 <= len(urls) <= 32:
        return False
    for url in urls:
        if not (isinstance(url, str) and len(url) <= 253 and re.fullmatch(
                r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", url)):
            return False
        if url.endswith((".localhost", ".internal", ".local", ".home", ".lan", ".arpa")):
            return False
    return len(set(urls)) == len(urls)


def servers():
    """A snapshot never does network I/O, including while a refresh is pending."""
    data = state.read_json(state.path("anisette-list.json"))
    urls = data["servers"] if valid_feed(data, time.time()) else SERVERS
    return [OFFICIAL_SERVER] + [u for u in urls if u != OFFICIAL_SERVER]


def _download():
    # No Apple cookies, identifiers, request headers or redirects.
    r = http.Client(fresh=True).get(SERVER_LIST, timeout=3, redirects=0,
                                    headers={"Accept-Encoding": "identity", "Cache-Control": "no-cache"})
    try:
        if r.status != 200 or r.headers.get("Content-Encoding", "identity") != "identity":
            return None
        body = bytearray()
        while len(body) <= 16384:
            piece = r.chunk(4096)
            if not piece:
                return json.loads(body)
            body.extend(piece)
    finally:
        r.close()


def refresh(failed=False):
    """Coalesce foreground, login and retry checks. Keep the last valid list on errors."""
    global _last_attempt
    if not _feed_lock.acquire(False):
        return
    try:
        now = time.time()
        path = state.path("anisette-list.json")
        old = state.read_json(path)
        current = valid_feed(old, now)
        if not failed and current and now - old["checked_at"] < 1800:
            return
        if _last_attempt and _last_attempt[0] == path and time.monotonic() - _last_attempt[1] < (60 if failed or not current else 600):
            return
        _last_attempt = (path, time.monotonic())
        data = _download()
        if valid_feed(data, time.time()) and (not current or data["checked_at"] > old["checked_at"]):
            state.write_private(path, json.dumps(data))
    except (http.HttpError, OSError, ValueError, RecursionError):
        log("anisette: could not update server list")
    finally:
        _feed_lock.release()


def policy():
    """Read the selected origin and its fallback permission atomically."""
    settings = state.settings()
    url = str(settings.get("anisette") or "").strip().rstrip("/")
    if url.startswith(("https://", "http://")):
        return url, settings["fallback_manual"]
    return None, settings["fallback_auto"]


def chosen():
    return policy()[0]


def refresh_routes():
    selected, allow = policy()
    if not selected or allow:
        refresh()


def _routes(selected, allow, preferred):
    if selected and not allow:
        return [selected]
    urls = servers()
    first = selected or (preferred if preferred in urls else urls[0])
    return [first] + [s for s in urls if s != first] if allow else [first]


def routes(preferred=None):
    return _routes(*policy(), preferred)


def attempts(preferred=None):
    """Do not widen fallback during an operation, even if preferences change."""
    selected, allow = policy()
    seen = set()
    while len(seen) < 32:
        if seen and policy() != (selected, allow):
            return
        origin = next((s for s in _routes(selected, allow, preferred) if s not in seen), None)
        if not origin:
            return
        seen.add(origin)
        yield origin
        if not allow:
            return
        if len(seen) == 1:
            refresh(failed=True)


AKD_USER_AGENT = "akd/1.0 CFNetwork/808.1.4"
# "Mac OS X", not "macOS": since 2026-11-19 Apple answers a client info with
# `<macOS;` with HTTP 503 (iloader #1203/#1205), the same Mac as
# `<Mac OS X;26.6;25F84>` is taken.
CURRENT_MAC_CLIENT_INFO = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
CURRENT_MAC_USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
# Stock client infos of anisette-v3-server/omnisette: every public server
# that still hands them out runs Apple's Android library.
STOCK_CLIENTS = ("<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>")


def added():
    """The servers the user added (with one chosen before that list existed)."""
    out = [u for u in state.settings().get("anisette_servers") or [] if isinstance(u, str)]
    c = chosen()
    if c and c not in servers() and c not in out:
        out.append(c)
    return out


def fallbacks(server):
    """The servers asked for the headers of an identity `server` made, subject to the current fallback setting."""
    return [s for s in routes(server) if s != server]


def android_adi(info):
    c = info["client_info"].strip()
    return any(c.startswith(s) for s in STOCK_CLIENTS) or "<Android;" in c


def names_mac(client):
    """Whether a client info names a macOS version."""
    for marker in ("<macOS;", "<Mac OS X;"):
        if marker in client:
            major = client.split(marker, 1)[1].replace(">", ";").split(";")[0].strip().split(".")[0]
            try:
                int(major)
            except ValueError:
                return False
            return True
    return False


# Which client GrandSlam is told it is talking to: a current Mac (as
# SideStore and SideInstaller report), or exactly what the server
# advertises. Apple's front end has answered one or another with HTTP 503 at
# different times, so sign-in rotates through them (gsa.login).
CURRENT_MAC, ADVERTISED = "current-mac", "advertised"
CLAIMS = (CURRENT_MAC, ADVERTISED)


def fits(adv, claim):
    """Only a server naming a Mac can claim another."""
    return claim != CURRENT_MAC or names_mac(adv["client_info"])


def authentication_info(advertised):
    """Advertised identity verbatim (upstream claim_info ADVERTISED)."""
    ua = advertised["user_agent"].strip()
    return {"client_info": advertised["client_info"].strip(),
            "user_agent": ua or AKD_USER_AGENT}


def mac_version(client):
    for marker in ("<macOS;", "<Mac OS X;"):
        if marker in client:
            text = client.split(marker, 1)[1].replace(">", ";").split(";")[0].strip().split(".")
            try:
                return int(text[0]), int(text[1]) if len(text) > 1 and text[1].isdigit() else 0
            except ValueError:
                return None
    return None


def claim_info(claim, advertised):
    if claim == ADVERTISED:
        ua = advertised["user_agent"].strip()
        return {"client_info": advertised["client_info"].strip(), "user_agent": ua or AKD_USER_AGENT}
    return {"client_info": CURRENT_MAC_CLIENT_INFO, "user_agent": CURRENT_MAC_USER_AGENT}


def _ask_server(ask, server, seconds):
    """The response of `ask(timeout)`. Another server is asked promptly instead; one no other may stand in for is asked
    once more, for twice as long, when it did not answer in time or its front end said that it could not (issue 132)."""
    alone = len(routes(server)) == 1
    for last in (not alone, True):
        try:
            r = ask(seconds * 2 if last and alone else seconds)
        except http.HttpError as e:
            if last or not e.timeout:
                raise
            log("anisette: %s: %s; asking again" % (server, e))
            continue
        if last or r.status not in (502, 503, 504):
            return r
        r.read()
        log("anisette: %s answered %d; asking again" % (server, r.status))
        time.sleep(1)


def _failed(server, e):
    """What `e`, of a request to `server`, says of it: one that gave no answer, or an answer of no use."""
    silent = not isinstance(e, (ValueError, RecursionError)) and not re.match(r"HTTP [1-4]|the answer is not JSON", str(e))
    return (Unanswered if silent else RuntimeError)("%s: %s" % (server, e))


def advertised(client, server):
    """What `server` advertises (/v3/client_info). Servers on Apple's Android
    library are refused: Apple turns down their token (-80046)."""
    try:
        r = _ask_server(lambda secs: client.get(server + "/v3/client_info", timeout=secs, redirects=0), server, 8)
        if not r.ok:
            r.close()
            raise http.HttpError("HTTP %d" % r.status)
        info = r.json()
    except (http.HttpError, OSError, ValueError, RecursionError) as e:
        raise _failed(server, e) from e
    if (not isinstance(info, dict) or not isinstance(info.get("client_info"), str) or
            not isinstance(info.get("user_agent", ""), str)):
        raise RuntimeError("%s: bad client_info" % server)
    info = {"client_info": info["client_info"], "user_agent": str(info.get("user_agent") or "")}
    if any(len(v) > 512 or not v.isascii() or not v.isprintable() for v in info.values()):
        raise RuntimeError("%s: bad client_info" % server)
    if android_adi(info) or not info["client_info"].strip():
        raise RuntimeError("%s runs Apple's Android ADI library, which Apple refuses (-80046)" % server)
    return info


def advertised_for(client, server, claim):
    """What `server` advertises, for a saved session from before its route
    kept it; when it does not answer, what a fallback advertises if `claim`
    with it gives an identity `server` made here."""
    refresh_routes()
    first, answered = None, False
    for other in attempts(server):
        try:
            adv = advertised(client, other)
        except RuntimeError as e:
            log("anisette: %s" % e)
            first = first or e
            continue
        if fits(adv, claim) and Anisette(server, claim_info(claim, adv)).adi_pb is not None:
            return adv
        # A live endpoint may now advertise a different identity.
        answered = True
        first = first or RuntimeError("%s: saved anisette identity unavailable" % other)
    if answered:
        raise IdentityLost(str(first)) from first
    raise Unusable(words(first is not None and not isinstance(first, Unanswered))) from first


# A Mac sends its serial number with its identity, and Apple refuses most identities made without one (gsa.MISMATCH).
# Every sideloader sent this same one until Apple stopped taking it at a sign-in (by 2027-01-01, issues 188 and 190: -20970
# for every account). So each identity has one of its own, made up in the form Macs have had since 2021, and keeps it.
# Measured on 2027-01-01 on three servers: 12 of 12 identities made so were taken. One made with SHARED is taken with
# another number, so nobody signs in again for it (renew_serial).
SHARED = "C02000000000"


def new_serial():
    return "".join(secrets.choice("0123456789CDFGHJKLMNPQRTVWXY") for _ in range(10))


class Headers:
    def __init__(self, machine_id, otp, routing_info, device_id, local_user="", serial=""):
        self.machine_id, self.otp, self.routing_info, self.device_id = machine_id, otp, routing_info, device_id
        self.local_user = local_user
        self.serial = serial

    def pairs(self):
        return [("X-Mme-Device-Id", self.device_id), ("X-Apple-I-MD", self.otp),
                ("X-Apple-I-MD-M", self.machine_id)] + serial_pairs(self.serial)

    def cpd(self):
        """The cpd ("client provided data") dictionary GrandSlam requests carry, with what Apple's own sign-in says of
        the device there. Its routing info stays out: one that is not the identity's own is refused (-22405)."""
        d = {"bootstrap": "true", "icscrec": "true", "loc": "en_US", "pbe": "false", "prkgen": "true",
             "svct": "iCloud", "X-Apple-I-Client-Time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "X-Apple-I-TimeZone": "UTC", "X-Apple-Locale": "en_US",
             "X-Apple-I-MD-LU": self.local_user or local_user(uuid.UUID(self.device_id).bytes)}
        d.update(dict(self.pairs()))
        return d


def local_user(keychain_id):
    return hashlib.sha256(keychain_id).hexdigest()


def serial_pairs(serial):
    return [("X-Apple-I-SRL-NO", serial)] if serial else []


class Anisette:
    def __init__(self, server, info, identity_info=None):
        self.server = server      # made the identity, names its file, provisions
        self.via = server         # the server that answered last, kept with the identity
        self.info = info
        self.identity_info = identity_info or info
        self.keychain_id = os.urandom(16)
        self.adi_pb = None
        self.serial = new_serial()      # "": an identity from before 1.7.5, which Apple takes without one
        try:
            with open(self.state_path(), "rb") as f:
                d = plistlib.load(f)
            if len(d["keychain_identifier"]) == 16:
                self.keychain_id = bytes(d["keychain_identifier"])
                stored_pair = (str(d.get("client_info") or ""),
                               str(d.get("user_agent") or ""))
                current_pair = (self.identity_info["client_info"],
                                self.identity_info["user_agent"])
                if d.get("adi_pb") and (not any(stored_pair)
                                        or stored_pair == current_pair):
                    self.adi_pb = bytes(d["adi_pb"])
                self.serial = str(d.get("serial") or "")
            if d.get("via") and d["via"] in fallbacks(server):
                self.via = d["via"]
        except (OSError, ValueError, KeyError, TypeError):
            pass

    @classmethod
    def for_claim(cls, server, adv, claim):
        """None when the claim does not fit: only a server naming a Mac can
        claim another."""
        if not fits(adv, claim):
            return None
        stamp = claim_info(claim, adv)
        return cls(server, claim_info(claim, adv), identity_info=stamp)

    def state_path(self):
        kind = hashlib.sha256(
            self.identity_info["client_info"].encode()).hexdigest()[:8]
        return state.path("anisette-%s.plist" % kind)

    def device_id(self):
        return str(uuid.UUID(bytes=self.keychain_id))

    def local_user(self):
        return local_user(self.keychain_id)

    def reset_adi(self):
        self.adi_pb = None
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def renew_serial(self):
        """Gives an identity made with SHARED a number of its own: whether it had that one."""
        if self.serial != SHARED:
            return False
        self.serial = new_serial()
        self._save()
        return True

    def forget(self):
        self.keychain_id, self.adi_pb, self.serial = os.urandom(16), None, new_serial()
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def _save(self):
        d = {"keychain_identifier": self.keychain_id,
             "client_info": self.identity_info["client_info"],
             "user_agent": self.identity_info["user_agent"]}
        if self.adi_pb:
            d["adi_pb"] = self.adi_pb
        if self.serial:
            d["serial"] = self.serial
        if self.via != self.server:
            d["via"] = self.via
        try:
            state.write_private(self.state_path(), plistlib.dumps(d, fmt=plistlib.FMT_XML))
        except OSError:
            pass

    def headers(self, client, gs, sim=None):
        """Fresh headers, provisioning first when needed. With `sim`, the
        server first applies the resync data GrandSlam sent with an hsc 434."""
        refresh_routes()
        forgotten = False
        for _ in range(3):
            if self.adi_pb is None:
                if self.server not in routes(self.server):
                    log("anisette: %s made the identity and is no longer used" % self.server)
                    raise IdentityLost(NO_USE)
                try:
                    self._provision(gs)
                except RuntimeError as e:
                    # The identity a saved sign-in was made with is gone, whatever keeps a new one from being made.
                    raise (IdentityLost(str(e)) if forgotten else e) from e
            body = {"identifier": base64.b64encode(self.keychain_id).decode(),
                    "adi_pb": base64.b64encode(self.adi_pb).decode()}
            if sim is not None:
                body.update({"sim": sim, "device_id": self.device_id(), "md_lu": self.local_user()})
            reply = self._ask(client, body)
            if reply.get("result") == "Headers":
                return Headers(str(reply.get("X-Apple-I-MD-M") or ""), str(reply.get("X-Apple-I-MD") or ""),
                               str(reply.get("X-Apple-I-MD-RINFO") or "17106176"), self.device_id(),
                               self.local_user(), self.serial)
            message = str(reply.get("message") or json.dumps(reply))
            log("anisette: %s get_headers: %s" % (self.server, message))
            if "-45061" in message:
                self.forget()
                forgotten = True
                continue
            raise Unusable(words(True))
        log("anisette: provisioning kept failing")
        raise IdentityLost(words(True))

    def _ask(self, client, body):
        """The reply of the server that answered last, else of the identity's
        own server, else of a fallback, which stays the one asked (kept with
        the identity, so the next run asks it first). Only the identity's own
        server can say it is lost (-45061): another that refuses it (a
        different ADI) is passed over. IdentityLost when one refused it and
        none took it."""
        first, refused, own, silent = None, False, False, True
        failures = {}
        for server in attempts(self.via):
            try:
                reply = self._get_headers(client, server, body)
            except RuntimeError as e:
                log("anisette: %s" % e)
                status = re.search(r"HTTP [0-9]{3}\b", str(e))
                kind = status.group() if status else "unavailable or invalid response"
                failures[kind] = failures.get(kind, 0) + 1
                first, silent = first or e, silent and isinstance(e, Unanswered)
                continue
            if reply.get("result") != "Headers":
                if server == self.server and "-45061" in str(reply.get("message") or ""):
                    return reply
                code = re.search(r"(?<![0-9])-\d{4,6}(?![0-9])", str(reply.get("message") or ""))
                refused, own = True, own or server == self.server
                kind = "no headers" + (" (" + code.group() + ")" if code else "")
                log("anisette: %s %s" % (server, kind))
                failures[kind] = failures.get(kind, 0) + 1
                first = first or RuntimeError("%s: anisette server refused" % server)
                continue
            if server != self.via:
                log("anisette: %s answers for %s's identity" % (server, self.server))
                self.via = server
                if self.adi_pb is not None:
                    self._save()
            return reply
        log("anisette: no server gave headers: %s" % ", ".join("%s × %d" % item for item in failures.items()))
        said = words(refused or not silent)
        if refused:
            raise IdentityLost(said, own) from first
        raise Unusable(said) from first

    def _get_headers(self, client, server, body):
        try:
            r = _ask_server(lambda secs: client.post(server + "/v3/get_headers", json=body, timeout=secs, redirects=0),
                            server, 10)
            if not r.ok:
                r.close()
                raise http.HttpError("HTTP %d" % r.status)
            reply = r.json()
        except (http.HttpError, OSError, ValueError, RecursionError) as e:
            raise _failed(server, e) from e
        if not isinstance(reply, dict) or not reply.get("result"):
            raise RuntimeError("%s: bad header response" % server)
        if reply["result"] == "Headers" and not all(
                isinstance(reply.get(key), str) and reply[key].strip() and reply[key].isprintable()
                for key in ("X-Apple-I-MD-M", "X-Apple-I-MD")):
            raise RuntimeError("%s: incomplete headers" % server)
        return reply

    def _provision(self, gs):
        start, finish = gs.url("midStartProvisioning"), gs.url("midFinishProvisioning")
        # https -> wss; a custom server on the local network may be http -> ws.
        ws_url = "ws" + self.server[len("http"):] + "/v3/provisioning_session"
        try:
            ws = http.websocket(ws_url, timeout=30)
        except http.HttpError as e:
            log("anisette: %s: provisioning socket: %s" % (self.server, e))
            raise Unusable(words(False)) from e
        extra = {"X-Apple-I-MD-LU": self.local_user(), "X-Mme-Device-Id": self.device_id(),
                 **dict(serial_pairs(self.serial))}
        try:
            while True:
                try:
                    text = ws.next_text(30)
                except http.HttpError as e:
                    log("anisette: %s: provisioning: %s" % (self.server, e))
                    raise Unusable(words(False)) from e
                if text is None:
                    log("anisette: %s: provisioning socket closed" % self.server)
                    raise Unusable(words(True))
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
                    log("anisette: %s: provisioning failed: %s %s" % (self.server, result, m.get("message") or ""))
                    raise Unusable(words(True))
                ws.send_text(json.dumps(reply))
        finally:
            ws.close()
