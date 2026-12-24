"""What Seal asks of a-Shell itself, through its own commands (Python's
subprocess runs them in a-Shell; read in holzschu/a-shell, 2026-11-30):

* `internalbrowser URL`: a-Shell's own web view, where the page lives. It
  must: a-Shell keeps running only while it is in front, or while media
  it plays plays (the pairing's Picture in Picture), and Safari would leave
  it in the background with nothing playing.
* `openurl URL`: UIApplication.open, for another app's URL scheme
  (livecontainer://, shortcuts://). a-Shell's web view loads every address
  itself and opens no other app, so the page cannot.
* `pbcopy`: the clipboard (the web view's clipboard API does not work in
  a-Shell's browser; the pairing lab used pbcopy on the device).
* `isForeground` is no proof that another app opened: run from one of Python's threads it finds no window
  session and answers 0 every time (ExtraCommands.swift: `guard … else { return 0 }`), so it is not used.
* `progress N/M text`: the progress of Shortcuts' Execute Long Command
  (iOS 27; a-Shell-LongCommands, read 2026-12-11). iOS may cancel a long
  command that reports none; elsewhere (a window, Execute Command) it does
  nothing. It finds the command by the ios_system session it runs in, so it
  is run from the command's own thread, not one of Python's.

After openurl, a-Shell leaving the front is how Seal knows the app
opened: the page says when it went hidden (a beacon on visibilitychange),
and a gap in time says iOS stopped a-Shell meanwhile (owner, 1.2.4-alpha.1
and alpha.3: LiveContainer opened, Seal said it did not)."""

import ctypes
import functools
import os
import re
import subprocess
import time


def is_ashell():
    """a-Shell names itself in TERM_PROGRAM (Util/CommandEnvironment.swift),
    a-Shell mini too."""
    return os.environ.get("TERM_PROGRAM") == "a-Shell"


def app_name():
    """The app as the device names it (Files, Settings, Shortcuts): a-Shell
    or a-Shell mini (APPNAME, its bundle name: a-Shell or a-Shell-mini)."""
    return "a-Shell mini" if os.environ.get("APPNAME") == "a-Shell-mini" else "a-Shell"


@functools.lru_cache(maxsize=1)
def languages():
    """The device's languages, best first ("tr-TR", "zh-Hans-CN"), from
    CoreFoundation (iOS restarts every app when they change); [] where it
    cannot be read. The page speaks the first one it has a catalog for; the
    web view's own list may follow a-Shell's languages, not the device's."""
    try:
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    except OSError:
        return []
    ptr = ctypes.c_void_p
    cf.CFLocaleCopyPreferredLanguages.restype = ptr
    cf.CFArrayGetCount.restype, cf.CFArrayGetCount.argtypes = ctypes.c_long, [ptr]
    cf.CFArrayGetValueAtIndex.restype, cf.CFArrayGetValueAtIndex.argtypes = ptr, [ptr, ctypes.c_long]
    cf.CFStringGetCString.restype = ctypes.c_bool
    cf.CFStringGetCString.argtypes = [ptr, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
    cf.CFRelease.argtypes = [ptr]
    found = cf.CFLocaleCopyPreferredLanguages()
    if not found:
        return []
    out, buf = [], ctypes.create_string_buffer(64)
    try:
        for i in range(cf.CFArrayGetCount(found)):
            if cf.CFStringGetCString(cf.CFArrayGetValueAtIndex(found, i), buf, len(buf), 0x08000100):   # UTF-8
                out.append(buf.value.decode())
    finally:
        cf.CFRelease(found)
    return out


@functools.lru_cache(maxsize=1)
def ios_version():
    """The device's iOS or iPadOS version ("27.2.1"), read before anything
    else (setup refuses below iOS 27, where RemotePairing cannot pair: owner,
    1.4.0); None where it cannot be read. SystemVersion.plist, which an app
    can read, else the Darwin version (25 is iOS 26, 26 is iOS 27)."""
    import plistlib
    try:
        with open("/System/Library/CoreServices/SystemVersion.plist", "rb") as f:
            d = plistlib.load(f)
        if d.get("ProductName") in ("iPhone OS", "iOS", "iPadOS") and isinstance(d.get("ProductVersion"), str):
            return d["ProductVersion"]
        return None
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass
    if not is_ashell():
        return None
    try:
        darwin = int(os.uname().release.split(".")[0])
    except (ValueError, IndexError):
        return None
    return str(darwin + 1 if darwin >= 25 else darwin - 6)


def _run(args, timeout=10, data=None):
    """The command's exit status, or None outside a-Shell (tests, a
    computer). a-Shell's commands are no files on a PATH: they are run
    through subprocess by name, as `ifconfig` was on the device."""
    if not is_ashell():
        return None
    try:
        return subprocess.run(args, input=data, capture_output=True, timeout=timeout).returncode
    except (OSError, subprocess.SubprocessError):
        return None


def progress(done, total, text=""):
    """Reports `done` of `total` to Execute Long Command, with `text` under
    it; whether a-Shell took it (not where it has no such command). The text
    is plain words: ios_system splits a command's arguments again, and reads
    quotes."""
    words = re.sub(r"[^\w .,:%…/’+-]+", " ", text.replace("'", "’")).split()[:24]
    return _run(["progress", "%d/%d" % (done, total)] + words, timeout=3) == 0


def copy(text):
    """Puts `text` on the clipboard; whether it could."""
    return _run(["pbcopy"], data=text.encode()) == 0


def show_page(url):
    """Opens the page in a-Shell's own web view; whether it could. It loads
    the page again and adds an entry to its history (SceneDelegate.swift,
    openURLInWindow)."""
    return _run(["internalbrowser", url]) == 0


def show_browser():
    """This window's web view brought in front as it is, by `internalbrowser`
    without an address (ExtraCommands.swift:2125-2133); whether a-Shell took
    it (not before its browser was first opened). Run from the command's own
    thread: a-Shell finds the window by it."""
    return _run(["internalbrowser"]) == 0


def open_url(url, hidden_at=lambda: 0.0):
    """Hands `url` to iOS; whether the app it names opened: within four
    seconds the page went hidden (`hidden_at()`: when it last did, wall
    time), or a-Shell was stopped meanwhile (a gap in time)."""
    sent = time.time()
    if _run(["openurl", url]) is None:
        return False
    last = time.monotonic()
    for _ in range(16):
        time.sleep(0.25)
        if hidden_at() >= sent:
            return True
        now = time.monotonic()
        if now - last > 1.5:
            return True
        last = now
    return hidden_at() >= sent
