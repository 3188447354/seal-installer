"""Where Seal keeps its files, its settings, and how secrets are written.

a-Shell's $HOME is the app's container and cannot be written; its Documents
folder can (the terminal starts there). Everything lives in
~/Documents/.seal, which the Files app does not show; what the user
should see (exports) goes to ~/Documents/Seal."""

import json
import os
import secrets
import stat
import threading


def dev_mode():
    """Test hooks (env overrides) only in explicit development mode."""
    return os.environ.get("SEAL_INSTALLER_DEV") == "1"


def home():
    """~/Documents/.seal (a-Shell), else ~/.seal. `$SEAL_INSTALLER_HOME`
    is honoured only in development mode."""
    if dev_mode() and os.environ.get("SEAL_INSTALLER_HOME"):
        return os.environ["SEAL_INSTALLER_HOME"]
    base = os.path.expanduser("~")
    docs = os.path.join(base, "Documents")
    if os.environ.get("TERM_PROGRAM") == "a-Shell" and os.path.isdir(docs):
        return os.path.join(docs, ".seal")
    return os.path.join(base, ".seal")


def path(name):
    return os.path.join(home(), name)


def exports():
    """A folder the Files app shows (On My iPhone › a-Shell › Seal):
    what the user saves when the page cannot hand a file over."""
    d = os.path.join(os.path.dirname(home()), "Seal")
    os.makedirs(d, exist_ok=True)
    return d


def remove_tree(path):
    """Deletes a folder and everything in it, one name at a time. Not
    shutil.rmtree: Clear cache, which used it, never answered in a-Shell and
    the whole store stopped (owner, 1.2.4-alpha.1); its dir_fd calls (openat,
    unlinkat, fdopendir) are what nothing else in Seal does."""
    for root, dirs, files in os.walk(path, topdown=False):
        for name in files + dirs:
            p = os.path.join(root, name)
            try:
                if name in dirs and not os.path.islink(p):
                    os.rmdir(p)
                else:
                    os.remove(p)
            except OSError:
                pass
    try:
        os.rmdir(path)
    except OSError:
        pass


def ensure_private_dir(directory):
    os.makedirs(directory, mode=0o700, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass


def write_private(target, data):
    """Writes `data` whole or not at all (pairing records, sessions, keys):
    random-named temp file beside it (O_EXCL, no symlink following), fsync,
    atomic replace, 0600 verified, directory fsynced."""
    directory = os.path.dirname(target) or "."
    ensure_private_dir(directory)
    tmp = os.path.join(directory, ".tmp-%s" % secrets.token_hex(8))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, (bytes, bytearray)) else data.encode())
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
        if stat.S_IMODE(os.stat(target).st_mode) != 0o600:
            os.chmod(target, 0o600)
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def read_json(target, keep=True):
    """A JSON file's value, or None when it cannot be read."""
    try:
        with open(target, "rb") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def read_text(name, default=""):
    try:
        with open(path(name), encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return default


# What settings.json may hold, with the defaults: the page's theme and
# language ("" = the device's), the install defaults (Use main profile on:
# one App ID for an app and its extensions, issues 26-28), whether setup is
# done, the anisette server chosen in Options ("" = automatic), the
# anisette servers the user added, and the sources whose news is off.
DEFAULTS = {"theme": "system", "language": "", "oled": False,
            "main_profile": True, "setup_done": False, "anisette": "", "anisette_servers": [],
            "proxy": "", "proxy_on": False, "fallback_auto": True, "fallback_manual": False}

_settings_lock = threading.Lock()


def _merge(into, patch):
    """Known keys of `patch` with the same type replace the saved ones."""
    if isinstance(patch, dict):
        for k, v in patch.items():
            if k in into and type(into[k]) is type(v):
                into[k] = v


def settings():
    s = json.loads(json.dumps(DEFAULTS))
    try:
        with open(path("settings.json"), "rb") as f:
            _merge(s, json.load(f))
    except (OSError, ValueError):
        pass
    return s


def save_settings(patch):
    with _settings_lock:
        s = settings()
        _merge(s, patch)
        write_private(path("settings.json"), json.dumps(s))
