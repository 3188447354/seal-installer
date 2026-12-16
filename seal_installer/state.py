"""安装器状态：原子写入、0600 权限、日志脱敏。"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

_SENSITIVE_HINTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "private",
    "session",
    "cookie",
    "anisette",
)


def default_state_dir() -> Path:
    """a-Shell 里状态放 ~/Documents/.seal；开发机放 ~/.seal。"""
    home = Path.home()
    documents = home / "Documents"
    if os.environ.get("TERM_PROGRAM") == "a-Shell" and documents.is_dir():
        return documents / ".seal"
    return home / ".seal"


class StateStore:
    def __init__(self, path: Path):
        self.path = path

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        with self.path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}

    def save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=".state-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


def redact(value: Any) -> Any:
    """递归脱敏，供日志输出。键名命中敏感词的值一律打码。"""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if any(hint in lowered for hint in _SENSITIVE_HINTS):
                result[key] = "***"
            else:
                result[key] = redact(item)
        return result
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value
