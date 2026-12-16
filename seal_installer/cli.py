"""seal 命令入口。"""

from __future__ import annotations

import argparse
import base64
import getpass
import os
import signal
import sys
import threading
import time
from pathlib import Path

from . import __version__, config as release_config
from .doctor import has_failure, render, run_doctor
from .orchestration import (
    Callbacks,
    CancelledError,
    ConfigError,
    Event,
    Installer,
    InstallerConfig,
    StepError,
)
from .plan import INSTALL_STEPS, render_plan
from .state import default_state_dir
from .vault import Vault, VaultError

_STEP_TITLES = {step.step_id: step.title for step in INSTALL_STEPS}
_STEP_INDEX = {step.step_id: i + 1 for i, step in enumerate(INSTALL_STEPS)}


def _cmd_doctor(args: argparse.Namespace) -> int:
    results = run_doctor(offline=args.offline)
    print(render(results))
    if has_failure(results):
        print("\n有检查未通过，按上面的提示处理后重试。")
        return 1
    if any(result.status == "warn" for result in results):
        print("\n没有硬失败，但有警告项，正式安装前请确认。")
        return 0
    print("\n环境就绪，可以运行 seal install。")
    return 0


def _cmd_plan(_args: argparse.Namespace) -> int:
    print(render_plan())
    return 0


def _installer_config() -> InstallerConfig:
    public_key = None
    if release_config.RELEASE_PUBLIC_KEY_B64:
        try:
            public_key = base64.b64decode(
                release_config.RELEASE_PUBLIC_KEY_B64.encode("ascii"), validate=True
            )
        except ValueError:
            public_key = None
    return InstallerConfig(
        state_dir=default_state_dir(),
        manifest_urls=tuple(release_config.MANIFEST_URLS),
        release_public_key=public_key,
        min_manifest_sequence=release_config.MIN_MANIFEST_SEQUENCE,
    )


def _read_secret(prompt: str) -> str:
    """读口令。a-Shell 没有 tty，getpass 会直接返回空，改用普通输入。"""
    if os.environ.get("TERM_PROGRAM") == "a-Shell":
        return input(prompt)
    return getpass.getpass(prompt)


def _open_vault(state_dir: Path) -> Vault | None:
    """创建或解锁保险库；口令隐藏输入，取消返回 None。"""
    vault_path = state_dir / "vault.json"
    try:
        if vault_path.exists():
            passphrase = _read_secret("保险库口令：")
            if not passphrase:
                print("已取消。")
                return None
            return Vault.unlock(vault_path, passphrase)
        print("首次运行：设置保险库口令（至少 8 位，输入会显示在屏幕上）。"
              "配对记录、登录会话和签名私钥都加密存在里面，忘了口令只能重新配对登录。")
        passphrase = _read_secret("设置保险库口令：")
        if len(passphrase) < 8:
            print("口令至少 8 位，已取消。")
            return None
        again = _read_secret("再输入一次：")
        if passphrase != again:
            print("两次口令不一致，已取消。")
            return None
        return Vault.create(vault_path, passphrase)
    except VaultError as exc:
        print(str(exc))
        return None
    except (EOFError, KeyboardInterrupt):
        print("\n已取消。")
        return None


def _terminal_callbacks() -> Callbacks:
    def on_event(event: Event) -> None:
        title = _STEP_TITLES.get(event.step, event.step)
        if event.status == "start":
            index = _STEP_INDEX.get(event.step)
            prefix = f"[{index}/{len(INSTALL_STEPS)}] " if index else ""
            print(f"\n{prefix}{title}…", flush=True)
        elif event.status in ("info", "progress") and event.message:
            print(f"  {event.message}", flush=True)
        elif event.status == "skipped":
            print(f"  跳过：{event.message}", flush=True)
        elif event.status == "failed" and event.message:
            print(f"\n{event.message}", flush=True)

    def ask_text(prompt: str, secret: bool) -> str | None:
        try:
            if secret:
                value = _read_secret(prompt + "：")
            else:
                value = input(prompt + "：")
        except (EOFError, KeyboardInterrupt):
            return None
        return value.strip() if not secret else value

    def ask_choice(title: str, message: str, options: list[str]) -> str | None:
        print(f"\n{title}\n{message}")
        for i, option in enumerate(options, start=1):
            print(f"  {i}. {option}")
        try:
            raw = input("输入序号（回车取消）：").strip()
        except (EOFError, KeyboardInterrupt):
            return None
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1]
        return None

    def ask_confirm(title: str, message: str) -> bool:
        try:
            raw = input(f"\n{title}\n{message} [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False
        return raw in ("y", "yes")

    def show_pairing_code(code: str, attempt: int) -> None:
        print(f"\n  配对码（第 {attempt} 次）：{code}")
        print("  在设置 → 隐私与安全性 → 开发者模式里输入这个码。", flush=True)

    def ask_code(message: str, options: list[tuple[str, str]]) -> str | None:
        print(f"\n{message}")
        for i, (_value, label) in enumerate(options, start=1):
            print(f"  {i}. {label}")
        try:
            raw = input("输入 6 位验证码，或上面选项的序号：").strip()
        except (EOFError, KeyboardInterrupt):
            return None
        digits = "".join(c for c in raw if c.isdigit())
        if len(digits) == 6 and len(raw) <= 7:
            return digits
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1][0]
        return raw

    return Callbacks(
        on_event=on_event,
        ask_text=ask_text,
        ask_choice=ask_choice,
        ask_confirm=ask_confirm,
        show_pairing_code=show_pairing_code,
        ask_code=ask_code,
    )


def _run_installer(mode: str, use_page: bool | None = None) -> int:
    config = _installer_config()
    if mode == "install" and not config.manifest_configured:
        print(
            "发布清单尚未配置（清单地址或发布公钥缺失），已停止。\n"
            "没有签名信任链时不会让用户输入 Apple ID 密码。"
            "先运行 seal doctor 确认环境，seal plan 查看安装步骤。"
        )
        return 2
    vault = _open_vault(config.state_dir)
    if vault is None:
        return 2
    if use_page is None:
        # a-Shell 里默认页面引导（配对画中画保活）；开发机默认终端。
        use_page = os.environ.get("TERM_PROGRAM") == "a-Shell"
    if use_page:
        from .web import install_page

        try:
            return install_page(config, vault, mode)
        finally:
            vault.lock()
    cancelled = threading.Event()
    previous_handler = signal.getsignal(signal.SIGINT)

    def _interrupt(_signum, _frame):
        cancelled.set()
        print("\n正在取消…（当前网络操作结束后停止）", flush=True)

    try:
        signal.signal(signal.SIGINT, _interrupt)
    except (ValueError, OSError):
        previous_handler = None
    try:
        result = Installer(config, _terminal_callbacks(), vault).run(
            mode, cancelled=cancelled
        )
    except CancelledError:
        print("已取消。")
        return 130
    except (ConfigError, StepError) as exc:
        # 失败消息已由事件打印；这里只给退出码。
        if isinstance(exc, ConfigError):
            print(exc.message)
        return 1
    finally:
        vault.lock()
        if previous_handler is not None:
            try:
                signal.signal(signal.SIGINT, previous_handler)
            except (ValueError, OSError):
                pass
    if result.profile_only:
        until = time.strftime("%Y-%m-%d", time.localtime(result.expires))
        print(f"\nSeal 描述文件已刷新，可用到 {until}。")
    else:
        until = (
            time.strftime("%Y-%m-%d", time.localtime(result.expires))
            if result.expires
            else "7 天后"
        )
        print(f"\nSeal {result.version} 已安装并打开，可用到 {until}。")
        print("过期后回到 a-Shell mini 运行 seal refresh 救援。")
    return 0


def _cmd_install(args: argparse.Namespace) -> int:
    if args.dry_run:
        print(render(run_doctor(offline=args.offline)))
        print()
        print(render_plan())
        return 0
    return _run_installer("install", use_page=False if args.terminal else None)


def _cmd_refresh(args: argparse.Namespace) -> int:
    return _run_installer("refresh", use_page=False if args.terminal else None)


def _cmd_log(args: argparse.Namespace) -> int:
    state_dir = default_state_dir()
    for log_path in (state_dir / "installer.log", state_dir / "logs" / "installer.log"):
        if log_path.exists():
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            for line in lines[-args.lines:]:
                print(line)
            return 0
    print("还没有日志。运行 seal install 后会生成。")
    return 0


def _cmd_update(_args: argparse.Namespace) -> int:
    print("安装器更新需要签名清单，正在接入中。")
    return 2


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"seal installer {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seal", description="Seal 命令行安装器：把原生 Seal 装进手机"
    )
    sub = parser.add_subparsers(dest="command")

    doctor = sub.add_parser("doctor", help="检查安装环境")
    doctor.add_argument("--offline", action="store_true", help="跳过网络探测")
    doctor.set_defaults(func=_cmd_doctor)

    plan = sub.add_parser("plan", help="打印安装步骤")
    plan.set_defaults(func=_cmd_plan)

    install = sub.add_parser("install", help="安装或覆盖安装原生 Seal")
    install.add_argument("--dry-run", action="store_true", help="只检查环境并打印步骤")
    install.add_argument("--offline", action="store_true", help="dry-run 时跳过网络探测")
    install.add_argument("--terminal", action="store_true", help="用终端交互，不打开引导页面")
    install.set_defaults(func=_cmd_install)

    refresh = sub.add_parser("refresh", help="Seal 过期时重新签名安装")
    refresh.add_argument("--terminal", action="store_true", help="用终端交互，不打开引导页面")
    refresh.set_defaults(func=_cmd_refresh)

    log = sub.add_parser("log", help="查看诊断日志")
    log.add_argument("--lines", type=int, default=100, help="显示最后多少行")
    log.set_defaults(func=_cmd_log)

    update = sub.add_parser("update", help="更新安装器本身")
    update.set_defaults(func=_cmd_update)

    version = sub.add_parser("version", help="显示版本")
    version.set_defaults(func=_cmd_version)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
