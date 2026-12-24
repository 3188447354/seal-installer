"""seal 命令入口（mjorb 兼容，同一启动器）。"""

from __future__ import annotations

import argparse
import base64
import getpass
import shutil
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

# 启动自更新：每次输 seal 都查清单，有新版才下载换入，
# 同版本不下载直接打开。下载不设硬性总时长杀掉正在下的包：
# curl/Python 都按停滞判定（低于 1KB/s 持续 15 秒才判卡死
# 换线路），300 秒只是兜底上限，有进度就下完。进度条
# 终端实时可见；失败明示原因、用当前版打开并给安装行。
_STARTUP_UPDATE_TIMEOUT = 300.0
_DEFAULT_INSTALL_LINE = (
    "curl -fsSL https://3188447354.github.io/seal-installer/install.sh | sh"
)


def _install_line() -> str:
    """救援安装行：优先按注入的清单地址推导，没注入用官方地址。"""
    for url in release_config.MANIFEST_URLS:
        base = str(url).split("?", 1)[0].rsplit("/", 1)[0]
        if base.startswith("https://"):
            return f"curl -fsSL {base}/install.sh | sh"
    return _DEFAULT_INSTALL_LINE


def _say(message: str) -> None:
    print(message, flush=True)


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
    # 自动更新重启交接：口令经环境变量传入，读完即清，
    # 不用重输、不进后续子进程。
    handoff = os.environ.pop("SEAL_HANDOFF_PASSPHRASE", "")
    if handoff and vault_path.exists():
        try:
            return Vault.unlock(vault_path, handoff)
        except VaultError:
            pass  # 交接口令失效走正常解锁流程
    try:
        if vault_path.exists():
            from . import remember

            saved = remember.load(state_dir)
            if saved:
                try:
                    return Vault.unlock(vault_path, saved)
                except VaultError:
                    remember.clear(state_dir)
                    print("记住的口令已失效，请重新输入。")
            passphrase = _read_secret("保险库口令：")
            if not passphrase:
                print("已取消。")
                return None
            return Vault.unlock(vault_path, passphrase)
        print("首次运行：设置保险库口令（至少 1 位，输入会显示在屏幕上）。"
              "配对记录、登录会话和签名私钥都加密存在里面，忘了口令只能重新配对登录。")
        passphrase = _read_secret("设置保险库口令：")
        if len(passphrase) < 1:
            print("口令至少 1 位，已取消。")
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
    # 内置 Seal 已去掉：install 只打开页面装用户上传的包，
    # 不再依赖发布清单下载 Seal。
    if mode == "install":
        use_page = True
    _say("正在解锁保险库…")
    vault = _open_vault(config.state_dir)
    if vault is None:
        _say(f"页面未打开。重新输入 seal，或跑安装行修复：{_install_line()}")
        return 2
    if use_page is None:
        # a-Shell 里默认页面引导（配对画中画保活）；开发机默认终端。
        use_page = os.environ.get("TERM_PROGRAM") == "a-Shell"
    if use_page:
        from .web import DEFAULT_PORT, install_page

        # 自动更新重启：同端口接管、不重开浏览器页面，
        # 旧页面轮询自动恢复会话并刷新到新版。
        handoff_port = os.environ.pop("SEAL_HANDOFF_PORT", "")
        try:
            port = int(handoff_port) if handoff_port else DEFAULT_PORT
        except ValueError:
            port = DEFAULT_PORT
        _say("正在打开页面…")
        try:
            return install_page(
                config, vault, mode,
                open_browser=not handoff_port, port=port)
        except Exception as exc:
            _say(f"页面打开失败：{exc}。删掉 a-Shell 后台重开输入 seal，"
                 f"或跑安装行修复：{_install_line()}")
            return 1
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
    if result.mode == "refresh":
        until = time.strftime("%Y-%m-%d", time.localtime(result.expires))
        print(f"\nSeal 已续签，可用到 {until}。")
    else:
        until = (
            time.strftime("%Y-%m-%d", time.localtime(result.expires))
            if result.expires
            else "7 天后"
        )
        print(f"\nSeal {result.version} 已安装，可用到 {until}。")
        print("过期后回到 a-Shell mini 运行 seal refresh 救援。")
    return 0


def _cmd_install(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.terminal and _self_update():
        _restart_after_update()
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


def _self_update() -> bool:
    """查新版并更新；返回是否已更新（需重启进程加载新代码）。

    无网/失败/已是最新都不阻塞，照常用当前版打开。
    """
    if os.environ.get("SEAL_SKIP_UPDATE"):
        _say(f"跳过更新检查，用当前版 {__version__} 打开。")
        _self_update.last_status = "skipped"
        return False
    config = _installer_config()
    from .selfupdate import check_and_update

    _say(f"正在检查更新（当前版 {__version__}）…")

    bar_active = False

    def _finish_bar() -> None:
        nonlocal bar_active
        if bar_active:
            print(flush=True)
            bar_active = False

    def _progress(status: str, version: str) -> None:
        nonlocal bar_active
        if status == "available":
            _finish_bar()
            _say(f"发现新版 {version}。")
        elif status == "downloading":
            _finish_bar()
            _say(f"正在下载更新 {version}…")
        elif status == "retry":
            _finish_bar()
            _say("这条线路没下成，换一条重试…")
        elif status.startswith("percent:"):
            try:
                percent = max(0, min(100, int(status.split(":", 1)[1])))
            except ValueError:
                return
            filled = percent * 20 // 100
            bar = "#" * filled + "-" * (20 - filled)
            print(f"\r下载进度 [{bar}] {percent}%",
                  end="", flush=True)
            bar_active = True
            if percent >= 100:
                _finish_bar()

    try:
        result = check_and_update(
            config.manifest_urls, config.release_public_key,
            config.min_manifest_sequence,
            on_progress=_progress,
            total_timeout=_STARTUP_UPDATE_TIMEOUT,
        )
    except Exception as exc:
        _finish_bar()
        _say(f"检查更新失败：{exc}。用当前版 {__version__} 打开；"
             f"如需立即更新，跑安装行：{_install_line()}")
        _self_update.last_status = "failed"
        return False
    _self_update.last_status = result.status
    _finish_bar()
    if result.status == "updated":
        _say(result.message or f"已更新到 {result.version}。")
        return True
    if result.status == "current":
        _say(f"已是最新版 {__version__}，正在打开…")
        return False
    message = result.message or "检查更新失败，用当前版打开。"
    _say(f"{message}如需立即更新，跑安装行：{_install_line()}")
    return False


def ensure_command_aliases(bin_dir: Path | None = None) -> None:
    """补齐 seal/mjorb 两个启动器。

    启动器缺失时新代码首次运行在这里
    把已有启动器复制一份给缺失的名字。只在 a-Shell 安装布局
    （~/Documents/bin 里已有任一启动器）时动作，失败不阻塞使用。
    """
    target_dir = bin_dir if bin_dir is not None else Path.home() / "Documents" / "bin"
    existing = [target_dir / name for name in ("seal", "mjorb")
                if (target_dir / name).is_file()]
    if not existing:
        return
    for name in ("seal", "mjorb"):
        dest = target_dir / name
        if dest.is_file():
            continue
        try:
            tmp = target_dir / f".{name}.new"
            shutil.copyfile(existing[0], tmp)
            os.chmod(tmp, 0o755)
            os.replace(tmp, dest)
        except OSError:
            pass


def _restart_after_update() -> bool:
    """更新后以新代码重启并打开页面；exec 失败明示并返回 False。"""
    os.environ["SEAL_SKIP_UPDATE"] = "1"
    ensure_command_aliases()
    bin_dir = Path.home() / "Documents" / "bin"
    launcher = next((bin_dir / name for name in ("seal", "mjorb")
                     if (bin_dir / name).is_file()), None)
    argv = [sys.executable, str(launcher), "install"] \
        if launcher is not None else [sys.executable, "-m", "seal_installer.cli", "install"]
    _say("正在以新版重新打开…")
    try:
        sys.stdout.flush()
        os.execv(sys.executable, argv)
    except OSError as exc:
        _say(f"新版已装好，但当前进程重启失败：{exc}。"
             "删掉 a-Shell 后台重开输入 seal 即用新版；"
             f"还不行跑安装行：{_install_line()}")
        return False
    return True  # pragma: no cover - exec 成功不返回


def _cmd_update(_args: argparse.Namespace) -> int:
    if _self_update():
        return 0 if _restart_after_update() else 1
    # current/unavailable/failed 已在 _self_update 明示原因与出路，
    # 这里只给退出码：没查到/失败不算更新成功。
    return 0 if getattr(_self_update, "last_status", "") in (
        "current", "skipped") else 1


def _cmd_open(_args: argparse.Namespace) -> int:
    """只输 seal：查新版 → 有新版更新后打开；否则当前版打开。"""
    if _self_update():
        _restart_after_update()
    return _run_installer("install")


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"seal installer {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seal", description="Seal 命令行安装器：签名安装你上传的应用"
    )
    sub = parser.add_subparsers(dest="command")

    doctor = sub.add_parser("doctor", help="检查安装环境")
    doctor.add_argument("--offline", action="store_true", help="跳过网络探测")
    doctor.set_defaults(func=_cmd_doctor)

    plan = sub.add_parser("plan", help="打印安装步骤")
    plan.set_defaults(func=_cmd_plan)

    install = sub.add_parser("install", help="打开安装器页面，上传应用签名安装")
    install.add_argument("--dry-run", action="store_true", help="只检查环境并打印步骤")
    install.add_argument("--offline", action="store_true", help="dry-run 时跳过网络探测")
    install.add_argument("--terminal", action="store_true", help="用终端交互，不打开引导页面")
    install.set_defaults(func=_cmd_install)

    refresh = sub.add_parser("refresh", help="打开页面续签已安装应用")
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
    try:
        ensure_command_aliases()
        parser = build_parser()
        args = parser.parse_args(argv)
        if not hasattr(args, "func"):
            return _cmd_open(args)
        return args.func(args)
    except KeyboardInterrupt:
        _say("\n已取消。重新输入 seal，或跑安装行修复："
             f"{_install_line()}")
        return 130
    except Exception as exc:
        _say(f"启动失败：{exc}。删掉 a-Shell 后台重开输入 seal，"
             f"或跑安装行修复：{_install_line()}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
