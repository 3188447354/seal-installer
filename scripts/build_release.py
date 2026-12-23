#!/usr/bin/env python3
"""Seal 安装器发布打包：注入配置、打 tarball、生成签名清单。

发布信任链（SECURITY.md）：
- 安装包与清单用 Ed25519 发布密钥签名，序号防回滚，清单带失效时间。
- install.sh 注入固定版本地址与安装包 SHA-256，生产不接受环境覆盖。
- 私钥只从本地文件读取，永不写进产物；keygen 生成后请离线保管。

用法：
  build_release.py keygen --private-key release-key.pem
  build_release.py build --version 0.1.0 --sequence 1 \
      --base-url https://example.com/seal-installer \
      --manifest-url https://example.com/seal-installer/manifest.json \
      --ipa Seal.ipa --ipa-version 1.2.0 --ipa-build 120 \
      --ipa-url https://example.com/seal/Seal-1.2.0.ipa \
      --private-key release-key.pem --out dist
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import shutil
import sys
import gzip
import plistlib
import tarfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from seal_installer.release import canonical_json, verify_signed_manifest  # noqa: E402

PACKAGE_PATHS = [
    "seal_installer",
    "bin",
    "LICENSES",
    "SPEC.md",
    "SECURITY.md",
    "BOOTSTRAP.md",
    "VENDOR.md",
    "README.md",
]


def _load_private_key(path: Path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    data = path.read_bytes()
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except ValueError:
        raw = base64.b64decode(data.strip(), validate=True)
        key = Ed25519PrivateKey.from_private_bytes(raw)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("发布私钥必须是 Ed25519")
    return key


def _public_b64(key) -> str:
    from cryptography.hazmat.primitives import serialization

    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode("ascii")


def cmd_keygen(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    path = Path(args.private_key)
    if path.exists():
        raise SystemExit(f"私钥文件已存在，拒绝覆盖：{path}")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    print(f"私钥已写入 {path}（0600）。请离线保管，不要提交到任何仓库。")
    print(f"发布公钥（base64）：{_public_b64(key)}")
    return 0


def _check_https(url: str, what: str) -> None:
    if not url.startswith("https://") or "example.invalid" in url:
        raise SystemExit(f"{what} 必须是正式 https 地址：{url}")


def _inject_config(staging: Path, manifest_urls: list[str], public_b64: str, sequence: int) -> None:
    config = staging / "seal_installer" / "config.py"
    text = config.read_text(encoding="utf-8")
    urls_literal = "(" + ", ".join(json.dumps(u) for u in manifest_urls) + ("," if len(manifest_urls) == 1 else "") + ")"
    text = text.replace("MANIFEST_URLS: tuple[str, ...] = ()", f"MANIFEST_URLS: tuple[str, ...] = {urls_literal}")
    text = text.replace("RELEASE_PUBLIC_KEY_B64: str | None = None", f"RELEASE_PUBLIC_KEY_B64: str | None = {json.dumps(public_b64)}")
    text = text.replace("MIN_MANIFEST_SEQUENCE = 0", f"MIN_MANIFEST_SEQUENCE = {sequence}")
    if "example.invalid" in text or "MANIFEST_URLS: tuple[str, ...] = ()" in text:
        raise SystemExit("config.py 注入失败")
    config.write_text(text, encoding="utf-8")


def _make_tarball(staging: Path, out: Path, version: str) -> str:
    files: list[Path] = []
    for path in sorted(staging.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
            files.append(path)
    with out.open("wb") as raw, gzip.GzipFile(
        filename="", mode="wb", compresslevel=9, fileobj=raw, mtime=0
    ) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for path in files:
            arcname = f"seal-installer-{version}/" + str(path.relative_to(staging))
            info = tar.gettarinfo(str(path), arcname)
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with path.open("rb") as handle:
                tar.addfile(info, handle)
    return hashlib.sha256(out.read_bytes()).hexdigest()


def _ipa_extensions(ipa: Path) -> list[str]:
    """从 IPA 读扩展原始 Bundle ID，写进签名清单供安装器核对。"""
    extensions = []
    with zipfile.ZipFile(ipa) as archive:
        for name in archive.namelist():
            if "/PlugIns/" in name and name.endswith(".appex/Info.plist"):
                info = plistlib.loads(archive.read(name))
                bundle_id = info.get("CFBundleIdentifier")
                if isinstance(bundle_id, str) and bundle_id:
                    extensions.append(bundle_id)
    return sorted(extensions)


def cmd_build(args: argparse.Namespace) -> int:
    _check_https(args.base_url, "base-url")
    for url in args.manifest_url:
        _check_https(url, "manifest-url")
    for url in args.ipa_url:
        _check_https(url, "ipa-url")
    tarball_url = args.tarball_url or (args.base_url.rstrip("/") + "/seal-installer.tar.gz")
    _check_https(tarball_url, "tarball-url")
    if args.sequence < 1:
        raise SystemExit("sequence 必须 >= 1 且单调递增")
    ipa = Path(args.ipa)
    if not ipa.is_file():
        raise SystemExit(f"Seal IPA 不存在：{ipa}")
    key = _load_private_key(Path(args.private_key))
    public_b64 = _public_b64(key)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    staging = out / ".staging"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        for rel in PACKAGE_PATHS:
            src = ROOT / rel
            dst = staging / rel
            if src.is_dir():
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            elif src.is_file():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            else:
                raise SystemExit(f"打包缺少文件：{rel}")
        _inject_config(staging, args.manifest_url, public_b64, args.sequence)
        tarball = out / "seal-installer.tar.gz"
        tarball_sha = _make_tarball(staging, tarball, args.version)
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    # Pages 镜像：真机 github.com release 下载常被掐，清单同目录
    # 放一份 base64 文本镜像（快照推送拒二进制、文本可以），
    # 发布时与 install.sh/manifest.json 一起拷到仓库根目录。
    # 安装器下载后解码并照常验清单 SHA，镜像不增加信任面。
    mirror_b64 = base64.encodebytes(tarball.read_bytes())
    (out / "seal-installer.tar.gz.b64").write_bytes(mirror_b64)

    install_sh = (ROOT / "scripts" / "install.template.sh").read_text(encoding="utf-8")
    install_sh = install_sh.replace("https://example.invalid/seal-installer", args.base_url.rstrip("/"))
    install_sh = install_sh.replace('EXPECTED_SHA=""', f'EXPECTED_SHA="{tarball_sha}"')
    install_sh = install_sh.replace('TARBALL="$BASE/seal-installer.tar.gz"', f'TARBALL="{tarball_url}"')
    if "example.invalid" in install_sh or tarball_sha not in install_sh:
        raise SystemExit("install.sh 注入失败")
    (out / "install.sh").write_text(install_sh, encoding="utf-8")

    ipa_bytes = ipa.read_bytes()
    manifest = {
        "schema": 1,
        "sequence": args.sequence,
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=args.expires_days)).isoformat(),
        "installer": {
            "version": args.version,
            "tarball_url": tarball_url,
            "tarball_sha256": tarball_sha,
            "tarball_size": tarball.stat().st_size,
        },
        "releases": [
            {
                "version": args.ipa_version,
                "build": args.ipa_build,
                "min_ios": args.min_ios,
                "bundle_id": "com.mjorb.seal",
                "size": len(ipa_bytes),
                "sha256": hashlib.sha256(ipa_bytes).hexdigest(),
                "urls": args.ipa_url,
                "extensions": _ipa_extensions(ipa),
            }
        ],
    }
    signature = key.sign(canonical_json(manifest))
    envelope = {
        "manifest": manifest,
        "key_id": args.key_id,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    manifest_text = json.dumps(envelope, ensure_ascii=False, indent=2)
    # 自检：签名、序号、清单解析都必须通过才算发布成功
    verified = verify_signed_manifest(
        manifest_text, base64.b64decode(public_b64), min_sequence=args.sequence
    )
    from seal_installer.manifest import parse_manifest

    parse_manifest(verified)
    (out / "manifest.json").write_text(manifest_text + "\n", encoding="utf-8")

    print(f"安装包：{tarball}（{tarball.stat().st_size} 字节，sha256 {tarball_sha}）")
    print(f"安装行：curl -fsSL {args.base_url.rstrip('/')}/install.sh | sh")
    print(f"签名清单：{out / 'manifest.json'}（sequence {args.sequence}）")
    print(f"发布公钥：{public_b64}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Seal 安装器发布打包")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="生成 Ed25519 发布密钥")
    keygen.add_argument("--private-key", required=True)
    keygen.set_defaults(func=cmd_keygen)

    build = sub.add_parser("build", help="打包并生成签名清单")
    build.add_argument("--version", required=True, help="安装器版本")
    build.add_argument("--sequence", type=int, required=True, help="清单序号，单调递增")
    build.add_argument("--base-url", required=True, help="安装脚本与安装包的 https 托管地址")
    build.add_argument("--manifest-url", action="append", required=True, help="清单镜像地址，可重复")
    build.add_argument("--ipa", required=True, help="未签名 Seal IPA 路径")
    build.add_argument("--ipa-version", required=True)
    build.add_argument("--ipa-build", type=int, required=True)
    build.add_argument("--min-ios", default="17.4")
    build.add_argument("--ipa-url", action="append", required=True, help="Seal IPA 镜像地址，可重复")
    build.add_argument("--tarball-url", help="安装包 https 地址，默认 base-url 下")
    build.add_argument("--private-key", required=True)
    build.add_argument("--key-id", default="seal-release-1")
    build.add_argument("--expires-days", type=int, default=90)
    build.add_argument("--out", default="dist")
    build.set_defaults(func=cmd_build)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
