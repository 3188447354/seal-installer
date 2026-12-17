"""发布配置：由发布流程在打包时注入，生产环境不接受环境变量覆盖。

清单地址与发布公钥未注入时，`mjorb install` 会明确提示并停止，
不会在没有签名信任链的情况下让用户输入 Apple ID 密码。
"""

from __future__ import annotations

# 签名清单镜像地址（https），发布时注入。
MANIFEST_URLS: tuple[str, ...] = ()

# Ed25519 发布公钥（base64 原始 32 字节），发布时注入。
RELEASE_PUBLIC_KEY_B64: str | None = None

# 清单序号下限（防回滚），随安装器版本递增。
MIN_MANIFEST_SEQUENCE = 0
