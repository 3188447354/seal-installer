"""安装状态机步骤定义。核心引擎按此顺序执行，每步可重试、可诊断。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Step:
    step_id: str
    title: str
    detail: str


INSTALL_STEPS: tuple[Step, ...] = (
    Step("doctor", "检查环境", "Wi-Fi、回环 VPN、存储空间"),
    Step("pair", "配对本机", "在开发者模式里与这台手机配对"),
    Step("login", "登录 Apple ID", "密码只用来登录，不保存"),
    Step("download", "准备安装包", "下载并校验，或读取你上传的包"),
    Step("portal", "准备证书", "证书、应用标识与描述文件"),
    Step("sign", "签名", "用你的 Apple ID 给应用签名"),
    Step("install", "安装到手机", "保留已有数据"),
    Step("handoff", "交接状态", "把账号与配对交给 Seal"),
    Step("open", "打开 Seal", "确认装好并打开"),
)


def render_plan() -> str:
    lines = ["Seal 安装步骤："]
    for index, step in enumerate(INSTALL_STEPS, start=1):
        lines.append(f"{index}. {step.title}（{step.step_id}）：{step.detail}")
    return "\n".join(lines)
