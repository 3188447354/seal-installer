"""安装状态机步骤定义。简洁优先：只留真正干活的步。

环境检查（doctor）只在「检查设备连接」独立入口跑，签名/续签
由配对步的 Wi-Fi+回环硬门槛把关，不重复探测；准备安装包并入
门户步；续签快路门户只取新描述文件，嵌回包重签重装。
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Step:
    step_id: str
    title: str
    detail: str


INSTALL_STEPS: tuple[Step, ...] = (
    Step("pair", "连接本机", "用已存配对记录连接这台手机"),
    Step("login", "登录 Apple ID", "密码只用来登录，不保存"),
    Step("portal", "准备证书", "证书与描述文件"),
    Step("sign", "签名", "用你的 Apple ID 给应用签名"),
    Step("install", "安装到手机", "保留已有数据"),
    Step("handoff", "交接状态", "把账号、证书和配对交到 Seal"),
    Step("open", "完成", "确认装好"),
)

#: 独立入口的步（不进签名轨道）。
DOCTOR_STEP = Step("doctor", "检查环境", "Wi-Fi、回环 VPN、存储空间")


def render_plan() -> str:
    lines = ["安装步骤："]
    for index, step in enumerate(INSTALL_STEPS, start=1):
        lines.append(f"{index}. {step.title}（{step.step_id}）：{step.detail}")
    return "\n".join(lines)
