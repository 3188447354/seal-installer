"""安装状态机步骤定义。核心引擎按此顺序执行，每步可重试、可诊断。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Step:
    step_id: str
    title: str
    detail: str


INSTALL_STEPS: tuple[Step, ...] = (
    Step("doctor", "环境检查", "宿主、Wi-Fi、回环 VPN、存储空间"),
    Step("pair", "设备配对", "开发者模式里与本机配对，保存配对记录"),
    Step("login", "Apple ID 登录", "anisette + SRP 登录 + 双重认证，密码不保存"),
    Step("download", "下载 Seal", "按签名清单下载 IPA 并校验 SHA-256"),
    Step("portal", "证书与描述文件", "复用已有证书，注册 App ID，获取描述文件"),
    Step("sign", "签名", "按 com.mjorb.seal.<TeamID> 身份签名主 App 与扩展"),
    Step("install", "安装", "AFC 上传 + installation_proxy 安装，保留已有数据"),
    Step("handoff", "状态交接", "迁移包放入 Seal bootstrap inbox"),
    Step("open", "打开 Seal", "验证安装结果并打开 Seal"),
)


def render_plan() -> str:
    lines = ["Seal 安装步骤："]
    for index, step in enumerate(INSTALL_STEPS, start=1):
        lines.append(f"{index}. {step.title}（{step.step_id}）：{step.detail}")
    return "\n".join(lines)
