# 第三方核心来源

`seal_installer/vendor/baristore/` 的下层协议核心源自
[BariStore](https://github.com/barismd/BariStore)（MIT License），
复用 commit `73a2bd8`，上游版本 1.4.4。
完整许可文本见 `LICENSES/BariStore-MIT.txt`。

## 复用范围

只复用下层协议模块：

- 基础层：state / log / ashell / held / http / crypto / srp / der
- 配对：pairing/*
- 设备通道：device/*（不含 jit / jsjit）
- Apple 登录与门户：apple/*
- IPA 签名：sign/*

裁掉的部分：商店、软件源、新闻、图标、LiveContainer、JIT、
企业证书、旧版本迁移、BariStore 自更新、多语言与原页面。

## Seal 侧修改

- 状态目录 `.baristore` → `.seal`，日志 `baristore.log` → `installer.log`
- 环境变量 `BARISTORE_*` → `SEAL_INSTALLER_*`
- 用户可见名称 BariStore → Seal（配对显示名、证书主体、App Group 名等）
- 删除旧 BariStore 配对文件接管逻辑
- 删除 sign/bundle.py 的 JIT 扫描、图标提取/替换、LiveContainer 副本逻辑
- 包 `__init__.py` 改为 Seal 安装器语境，保留来源说明

编排层（安装流程、命令、页面、状态交接）为 Seal 自有代码，
不复用 BariStore 的 app.py / store.py / web.py / main.py。

## 其他第三方

- `cryptography`：a-Shell 自带，Apache-2.0 OR BSD-3-Clause。
- `vendor/baristore/certs/`：Apple 公共 CA 证书，用于 TLS 信任与
  代码签名链补齐，来源为 Apple PKI。
- a-Shell / a-Shell mini：宿主应用，BSD 许可，Seal 不分发其代码。
