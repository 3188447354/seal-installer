# Seal 命令行安装器规格

## 目标

用户手机上没有 Seal 时，只靠 App Store 的 a-Shell mini、回环 VPN
（Clash Mi / LocalDevVPN 等）和一条命令，把原生 Seal 签名并安装到手机。
Seal 过期打不开时，回到 a-Shell mini 用同一条命令救援。

不做软件源、不做任意 IPA 管理、不做 JIT。底层引擎即使具备这些潜力，
产品范围只服务一个目标：把 Seal 装进手机，并把状态完整交接给原生 Seal。

## 用户流程

1. App Store 安装 a-Shell mini 和 Clash Mi，导入回环配置并连接。
2. 在 a-Shell mini 执行安装行，得到 `mjorb` 命令（旧名 `seal` 兼容）。
3. 输入 `mjorb`（先自更新，再打开安装器页面）。
4. 按引导完成：环境检查 → 设备配对 → Apple ID 登录与双重认证 →
   下载 Seal IPA 并校验 → 签名 → 安装 → 状态交接 → 打开 Seal。

## 命令

| 命令 | 作用 |
| --- | --- |
| `mjorb` | 自更新后打开安装器页面 |
| `mjorb install` | 安装或覆盖安装原生 Seal |
| `mjorb refresh` | Seal 过期时重新签名安装 |
| `mjorb doctor` | 检查宿主、Wi-Fi、回环、配对端口、存储 |
| `mjorb log` | 查看/导出诊断日志 |
| `mjorb update` | 更新安装器本身（签名校验后替换） |
| `mjorb plan` | 打印安装步骤（调试用） |
| `mjorb version` | 版本 |

## 身份规则（必须与原生 Seal 对齐）

- Seal 原始 Bundle ID：`com.mjorb.seal`
- 正式签名身份：`com.mjorb.seal.<TeamID>`
- 扩展身份：`com.mjorb.seal.<TeamID>.<扩展后缀>`
- 扩展默认共享主描述文件；能力不兼容（扩展请求主 App 未声明的
  entitlement，或能力读不出来）时才单独申请 App ID。
- 安装器与原生 Seal 共用同一张证书、同一份配对记录、同一套 App ID
  分配记录。任何一边不得擅自申请新证书顶掉另一边。

## 状态交接

安装完成后，安装器通过 house_arrest 把加密的一次性迁移包放进 Seal 的
Documents/SealBootstrap.sealbootstrap，解密密钥经 seal://bootstrap
一次性交给 Seal 并存入 Keychain，导入后立即删除包和密钥。
详细设计见 BOOTSTRAP.md。包内容包括：

- 配对记录
- 证书与私钥
- Team、App ID、描述文件信息
- 安装身份（Bundle ID、版本、到期时间）
- Apple 会话（可迁移时）

原生 Seal 首次启动检测 inbox，校验后导入并删除迁移包。
目标：用户打开 Seal 后账号已登录、设备已配对、证书已就位，
不用再登录、再配对。

Apple ID 密码永不保存，只做 SRP 登录证明。

## 安全要求

- Seal IPA 只从签名清单下载：清单含版本、最低 iOS、大小、SHA-256
  和多个镜像地址；下载后先验大小与哈希，再进入签名。
- 安装器自更新必须验签名，不从分支 HEAD 直接拉代码替换。
- 敏感状态文件权限 0600、原子写入；日志脱敏，永不记录密码、
  会话令牌、私钥。
- 本地引导页面只监听 127.0.0.1，地址带随机密钥，拒绝 DNS rebinding。
- anisette 服务器永不接触 Apple ID；服务器列表可配置。

## 限制

- 第一版要求 iOS 27+、Wi-Fi、开发者模式、回环 VPN。
- 原生 Seal 占 1 个免费签名名额，7 天续签；a-Shell mini 不占名额。
- 免费名额已满时只提示用户，不替用户删除任何 App。
- a-Shell 切后台会被系统停掉，安装过程需保持前台；
  配对切到系统设置时用画中画保活。

## 验收标准

一台没装 Seal 的手机，只靠 a-Shell mini、回环 VPN 和一条命令：

1. 装好 Seal 并能打开；
2. 打开后账号已登录、设备已配对、证书已就位，能直接签名续签；
3. Seal 过期后，再用同一条命令能救回来，数据不丢；
4. 全程不需要电脑，不需要预先装任何自签工具。
