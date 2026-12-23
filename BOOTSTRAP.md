# Bootstrap 状态交接设计

安装器装好原生 Seal 后，要把配对、证书和账号状态交给 Seal，
让用户打开 Seal 时已经登录、已配对、证书就位。
本文基于对 Seal 源码的审计（账号/证书/配对存储格式、现有导入入口、
自签名身份规则），落地前以 Seal 最终提交版再核对一次。

## 原则

- 不改 Seal 的存储模型。导入器把包内状态分别写入现有的
  `ProtectedAccountRepository`、`KeychainVault`、`PairingStore`、
  `SigningPreferenceStore` 和 anisette store。
- 包内含 Apple ID 会话、证书私钥、配对私钥，可能含密码，
  绝不能明文放在 Documents（Seal 开了文件共享，Documents 可见）。
- 身份必须对齐：Seal 签成 `com.mjorb.seal.<TeamID>`，扩展签成
  `com.mjorb.seal.<TeamID>.LiveActivity`，扩展共享主描述文件。

## 包与密钥

- 安装器通过 house_arrest 把包写到 Seal Documents 根目录：
  `SealBootstrap.sealbootstrap`。不复用现有配对收件箱文件名。
- 包体用随机 32 字节 AES-GCM 密钥加密，文件只含信封：
  `{ version, packageID, createdAt, expiresAt, sealedBox }`。
- 密钥不落 Documents。安装器写完包后打开
  `seal://bootstrap?package=<packageID>&key=<base64url 密钥>`，
  Seal 捕获后存入 Keychain 专用条目
  （service `com.mjorb.seal.bootstrap`，account 为 packageID），
  导入完成立即删密钥和包。
- 包有效期 30 分钟。过期、packageID 不匹配、解密失败超限都删包，
  提示回安装器重新交接。
- 已消费 packageID 记录防重放；导入中途进程被杀，重启后能续跑。

## 包内明文字段

与 Seal 现有类型一一对应，避免 Seal 侧字段翻译：

- `version`、`packageID`、`createdAt`、`expiresAt`
- `target`：bundleIdentifier、originalBundleIdentifier、teamID、
  certificateSerialNumber、provisioningProfileUUID、deviceUDID、
  sealVersion、sealBuild
- `account.record`：AppleAccountRecord 全部字段；
  certificateSerialNumber 与 selectedCertificateSerialNumber
  都填安装器证书 serial，status = verified
- `account.secret`：AccountSecret 全部字段；certificateP12 与
  certificateP12BySerial[归一化 serial] 都填同一份无口令 P12
- `account.active`：是否设为当前账号
- `pairing`：plistBase64（RemotePairing XML plist，含
  public_key/private_key/identifier，有则含 alt_irk）、
  deviceUDID、hostAltIRKHex、validatedAt
- `anisette`：identifier、remoteProvisioning、selectedServerID，
  可空；clientInfo 与 Seal 不一致时整段丢弃
- `identity`：扩展 Bundle ID、扩展 profile UUID、App ID 列表，
  仅作对账和日志

密码交接：Seal 现有行为是保存密码以便 authToken 失效时自动重登。
安装器把密码放进加密一次性包，交接后 CLI 侧删除，
Seal 才能做到装好即长期可用。不交接则 authToken 过期后
用户要在 Seal 里重新验证一次。

## Seal 侧最小新增逻辑

新增文件：

- `Seal/Infrastructure/Bootstrap/BootstrapPackage.swift`
  信封与明文载荷类型、解密、过期与目标对账纯函数
- `Seal/Infrastructure/Bootstrap/BootstrapImporter.swift`
  actor，单飞执行导入
- `Seal/Infrastructure/Bootstrap/BootstrapKeyStore.swift`
  一次性密钥 Keychain 存取

改动现有文件：

- `AppConfiguration.swift`：加 `Paths.bootstrapFile`
- `AppContainer.swift`：构造 BootstrapImporter 并注入
- `RootTabView.swift`：在现有唯一 onOpenURL 里加 seal://bootstrap 分支
- `SettingsViewModel.swift`：load() 开头 await bootstrap 导入
- `AppsRootView.swift`：导入排到 syncSelfRecordOnLaunch() 之前
- `PairingStore.swift`：归一化保留合法 alt_irk（现有缺口）
- `OperationCoordinator.swift`：加 importingBootstrap 冲突类

## 导入事务顺序

1. 读包、解密、校验版本/过期/packageID。
2. 与运行包对账：Bundle ID、签名 Team、CMS signer serial、
   profile UUID 任一不符拒绝导入并删包。
3. 冲突检查：同账号同团队走合并；不同账号/团队或配对 UDID
   不同，停下来让用户确认，绝不静默覆盖。
4. 先 keychain.save(secret)，再 accountRepository.save(record)，
   再 setActiveAccountID。顺序与现有添加账号一致。
5. 配对导入 PairingStore，并种子化
   SealPhonePairingHost.mobiledevicepairing 与 host altIRK，
   否则 Seal 以后重新手机配对会换主机身份。
6. anisette 段合法才写；clientInfo 不匹配整段跳过。
7. 记录已消费 packageID，删包和密钥，写脱敏日志，刷新并验证
   配对通道；验证拿到 UDID 后才 markValidated，不伪造状态。

## 安装器签名时必须对齐的细节

- Info.plist：CFBundleIdentifier 改映射值；ALTBundleID 写原始 ID；
  ALTDevicePairingString 写占位符；删 DTXcode/DTXcodeBuild；
  SealOriginalBundleIdentifier 保留原值。
- URL scheme：保留 seal、sidestore，追加
  com-mjorb-seal-<teamid>（点换横线）。
- UTI 标记：追加 com.mjorb.seal.installed-app 与
  com.mjorb.seal.installed.<映射ID小写>。
- Entitlements：Seal 本体只有 application-identifier、
  com.apple.developer.team-identifier、get-task-allow；
  无 App Group，不注册 group，不写 ALTAppGroups；
  无 keychain-access-groups，默认组即 application-identifier。
- 描述文件自检：team、bundle ID、过期时间、证书 serial、
  设备 UDID 五项与 Seal 的 ProvisioningProfileBinding 一致。
- 版本字段不改写，主 App 与扩展版本同步。

## 安装器侧实现状态

- 签 Seal 本体自动交接：官方记录与用户上传的 Seal IPA
  （原始 ID `com.mjorb.seal` 或带 Team 后缀）都认，
  普通上传包不交接。签名身份/Info.plist 改写走 Seal 规则。
- 生成前校验证书/账号会话/配对/团队/UDID/描述文件齐全，
  缺任一不写半截包，明说交接没完成。
- house_arrest 先 VendContainer 写
  `Documents/SealBootstrap.sealbootstrap`，失败退
  VendDocuments 写 Documents 根；写后回读逐字节核对，
  一致才报 ready。
- 页面流程不自动打开：完成抽屉与已安装 Seal 操作页给
  「打开 Seal 完成交接」按钮，点开
  `seal://bootstrap?package=&key=` 一次性密钥（30 分钟
  过期后按钮禁用/不下发）；终端流程保持自动打开。
- 交接失败（写包/回读/状态不全）整轮仍报 Seal 已安装，
  但结果标 failed 并明说原因与重试路径，不假装已交接。

## 待真机验证

1. house_arrest 写 Seal Documents 的路径形态与未首启时目录是否存在。
2. seal://bootstrap 在协议未同意、冷启动、后台三种状态下密钥捕获。
3. 不交接 anisette 时 authToken 在 Seal 首次门户请求是否顺利。
4. 共享主 profile 签 LiveActivity 在 iOS 27 的安装与显示。
5. 覆盖安装已有 Seal 数据的合并/拒绝/回滚路径。
