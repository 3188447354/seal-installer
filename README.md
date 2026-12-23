# Seal 命令行安装器

在 a-Shell mini 里用一条 `seal` 命令，把原生 Seal 签名并安装到手机。只输 `seal` 会先自更新再打开。
解决首次安装的鸡生蛋问题：不需要电脑，不需要预先装任何自签工具。

规格见 [SPEC.md](SPEC.md)，安全门槛见 [SECURITY.md](SECURITY.md)，
状态交接设计见 [BOOTSTRAP.md](BOOTSTRAP.md)。

## 当前状态

- [x] 工程骨架与 `seal` 命令入口
- [x] `seal doctor` 环境检查（宿主/Wi-Fi/回环/端口/存储）
- [x] Seal IPA 清单解析、镜像下载、SHA-256 校验（大小上限、同域名重定向）
- [x] Ed25519 签名清单验签（序号防回滚、过期拒绝）
- [x] 签名身份规则（与原生 Seal 对齐：`com.mjorb.seal.<TeamID>`、
      扩展共享主描述文件、Info.plist/URL scheme/UTI 标记改写）
- [x] 加密保险库（PBKDF2 + AES-256-GCM）；配对记录、Apple 会话、
      anisette 身份、签名私钥只进保险库或内存，vendor 明文写被拦截迁移
- [x] a-Shell 安装脚本模板（带校验、失败回滚）
- [x] 下层协议核心抽取到 vendor（配对/设备通道/Apple 登录/门户/签名，
      源自 BariStore MIT，见 VENDOR.md；商店/JIT/LiveContainer 已裁掉）
- [x] 安装编排层（doctor→配对→登录→下载→门户→签名→安装→交接→打开，
      含 `seal refresh` 描述文件快捷刷新；回调接口供命令行与后续本地页面共用）
- [x] 交接包生成侧（AES-GCM 一次性加密包 + 无口令 P12 + `seal://bootstrap`；
      签 Seal 本体——含用户上传的 Seal IPA，按 Bundle ID 识别——自动生成，
      house_arrest 写 Seal Documents 并回读核对，引导页「打开 Seal 完成交接」
      按钮交付一次性密钥；交接失败明说，不假装成功）
- [ ] 原生 Seal bootstrap 导入（Seal 侧未实现，见 BOOTSTRAP.md）
- [x] 本地引导页面（127.0.0.1 一次性会话、CSRF/CSP、最小 API、
      配对码画中画保活；a-Shell 内默认页面，--terminal 走终端）
- [x] 发布打包工具（scripts/build_release.py：注入配置、打 tarball、
      生成签名清单并自检；方案见 RELEASE.md）
- [ ] 发布托管定案与首次发布（清单地址与发布公钥未注入，
      `seal install` 会明确提示并停止，不会先要 Apple ID 密码）
- [ ] 真机验收（配对、登录 2FA、证书/App ID、共享描述文件签扩展、
      house_arrest 交接、过期救援）

## 开发

本机系统 Python 没有 cryptography，用虚拟环境跑测试：

```sh
/tmp/seal-installer-venv/bin/python -m unittest discover -s tests -v
./bin/seal doctor --offline
./bin/seal plan
./bin/seal install --dry-run --offline
```

运行环境是 a-Shell mini 自带 Python 3.13 + cryptography 3.4.8；
核心代码只依赖标准库与 cryptography，不 pip 安装任何包，不用新 API。
