# 发布托管方案

发布产物只有三个文件加 Seal IPA：
`install.sh`、`seal-installer.tar.gz`、`manifest.json`（签名清单）、
未签名 `Seal-<版本>.ipa`。打包工具 `scripts/build_release.py`
一次生成前三者并自检签名；Seal IPA 由 Seal 发版流程产出。

## 托管选项

### A. GitHub Release（推荐起步）

- 安装脚本、安装包、清单、Seal IPA 都放 Seal 仓库的 Release 资产，
  或单独建 `seal-installer` 仓库放安装器三件套。
- 优点：零成本、https、国内可达性一般但清单支持多镜像，
  后续可加镜像源而不换信任链（签名在清单里，镜像不可信也安全）。
- 注意：Release 资产地址带版本号，install.sh 里的固定地址
  每次发版要指向新版本；清单地址要稳定，适合放
  `releases/latest/download/manifest.json` 这类稳定路径，
  但序号防回滚靠清单内 sequence，不靠地址。
- 已发布版本不删除重建；修复发新版本、序号递增。

### B. 自有域名 + 对象存储/CDN

- 优点：国内速度好、地址完全可控、可做多镜像。
- 成本：域名、存储、CDN 费用与维护；Seal 官网已弃用，
  新增域名要 MJ 拍板。

### C. GitHub Pages

- 适合 install.sh 与 manifest.json 这种小文件稳定地址，
  大文件（tarball/IPA）仍走 Release 或镜像。
- 注意：Pages 仓库内容公开，发布私钥绝不能进仓库。

推荐组合：**Pages 放 install.sh + manifest.json（稳定地址），
Release 放 tarball + Seal IPA（版本化资产），清单里写多镜像。**
信任不依赖托管方：install.sh 内嵌安装包哈希，
清单 Ed25519 签名，IPA 哈希在签名清单里。

## 发布密钥

- `scripts/build_release.py keygen` 生成 Ed25519 私钥（0600），
  公钥注入安装包 config 与清单校验。
- 私钥离线保管（密码管理器/离线介质），不进任何仓库、不进 CI 明文。
- 轮换：新密钥签新清单，旧安装器靠序号与过期时间自然淘汰；
  紧急吊销靠发新版安装器内嵌新公钥。

## 发版流程

1. Seal 发版产出未签名 IPA，记录版本/build。
2. 上传 IPA 到镜像，拿到 https 地址。
3. `build_release.py build` 注入清单地址、公钥、序号，
   生成 tarball、install.sh、签名 manifest.json 并自检。
4. 上传三件套到托管，验证安装行在 a-Shell mini 可跑。
5. 序号每次递增，清单过期时间默认 90 天，到期前重签。
