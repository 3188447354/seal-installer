# 首次发布清单

MJ 已批准两个都推进。发布动作（建仓库、开 Pages、发 Release）
执行前再给 MJ 确认一次；本清单是执行顺序。

## 托管布局（推荐）

- GitHub Pages（稳定地址）：`install.sh`、`manifest.json`、`index.html`
  - 地址形态：`https://3188447354.github.io/seal-installer/`
- GitHub Release（版本化资产）：`seal-installer.tar.gz`、`Seal-<版本>.ipa`
  - 地址形态：`https://github.com/3188447354/seal-installer/releases/download/v<版本>/...`
- 清单里 IPA 与 tarball 可写多个镜像，信任靠签名不靠托管。

## 步骤

1. 生成发布密钥：
   `scripts/build_release.py keygen --private-key <离线位置>/seal-release-key.pem`
   私钥给 MJ 备份保管，不进仓库、不进 CI。
2. Seal 发版产出未签名 IPA（含 bootstrap 导入器的版本），
   记录版本/build，上传 Release 资产拿到 https 地址。
3. 打包：
   `scripts/build_release.py build --version 0.1.0 --sequence 1
     --base-url https://3188447354.github.io/seal-installer
     --manifest-url https://3188447354.github.io/seal-installer/manifest.json
     --ipa Seal-<版本>.ipa --ipa-version <版本> --ipa-build <build>
     --ipa-url <Release 资产地址>
     --private-key <离线位置>/seal-release-key.pem --out dist`
   tarball 放 Release 时加 `--tarball-url <Release 资产地址>`，
   install.sh 与清单会指向该地址，哈希校验不变。
4. 上传 dist/install.sh、dist/manifest.json、site/index.html 到 Pages；
   dist/seal-installer.tar.gz 到 Release（或 Pages 同目录）。
5. 自检：curl 安装行、校验 manifest 签名、a-Shell mini 实跑
   `mjorb doctor` 与 `mjorb install --dry-run`。
6. 真机验收：无 Seal 手机全流程 + 过期救援。

## 待 MJ 确认

- 仓库名 `seal-installer` 是否可以，公开还是私有
  （Pages 与 Release 资产下载需要公开，或另配镜像）。
- 发布私钥备份方式。
