#!/bin/sh
# Seal 命令行安装器安装行（在 a-Shell / a-Shell mini 里运行）：
#   curl -fsSL <安装地址>/install.sh | sh
# 把程序包放到 ~/Documents/.seal/app，mjorb 命令（旧名 seal 兼容）
# 放到 ~/Documents/bin/。
#
# a-Shell 注意：sh 无 -c 时是 dash，管道脚本照常运行；不要用 cd
# （终端会停在那个目录），不要用 exit（可能关掉 a-Shell 窗口），
# 不要用 python3 -c（ios_system 会重新拆分参数）。

if [ "$TERM_PROGRAM" != "a-Shell" ]; then
  echo "Seal 安装器需要在 a-Shell 或 a-Shell mini 里运行（App Store 免费下载）。"
  echo "打开 a-Shell mini 后运行这一行："
  echo "  curl -fsSL https://3188447354.github.io/seal-installer/install.sh | sh"
else
  DOCS="$HOME/Documents"
  # 发布时由发布流程注入固定版本地址与哈希；生产环境不接受环境变量覆盖。
  BASE="https://3188447354.github.io/seal-installer"
  TARBALL="https://github.com/3188447354/seal-installer/releases/download/v0.1.47/seal-installer.tar.gz"
  EXPECTED_SHA="08684d8f822f05d9331966aa71e6a06f458efcebf5d429590220feb575229459"
  APP="$DOCS/.seal/app"
  WORK="$DOCS/.seal/install"
  ok=1

  rm -rf "$WORK"
  if ! mkdir -p "$WORK" "$DOCS/bin" 2>/dev/null; then
    echo "无法写入 $DOCS。"
    ok=0
  fi

  if [ "$ok" = 1 ]; then
    echo "正在下载 Seal 安装器..."
    curl -fsSL -o "$WORK/seal-installer.tar.gz" "$TARBALL" || {
      echo "下载失败：检查网络后重新运行这一行。"
      ok=0
    }
  fi

  # 校验下载包。正式发布时 EXPECTED_SHA 由发布清单注入；
  # 找不到任何校验工具时拒绝安装，不裸奔。
  if [ "$ok" = 1 ] && [ -n "$EXPECTED_SHA" ]; then
    actual=""
    if command -v sha256sum >/dev/null 2>&1; then
      actual=$(sha256sum "$WORK/seal-installer.tar.gz" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
      actual=$(shasum -a 256 "$WORK/seal-installer.tar.gz" | awk '{print $1}')
    elif command -v openssl >/dev/null 2>&1; then
      actual=$(openssl dgst -sha256 "$WORK/seal-installer.tar.gz" | awk '{print $NF}')
    elif command -v python3 >/dev/null 2>&1; then
      # a-Shell mini 没有 sha256sum/shasum/openssl，用自带 python3 算。
      printf '%s\n' 'import hashlib,sys' 'print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' > "$WORK/sha256.py"
      actual=$(python3 "$WORK/sha256.py" "$WORK/seal-installer.tar.gz")
    fi
    if [ -z "$actual" ]; then
      echo "找不到 SHA-256 校验工具，拒绝安装未校验的包。"
      ok=0
    elif [ "$actual" != "$EXPECTED_SHA" ]; then
      echo "安装包校验失败（SHA-256 不一致），拒绝安装。"
      ok=0
    fi
  fi

  if [ "$ok" = 1 ]; then
    tar -xzf "$WORK/seal-installer.tar.gz" -C "$WORK" || {
      echo "安装包损坏：重新运行这一行。"
      ok=0
    }
  fi

  SRC=""
  if [ "$ok" = 1 ]; then
    for d in "$WORK"/*/seal_installer "$WORK"/seal_installer; do
      [ -f "$d/__init__.py" ] && SRC=$(dirname "$d")
    done
    [ -n "$SRC" ] || {
      echo "安装包里没有 Seal 安装器程序。"
      ok=0
    }
  fi

  if [ "$ok" = 1 ]; then
    rm -rf "$APP.old"
    [ -d "$APP" ] && mv "$APP" "$APP.old"
    mkdir -p "$APP" &&
      cp -R "$SRC/seal_installer" "$APP/seal_installer" &&
      cp "$SRC/bin/mjorb" "$DOCS/bin/mjorb" &&
      cp "$SRC/bin/seal" "$DOCS/bin/seal" &&
      chmod 755 "$DOCS/bin/mjorb" "$DOCS/bin/seal" || ok=0
    if [ "$ok" = 1 ]; then
      rm -rf "$APP.old"
    else
      echo "安装失败，已恢复旧版本。"
      [ -d "$APP.old" ] && rm -rf "$APP" && mv "$APP.old" "$APP"
    fi
  fi

  rm -rf "$WORK"
  if [ "$ok" = 1 ]; then
    python3 "$DOCS/bin/mjorb" version
    echo "安装完成。输入 mjorb 并按回车，打开安装器。"
  fi
fi
