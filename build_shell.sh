#!/bin/bash
# build_shell.sh —— 编译壳代码为 classes.dex
#
# 依赖:
#   - javac (JDK)
#   - d8 (Android Build Tools, 通常在 $ANDROID_HOME/build-tools/<version>/d8)
#   - android.jar (Android SDK, 通常在 $ANDROID_HOME/platforms/android-<api>/android.jar)
#
# 用法:
#   ./build_shell.sh                          # 自动检测环境
#   ANDROID_HOME=/path/to/sdk ./build_shell.sh # 指定 SDK 路径
#   ./build_shell.sh --api 33                 # 指定 API level

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SHELL_DIR="$SCRIPT_DIR/shell_files"
SRC_DIR="$SHELL_DIR/src"
OUT_DIR="$SHELL_DIR/build"
DEX_OUT="$SHELL_DIR/classes.dex"

API_LEVEL="${1:-33}"
if [[ "$1" == "--api" ]]; then
    API_LEVEL="$2"
fi

# ── 检测 Android SDK ──────────────────────────────────
find_android_home() {
    if [ -n "$ANDROID_HOME" ]; then
        echo "$ANDROID_HOME"
        return
    fi
    if [ -n "$ANDROID_SDK_ROOT" ]; then
        echo "$ANDROID_SDK_ROOT"
        return
    fi
    for candidate in \
        "$HOME/Android/Sdk" \
        "$HOME/AppData/Local/Android/Sdk" \
        "/mnt/c/Users/$USER/AppData/Local/Android/Sdk" \
        "/mnt/c/Users/nanhang/AppData/Local/Android/Sdk" \
        "/opt/android-sdk" \
        "/usr/local/android-sdk"; do
        if [ -d "$candidate" ]; then
            echo "$candidate"
            return
        fi
    done
}

ANDROID_HOME=$(find_android_home)
if [ -z "$ANDROID_HOME" ]; then
    echo "[ERROR] 找不到 Android SDK，请设置 ANDROID_HOME 环境变量"
    exit 1
fi
echo "[*] Android SDK: $ANDROID_HOME"

# ── 查找 android.jar ──────────────────────────────────
ANDROID_JAR="$ANDROID_HOME/platforms/android-$API_LEVEL/android.jar"
if [ ! -f "$ANDROID_JAR" ]; then
    # 尝试任意已安装的 API level
    ANDROID_JAR=$(ls "$ANDROID_HOME/platforms/android-"*/android.jar 2>/dev/null | sort -V | tail -1)
fi
if [ -z "$ANDROID_JAR" ] || [ ! -f "$ANDROID_JAR" ]; then
    echo "[ERROR] 找不到 android.jar，请安装 Android SDK Platform"
    exit 1
fi
echo "[*] android.jar: $ANDROID_JAR"

# ── 查找 d8 ───────────────────────────────────────────
D8=""
for candidate in \
    "$ANDROID_HOME/build-tools"/*/d8 \
    "$ANDROID_HOME/build-tools"/*/d8.bat; do
    if [ -f "$candidate" ]; then
        D8="$candidate"
    fi
done
if [ -z "$D8" ]; then
    # 也可能在 cmdline-tools 里
    D8=$(which d8 2>/dev/null || true)
fi
if [ -z "$D8" ]; then
    echo "[ERROR] 找不到 d8，请安装 Android Build Tools"
    echo "  sdkmanager 'build-tools;34.0.0'"
    exit 1
fi
echo "[*] d8: $D8"

# ── 清理 & 准备 ───────────────────────────────────────
rm -rf "$OUT_DIR" "$DEX_OUT"
mkdir -p "$OUT_DIR/classes" "$SHELL_DIR/libs"

# ── Step 1: javac → .class ────────────────────────────
echo ""
echo "[Step 1/2] 编译 Java 源码..."
find "$SRC_DIR" -name "*.java" > "$OUT_DIR/sources.txt"
javac \
    -d "$OUT_DIR/classes" \
    -cp "$ANDROID_JAR" \
    -source 1.8 \
    -target 1.8 \
    @"$OUT_DIR/sources.txt"
echo "[+] .class 编译完成"

# ── Step 2: d8 → .dex ─────────────────────────────────
echo ""
echo "[Step 2/2] D8 转换 .class → .dex..."
# d8 不接受目录参数，需要传具体的 .class 文件
CLASS_FILES=$(find "$OUT_DIR/classes" -name "*.class")
if [[ "$D8" == *.bat ]]; then
    echo "  (use: $D8 --lib $ANDROID_JAR --output $OUT_DIR $OUT_DIR/classes/*.class)"
else
    # shellcheck disable=SC2086
    "$D8" --lib "$ANDROID_JAR" --output "$OUT_DIR" $CLASS_FILES
fi
echo "[+] DEX 生成完成"

# ── 输出 ──────────────────────────────────────────────
DEX_FILE="$OUT_DIR/classes.dex"
if [ -f "$DEX_FILE" ]; then
    cp "$DEX_FILE" "$DEX_OUT"
    echo ""
    echo "============================================"
    echo "[+] 壳 DEX 构建完成!"
    echo "    输出: $DEX_OUT"
    ls -lh "$DEX_OUT"
    echo "============================================"
else
    echo "[ERROR] DEX 文件未生成，请检查上方错误"
    exit 1
fi
