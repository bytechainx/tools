#!/usr/bin/env bash
set -euo pipefail

# GUDS Validator 确定性发布打包与自检脚本
# 用法:
#   scripts/package-release.sh --binary <path> --target <triple> --out-dir <dir> [--version <ver>]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd -P)"

usage() {
  cat <<'EOF'
用法:
  scripts/package-release.sh --binary <path> --target <triple> --out-dir <dir> [--version <ver>]

参数:
  --binary <path>    待打包的已编译 guds-validator 可执行文件路径（禁止符号链接）
  --target <triple>  目标三元组（例如 x86_64-unknown-linux-gnu、aarch64-unknown-linux-gnu）
  --out-dir <dir>    输出目录（写入 tarball、裸二进制副本与 SHA256SUMS）
  --version <ver>    可选版本号（可省略，缺省从仓根 Cargo.toml 的 [package].version 精确解析）
  -h, --help         打印帮助并退出
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "缺少必需命令: $1"
}

parse_cargo_version() {
  local cargo_toml="$1"
  [ ! -L "$cargo_toml" ] || die "Cargo.toml 不允许为符号链接: $cargo_toml"
  [ -f "$cargo_toml" ] || die "找不到 Cargo.toml: $cargo_toml"

  local parsed
  parsed="$(
    awk '
      /^[[:space:]]*\[package\][[:space:]]*(#.*)?$/ { in_pkg = 1; next }
      /^[[:space:]]*\[/ { in_pkg = 0; next }
      in_pkg && /^[[:space:]]*version[[:space:]]*=[[:space:]]*"[^"]+"[[:space:]]*(#.*)?$/ {
        line = $0
        sub(/^[[:space:]]*version[[:space:]]*=[[:space:]]*"/, "", line)
        sub(/".*$/, "", line)
        print line
        found = 1
        exit 0
      }
      END {
        if (!found) exit 1
      }
    ' "$cargo_toml"
  )" || die "无法从 ${cargo_toml} 的 [package] 段解析 version"

  [ -n "$parsed" ] || die "从 ${cargo_toml} 解析出的 version 为空"
  printf '%s\n' "$parsed"
}

BINARY=""
TARGET=""
OUT_DIR=""
VERSION=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --binary)
      [ "$#" -ge 2 ] || die "--binary 缺少参数值"
      [ -z "$BINARY" ] || die "--binary 不允许重复指定"
      BINARY="$2"
      shift 2
      ;;
    --binary=*)
      [ -z "$BINARY" ] || die "--binary 不允许重复指定"
      BINARY="${1#--binary=}"
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target 缺少参数值"
      [ -z "$TARGET" ] || die "--target 不允许重复指定"
      TARGET="$2"
      shift 2
      ;;
    --target=*)
      [ -z "$TARGET" ] || die "--target 不允许重复指定"
      TARGET="${1#--target=}"
      shift
      ;;
    --out-dir)
      [ "$#" -ge 2 ] || die "--out-dir 缺少参数值"
      [ -z "$OUT_DIR" ] || die "--out-dir 不允许重复指定"
      OUT_DIR="$2"
      shift 2
      ;;
    --out-dir=*)
      [ -z "$OUT_DIR" ] || die "--out-dir 不允许重复指定"
      OUT_DIR="${1#--out-dir=}"
      shift
      ;;
    --version)
      [ "$#" -ge 2 ] || die "--version 缺少参数值"
      [ -z "$VERSION" ] || die "--version 不允许重复指定"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      [ -z "$VERSION" ] || die "--version 不允许重复指定"
      VERSION="${1#--version=}"
      shift
      ;;
    *)
      die "不支持的参数: $1（使用 --help 查看用法）"
      ;;
  esac
done

[ -n "$BINARY" ] || die "必须提供 --binary <path>"
[ -n "$TARGET" ] || die "必须提供 --target <triple>"
[ -n "$OUT_DIR" ] || die "必须提供 --out-dir <dir>"

if [[ ! "$TARGET" =~ ^[A-Za-z0-9._-]+$ ]] || [[ "$TARGET" == *..* ]]; then
  die "非法 target 三元组: $TARGET"
fi

require_cmd awk
require_cmd tar
require_cmd gzip
require_cmd sha256sum
require_cmd mktemp

if [ -z "$VERSION" ]; then
  VERSION="$(parse_cargo_version "${REPO_ROOT}/Cargo.toml")"
else
  VERSION="${VERSION#v}"
fi

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.+-]+)?$ ]]; then
  die "非法语义化版本号: $VERSION"
fi

# 1) 校验输入二进制：存在、非软链、普通文件、可执行，并实测 --version 包含版本号
[ -e "$BINARY" ] || die "二进制文件不存在: $BINARY"
[ ! -L "$BINARY" ] || die "二进制路径不允许为符号链接: $BINARY"
[ -f "$BINARY" ] || die "二进制路径不是普通文件: $BINARY"
[ -x "$BINARY" ] || die "二进制文件缺少可执行权限: $BINARY"

BINARY_ABS="$(cd "$(dirname "$BINARY")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$BINARY")")"

version_output="$("$BINARY_ABS" --version)" || die "执行二进制 --version 失败: $BINARY_ABS"
case "$version_output" in
  *"$VERSION"*) ;;
  *)
    die "二进制 --version 输出不包含预期版本号 ${VERSION}，实际输出: ${version_output}"
    ;;
esac

# 2) 校验随包文档与许可证文件
README_PATH="${REPO_ROOT}/README.md"
[ ! -L "$README_PATH" ] || die "README.md 不允许为符号链接: $README_PATH"
[ -f "$README_PATH" ] || die "缺少必需文件 README.md: $README_PATH"

mkdir -p "$OUT_DIR"
OUT_DIR_ABS="$(cd "$OUT_DIR" && pwd -P)"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

STAGE_DIR="${WORK_DIR}/stage"
SMOKE_DIR="${WORK_DIR}/smoke"
mkdir -p "$STAGE_DIR" "$SMOKE_DIR"

cp "$BINARY_ABS" "${STAGE_DIR}/guds-validator"
chmod 0755 "${STAGE_DIR}/guds-validator"

cp "$README_PATH" "${STAGE_DIR}/README.md"
chmod 0644 "${STAGE_DIR}/README.md"

ARCHIVE_FILES=("README.md" "guds-validator")

for license_name in LICENSE LICENSE-APACHE LICENSE-MIT; do
  license_path="${REPO_ROOT}/${license_name}"
  if [ -e "$license_path" ]; then
    [ ! -L "$license_path" ] || die "许可证文件不允许为符号链接: $license_path"
    [ -f "$license_path" ] || die "许可证路径不是普通文件: $license_path"
    cp "$license_path" "${STAGE_DIR}/${license_name}"
    chmod 0644 "${STAGE_DIR}/${license_name}"
    ARCHIVE_FILES+=("$license_name")
  fi
done

mapfile -t ARCHIVE_FILES < <(printf '%s\n' "${ARCHIVE_FILES[@]}" | LC_ALL=C sort)

# 3) 生成确定性 tarball（固定排序、固定 mtime、固定数字属主、gzip -n 剥离时间戳头）
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
if [[ ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
  die "SOURCE_DATE_EPOCH 必须为非负整数，实际: $SOURCE_DATE_EPOCH"
fi

RAW_BIN_NAME="guds-validator-v${VERSION}-${TARGET}"
TARBALL_NAME="${RAW_BIN_NAME}.tar.gz"
TARBALL_TMP="${WORK_DIR}/${TARBALL_NAME}"
TARBALL_PATH="${OUT_DIR_ABS}/${TARBALL_NAME}"
RAW_BIN_PATH="${OUT_DIR_ABS}/${RAW_BIN_NAME}"

LC_ALL=C tar \
  --format=gnu \
  --sort=name \
  --mtime="@${SOURCE_DATE_EPOCH}" \
  --owner=0 \
  --group=0 \
  --numeric-owner \
  -C "$STAGE_DIR" \
  -cf - "${ARCHIVE_FILES[@]}" \
  | gzip -n -9 > "$TARBALL_TMP"

mv "$TARBALL_TMP" "$TARBALL_PATH"
cp "$BINARY_ABS" "$RAW_BIN_PATH"
chmod 0755 "$RAW_BIN_PATH"

# 4) 生成并校验 SHA256SUMS（包含 tarball 与裸二进制摘要）
(
  cd "$OUT_DIR_ABS"
  LC_ALL=C sha256sum "$TARBALL_NAME" "$RAW_BIN_NAME" > SHA256SUMS.tmp
  mv SHA256SUMS.tmp SHA256SUMS
  sha256sum -c SHA256SUMS
)

# 5) 临时目录解包冒烟校验（验证解包二进制哈希一致 + --version / --help）
tar -xzf "$TARBALL_PATH" -C "$SMOKE_DIR"

UNPACKED_BIN="${SMOKE_DIR}/guds-validator"
[ ! -L "$UNPACKED_BIN" ] || die "解包后 guds-validator 不应为符号链接"
[ -f "$UNPACKED_BIN" ] || die "解包后缺少 guds-validator 二进制"
[ -x "$UNPACKED_BIN" ] || die "解包后 guds-validator 缺少可执行权限"
[ -f "${SMOKE_DIR}/README.md" ] || die "解包后缺少 README.md"

raw_sha="$(sha256sum "$RAW_BIN_PATH" | awk '{print $1}')"
unpacked_sha="$(sha256sum "$UNPACKED_BIN" | awk '{print $1}')"
[ "$raw_sha" = "$unpacked_sha" ] || die "解包二进制 SHA256 (${unpacked_sha}) 与原始二进制 (${raw_sha}) 不一致"

smoke_version="$("$UNPACKED_BIN" --version)" || die "解包冒烟 --version 失败"
case "$smoke_version" in
  *"$VERSION"*) ;;
  *)
    die "解包冒烟 --version 输出不包含预期版本号 ${VERSION}，实际输出: ${smoke_version}"
    ;;
esac

smoke_help="$("$UNPACKED_BIN" --help)" || die "解包冒烟 --help 失败"
[ -n "$smoke_help" ] || die "解包冒烟 --help 输出为空"

printf 'package-release PASS: version=%s target=%s tarball=%s checksums=%s\n' \
  "$VERSION" "$TARGET" "$TARBALL_PATH" "${OUT_DIR_ABS}/SHA256SUMS"
