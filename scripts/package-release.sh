#!/usr/bin/env bash
set -euo pipefail

# GUDS Validator 确定性发布打包与自检脚本
# 用法:
#   scripts/package-release.sh --binary <path> --target <triple> --out-dir <dir> [--version <ver>] [--runner <cmd>]

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"

usage() {
  cat <<'EOF'
用法:
  scripts/package-release.sh --binary <path> --target <triple> --out-dir <dir> [--version <ver>] [--runner <cmd>]

参数:
  --binary <path>    待打包的已编译 guds-validator 可执行文件路径（禁止符号链接）
  --target <triple>  目标三元组（例如 x86_64-unknown-linux-gnu、aarch64-unknown-linux-gnu）
  --out-dir <dir>    输出目录（写入 tarball、裸二进制副本与 SHA256SUMS）
  --version <ver>    可选版本号（可省略，缺省从仓根 Cargo.toml 的 [package].version 精确解析）
  --runner <cmd>     可选跨架构冒烟执行器（例如 qemu-aarch64，通过数组显式调用，无 shell 解析）
  -h, --help         打印帮助并退出
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v -- "$1" >/dev/null 2>&1 || die "缺少必需命令: $1"
}

detect_gnu_tar() {
  local candidate
  for candidate in gtar tar; do
    if command -v -- "$candidate" >/dev/null 2>&1; then
      if "$candidate" --version 2>/dev/null | grep -Fq 'GNU tar'; then
        printf '%s\n' "$candidate"
        return 0
      fi
    fi
  done
  die "需要 GNU tar（优先探测 gtar，其次要求 tar --version 包含 'GNU tar'）；macOS/BSD 请先安装 gnu-tar"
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
RUNNER=""
RUNNER_SET=0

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
    --runner)
      [ "$#" -ge 2 ] || die "--runner 缺少参数值"
      [ "$RUNNER_SET" -eq 0 ] || die "--runner 不允许重复指定"
      RUNNER="$2"
      RUNNER_SET=1
      shift 2
      ;;
    --runner=*)
      [ "$RUNNER_SET" -eq 0 ] || die "--runner 不允许重复指定"
      RUNNER="${1#--runner=}"
      RUNNER_SET=1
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

TARGET_RE='^[A-Za-z0-9._-]+$'
if [[ "$TARGET" == *$'\n'* || "$TARGET" == *$'\r'* || ! "$TARGET" =~ $TARGET_RE ]] || [[ "$TARGET" == *..* ]] || [[ "$TARGET" == -* ]]; then
  die "非法 target 三元组: $TARGET"
fi

RUNNER_ARR=()
if [ "$RUNNER_SET" -eq 1 ]; then
  [ -n "$RUNNER" ] || die "--runner 不允许为空"
  RUNNER_RE='^[A-Za-z0-9._/:@=+-]+( [A-Za-z0-9._/:@=+-]+)*$'
  if [[ "$RUNNER" == *$'\n'* || "$RUNNER" == *$'\r'* || ! "$RUNNER" =~ $RUNNER_RE ]]; then
    die "非法 --runner 命令（禁止换行、控制字符与 shell 元字符）: $RUNNER"
  fi
  IFS=' ' read -r -a RUNNER_ARR <<< "$RUNNER"
  [ "${#RUNNER_ARR[@]}" -gt 0 ] || die "--runner 解析结果为空"
  runner_bin="${RUNNER_ARR[0]}"
  case "$runner_bin" in
    -*)
      die "非法 --runner 可执行文件名称: $runner_bin"
      ;;
    */*)
      [ -f "$runner_bin" ] || die "--runner 可执行文件不存在或不是普通文件: $runner_bin"
      [ -x "$runner_bin" ] || die "--runner 缺少可执行权限: $runner_bin"
      ;;
    *)
      command -v -- "$runner_bin" >/dev/null 2>&1 || die "找不到 --runner 可执行命令: $runner_bin"
      ;;
  esac
fi

run_target_binary() {
  if [ "$RUNNER_SET" -eq 1 ]; then
    "${RUNNER_ARR[@]}" "$@"
  else
    "$@"
  fi
}

require_cmd awk
require_cmd grep
require_cmd gzip
require_cmd mktemp
require_cmd sort

TAR_CMD="$(detect_gnu_tar)"

SHA256_MODE=""
if command -v -- sha256sum >/dev/null 2>&1; then
  SHA256_MODE="sha256sum"
elif command -v -- shasum >/dev/null 2>&1; then
  SHA256_MODE="shasum"
else
  die "缺少必需哈希命令: sha256sum 或 shasum"
fi

sha256_emit() {
  if [ "$SHA256_MODE" = "sha256sum" ]; then
    LC_ALL=C sha256sum -- "$@"
  else
    LC_ALL=C shasum -a 256 -- "$@"
  fi
}

sha256_check() {
  if [ "$SHA256_MODE" = "sha256sum" ]; then
    LC_ALL=C sha256sum -c -- "$@"
  else
    LC_ALL=C shasum -a 256 -c -- "$@"
  fi
}

if [ -z "$VERSION" ]; then
  VERSION="$(parse_cargo_version "${REPO_ROOT}/Cargo.toml")"
else
  VERSION="${VERSION#v}"
fi

SEMVER_RE='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?$'
if [[ "$VERSION" == *$'\n'* || "$VERSION" == *$'\r'* || ! "$VERSION" =~ $SEMVER_RE ]]; then
  die "非法语义化版本号（须符合严格 SemVer 2.0.0，禁止纯数字前导零、+ 构建元数据与 ..）: $VERSION"
fi

EXPECTED_VERSION_OUTPUT="guds-validator-rs/${VERSION}"

# 1) 校验输入二进制：非软链、存在、普通文件、可执行，并实测 --version 精确匹配
[ ! -L "$BINARY" ] || die "二进制路径不允许为符号链接: $BINARY"
[ -e "$BINARY" ] || die "二进制文件不存在: $BINARY"
[ -f "$BINARY" ] || die "二进制路径不是普通文件: $BINARY"
[ -x "$BINARY" ] || die "二进制文件缺少可执行权限: $BINARY"

BINARY_ABS="$(cd -- "$(dirname -- "$BINARY")" && printf '%s/%s\n' "$(pwd -P)" "$(basename -- "$BINARY")")"

version_output="$(run_target_binary "$BINARY_ABS" --version)" || die "执行二进制 --version 失败: $BINARY_ABS"
if [ "$version_output" != "$EXPECTED_VERSION_OUTPUT" ]; then
  die "二进制 --version 输出与预期不匹配（预期: ${EXPECTED_VERSION_OUTPUT}，实际: ${version_output}）"
fi

# 2) 校验随包文档与许可证文件
README_PATH="${REPO_ROOT}/README.md"
[ ! -L "$README_PATH" ] || die "README.md 不允许为符号链接: $README_PATH"
[ -f "$README_PATH" ] || die "缺少必需文件 README.md: $README_PATH"

TMP_BASE="${TMPDIR:-/tmp}"
WORK_DIR=""
STAGED_OUT_TMPS=()

cleanup() {
  local tmp_file
  if [ "${#STAGED_OUT_TMPS[@]}" -gt 0 ]; then
    for tmp_file in "${STAGED_OUT_TMPS[@]}"; do
      [ -n "$tmp_file" ] && rm -f -- "$tmp_file"
    done
  fi
  if [ -n "$WORK_DIR" ]; then
    rm -rf -- "$WORK_DIR"
  fi
}
trap cleanup EXIT

WORK_DIR="$(mktemp -d "${TMP_BASE%/}/guds-validator-pkg.XXXXXX")"

STAGE_DIR="${WORK_DIR}/stage"
WORK_OUT_DIR="${WORK_DIR}/out"
SMOKE_DIR="${WORK_DIR}/smoke"
mkdir -p -- "$STAGE_DIR" "$WORK_OUT_DIR" "$SMOKE_DIR"

cp -- "$BINARY_ABS" "${STAGE_DIR}/guds-validator"
chmod 0755 -- "${STAGE_DIR}/guds-validator"

cp -- "$README_PATH" "${STAGE_DIR}/README.md"
chmod 0644 -- "${STAGE_DIR}/README.md"

ARCHIVE_FILES=("README.md" "guds-validator")

for license_name in LICENSE LICENSE-APACHE LICENSE-MIT; do
  license_path="${REPO_ROOT}/${license_name}"
  if [ -L "$license_path" ]; then
    die "许可证文件不允许为符号链接: $license_path"
  fi
  if [ -e "$license_path" ]; then
    [ -f "$license_path" ] || die "许可证路径不是普通文件: $license_path"
    cp -- "$license_path" "${STAGE_DIR}/${license_name}"
    chmod 0644 -- "${STAGE_DIR}/${license_name}"
    ARCHIVE_FILES+=("$license_name")
  fi
done

SORTED_ARCHIVE_FILES=()
while IFS= read -r archive_item; do
  [ -n "$archive_item" ] || continue
  SORTED_ARCHIVE_FILES+=("$archive_item")
done < <(printf '%s\n' "${ARCHIVE_FILES[@]}" | LC_ALL=C sort)

# 3) 在临时目录内生成确定性 tarball（固定排序、固定 mtime、固定数字属主、gzip -n 剥离时间戳头）
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
EPOCH_RE='^[0-9]+$'
if [[ "$SOURCE_DATE_EPOCH" == *$'\n'* || "$SOURCE_DATE_EPOCH" == *$'\r'* || ! "$SOURCE_DATE_EPOCH" =~ $EPOCH_RE ]]; then
  die "SOURCE_DATE_EPOCH 必须为非负整数，实际: $SOURCE_DATE_EPOCH"
fi

RAW_BIN_NAME="guds-validator-v${VERSION}-${TARGET}"
TARBALL_NAME="${RAW_BIN_NAME}.tar.gz"
WORK_TARBALL_PATH="${WORK_OUT_DIR}/${TARBALL_NAME}"
WORK_RAW_BIN_PATH="${WORK_OUT_DIR}/${RAW_BIN_NAME}"

LC_ALL=C "$TAR_CMD" \
  --format=gnu \
  --sort=name \
  --mtime="@${SOURCE_DATE_EPOCH}" \
  --owner=0 \
  --group=0 \
  --numeric-owner \
  -C "$STAGE_DIR" \
  -cf - -- "${SORTED_ARCHIVE_FILES[@]}" \
  | gzip -n -9 > "$WORK_TARBALL_PATH"

cp -- "$BINARY_ABS" "$WORK_RAW_BIN_PATH"
chmod 0755 -- "$WORK_RAW_BIN_PATH"

# 4) 在隔离临时目录生成并校验 SHA256SUMS（包含 tarball 与裸二进制摘要）
(
  cd -- "$WORK_OUT_DIR"
  sha256_emit "$TARBALL_NAME" "$RAW_BIN_NAME" > SHA256SUMS
  sha256_check SHA256SUMS
)
chmod 0644 -- "$WORK_TARBALL_PATH" "${WORK_OUT_DIR}/SHA256SUMS"

# 5) 临时目录解包冒烟校验（验证解包二进制哈希一致 + --version 精确匹配 + --help）
"$TAR_CMD" -xzf "$WORK_TARBALL_PATH" -C "$SMOKE_DIR"

UNPACKED_BIN="${SMOKE_DIR}/guds-validator"
[ ! -L "$UNPACKED_BIN" ] || die "解包后 guds-validator 不应为符号链接"
[ -f "$UNPACKED_BIN" ] || die "解包后缺少 guds-validator 二进制"
[ -x "$UNPACKED_BIN" ] || die "解包后 guds-validator 缺少可执行权限"
[ ! -L "${SMOKE_DIR}/README.md" ] || die "解包后 README.md 不应为符号链接"
[ -f "${SMOKE_DIR}/README.md" ] || die "解包后缺少 README.md"

raw_sha="$(sha256_emit "$WORK_RAW_BIN_PATH" | awk '{print $1}')"
unpacked_sha="$(sha256_emit "$UNPACKED_BIN" | awk '{print $1}')"
[ "$raw_sha" = "$unpacked_sha" ] || die "解包二进制 SHA256 (${unpacked_sha}) 与原始二进制 (${raw_sha}) 不一致"

smoke_version="$(run_target_binary "$UNPACKED_BIN" --version)" || die "解包冒烟 --version 失败"
if [ "$smoke_version" != "$EXPECTED_VERSION_OUTPUT" ]; then
  die "解包冒烟 --version 输出与预期不匹配（预期: ${EXPECTED_VERSION_OUTPUT}，实际: ${smoke_version}）"
fi

smoke_help="$(run_target_binary "$UNPACKED_BIN" --help)" || die "解包冒烟 --help 失败"
[ -n "$smoke_help" ] || die "解包冒烟 --help 输出为空"

# 6) 校验通过后规范化输出目录、校验目标与祖先非软链，再经同分区临时文件原子替换落盘
if [[ "$OUT_DIR" == *$'\n'* || "$OUT_DIR" == *$'\r'* ]]; then
  die "输出目录路径不允许包含换行符"
fi

OUT_DIR_NORM="$OUT_DIR"
while [ "${#OUT_DIR_NORM}" -gt 1 ] && [[ "$OUT_DIR_NORM" == */ ]]; do
  OUT_DIR_NORM="${OUT_DIR_NORM%/}"
done

validate_out_dir_chain() {
  local cur="$1"
  local parent=""

  [ ! -L "$cur" ] || die "输出目录不允许为符号链接: $cur"
  if [ -e "$cur" ] && [ ! -d "$cur" ]; then
    die "输出目录路径已存在且不是目录: $cur"
  fi

  while :; do
    parent="$(dirname -- "$cur")"
    while [ "${#parent}" -gt 1 ] && [[ "$parent" == */ ]]; do
      parent="${parent%/}"
    done
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    [ ! -L "$parent" ] || die "输出目录祖先路径不允许为符号链接: $parent"
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      die "输出目录祖先路径已存在且不是目录: $parent"
    fi
    cur="$parent"
  done
}

validate_out_dir_chain "$OUT_DIR_NORM"
out_dir_existed=0
if [ -e "$OUT_DIR_NORM" ]; then
  out_dir_existed=1
fi
mkdir -p -- "$OUT_DIR_NORM"
[ ! -L "$OUT_DIR_NORM" ] || die "输出目录不允许为符号链接: $OUT_DIR_NORM"
[ -d "$OUT_DIR_NORM" ] || die "输出目录不是真实目录: $OUT_DIR_NORM"
if [ "$out_dir_existed" -eq 0 ]; then
  chmod 0755 -- "$OUT_DIR_NORM"
fi

OUT_DIR_ABS="$(cd -- "$OUT_DIR_NORM" && pwd -P)"
[ ! -L "$OUT_DIR_ABS" ] || die "输出目录规范路径不允许为符号链接: $OUT_DIR_ABS"
[ -d "$OUT_DIR_ABS" ] || die "输出目录规范路径不是真实目录: $OUT_DIR_ABS"

STAGED_OUT_DSTS=()
for artifact_name in "$TARBALL_NAME" "$RAW_BIN_NAME" "SHA256SUMS"; do
  dst="${OUT_DIR_ABS}/${artifact_name}"
  [ ! -L "$dst" ] || die "输出目标路径不允许为符号链接: $dst"
  [ ! -d "$dst" ] || die "输出目标路径不允许为已存在目录: $dst"
  tmp_dst="$(mktemp "${OUT_DIR_ABS}/.guds-release-tmp.${artifact_name}.XXXXXX")"
  [ ! -L "$tmp_dst" ] || die "同分区临时路径不允许为符号链接: $tmp_dst"
  STAGED_OUT_TMPS+=("$tmp_dst")
  STAGED_OUT_DSTS+=("$dst")
  cp -p -- "${WORK_OUT_DIR}/${artifact_name}" "$tmp_dst"
done

for idx in "${!STAGED_OUT_TMPS[@]}"; do
  tmp_dst="${STAGED_OUT_TMPS[$idx]}"
  dst="${STAGED_OUT_DSTS[$idx]}"
  [ ! -L "$dst" ] || die "输出目标路径不允许为符号链接: $dst"
  [ ! -d "$dst" ] || die "输出目标路径不允许为已存在目录: $dst"
  mv -f -- "$tmp_dst" "$dst"
done

(
  cd -- "$OUT_DIR_ABS"
  sha256_check SHA256SUMS
)

TARBALL_PATH="${OUT_DIR_ABS}/${TARBALL_NAME}"
printf 'package-release PASS: version=%s target=%s tarball=%s checksums=%s\n' \
  "$VERSION" "$TARGET" "$TARBALL_PATH" "${OUT_DIR_ABS}/SHA256SUMS"
