// [INPUT]: 依赖标准库 std::fs、std::io、std::path、crate::error::ToolError、crate::json 与 crate::MAX_FILE_BYTES
// [OUTPUT]: 导出公开安全读取函数 read_utf8_no_symlink、read_contained_utf8_no_symlink、read_json_file 及 crate 内部路径探测 ensure_root_dir、probe_optional_path
// [POS]: guds-validator 的文件系统安全边界底层，由 crate 根重导出供全部校验子模块复用，杜绝符号链接穿越、TOCTOU 替换与大文件内存耗尽
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! 无软链安全文件读取、祖先链校验与受控目录边界防护模块。

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use crate::error::ToolError;
use crate::json::{self, JsonValue};
use crate::MAX_FILE_BYTES;

/// 安全读取 UTF-8 普通文本文件：逐段校验祖先链拒绝任意层级软链，并限制体积不超过 [`MAX_FILE_BYTES`]（16 MiB）。
///
/// # Errors
///
/// 当路径为空、祖先链或目标为符号链接、非普通文件、在校验与打开间发生替换（TOCTOU）、
/// 体积超过 [`MAX_FILE_BYTES`]、读取失败或内容非合法 UTF-8 时返回 [`ToolError::Io`]。
pub fn read_utf8_no_symlink(path: &Path) -> Result<String, ToolError> {
    let abs_path = to_absolute_path(path)?;
    let meta = verify_no_symlink_chain(&abs_path, path)?;
    validate_regular_file_meta(&meta, path)?;
    read_bounded_utf8(&abs_path, path, &meta)
}

/// 在受控基目录 `base` 内安全读取相对路径 `rel` 指向的 UTF-8 普通文本文件：
/// 拒绝绝对路径、`..`、`.`、空段、反斜杠、NUL 与任意软链，校验规范路径严格位于 `base` 内且不超过 16 MiB。
///
/// # Errors
///
/// 当 `rel` 非法（空串、绝对路径、含 `..`/`.`/空段/反斜杠/NUL）、基目录不是普通目录、
/// 路径命中软链或发生目录逃逸、目标非普通文件、体积超限、打开时发生替换或内容非 UTF-8 时返回 [`ToolError::Io`]。
pub fn read_contained_utf8_no_symlink(base: &Path, rel: &str) -> Result<String, ToolError> {
    let segments = validate_contained_rel_path(base, rel)?;
    let abs_base = to_absolute_path(base)?;
    if !verify_no_symlink_chain(&abs_base, base)?
        .file_type()
        .is_dir()
    {
        return Err(io_err(base, "基目录不存在或不是普通目录"));
    }
    let canonical_base = fs::canonicalize(&abs_base).map_err(|e| io_err(base, e.to_string()))?;

    let mut cur = abs_base;
    let mut last_meta: Option<fs::Metadata> = None;
    for seg in segments {
        cur.push(seg);
        last_meta = stat_no_symlink(&cur, &cur, MissingPathPolicy::Reject)?;
    }

    let Some(leaf_meta) = last_meta else {
        return Err(io_err(base, "受控相对路径不能为空"));
    };
    validate_regular_file_meta(&leaf_meta, &cur)?;
    let canonical_target = fs::canonicalize(&cur).map_err(|e| io_err(&cur, e.to_string()))?;
    if !canonical_target.starts_with(&canonical_base) || canonical_target == canonical_base {
        return Err(io_err(
            &cur,
            format!(
                "安全策略拒绝路径逃逸：目标未严格位于基目录 {} 内",
                base.display()
            ),
        ));
    }
    read_bounded_utf8(&cur, &cur, &leaf_meta)
}

/// 安全读取并严格按 RFC 8259 解析 JSON 文件（防软链、防重复键与超深度）。
///
/// # Errors
///
/// 当文件安全读取失败时返回 [`ToolError::Io`]；当 JSON 语法非法、存在重复键或超过嵌套上限时返回 [`ToolError::Parse`]。
pub fn read_json_file(path: &Path) -> Result<JsonValue, ToolError> {
    let raw = read_utf8_no_symlink(path)?;
    json::parse_json(&raw).map_err(|detail| ToolError::Parse {
        path: path.display().to_string(),
        detail,
    })
}

/// 校验工作区根目录存在、祖先链无软链且自身为普通目录。
pub(crate) fn ensure_root_dir(root: &Path) -> Result<(), ToolError> {
    let abs_root = to_absolute_path(root)?;
    if !verify_no_symlink_chain(&abs_root, root)?
        .file_type()
        .is_dir()
    {
        return Err(io_err(root, "工作区根目录不存在或不是目录"));
    }
    Ok(())
}

/// 探测可选路径是否存在；路径不存在时返回 `Ok(false)`，命中任意层级或悬空软链立即报错。
pub(crate) fn probe_optional_path(candidate: &Path) -> Result<bool, ToolError> {
    let abs = to_absolute_path(candidate)?;
    Ok(walk_no_symlink_chain(&abs, candidate, MissingPathPolicy::Allow)?.is_some())
}

fn io_err(path: &Path, detail: impl Into<String>) -> ToolError {
    ToolError::Io {
        path: path.display().to_string(),
        detail: detail.into(),
    }
}

fn to_absolute_path(path: &Path) -> Result<PathBuf, ToolError> {
    if path.as_os_str().is_empty() {
        return Err(io_err(path, "文件路径不能为空"));
    }
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|err| io_err(path, err.to_string()))?;
        Ok(cwd.join(path))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MissingPathPolicy {
    Reject,
    Allow,
}

fn stat_no_symlink(
    target: &Path,
    display_path: &Path,
    policy: MissingPathPolicy,
) -> Result<Option<fs::Metadata>, ToolError> {
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io_err(
            display_path,
            format!(
                "安全策略拒绝读取符号链接路径（命中软链：{}）",
                target.display()
            ),
        )),
        Ok(meta) => Ok(Some(meta)),
        Err(err) if policy == MissingPathPolicy::Allow && err.kind() == ErrorKind::NotFound => {
            Ok(None)
        }
        Err(err) => Err(io_err(display_path, err.to_string())),
    }
}

/// 逐段检查从根到目标的祖先链：命中任意符号链接立即返回 `ToolError::Io`。
/// `policy` 为 `MissingPathPolicy::Allow` 时遇 `NotFound` 返回 `Ok(None)`，否则报错。
fn walk_no_symlink_chain(
    abs_path: &Path,
    display_path: &Path,
    policy: MissingPathPolicy,
) -> Result<Option<fs::Metadata>, ToolError> {
    let mut cur = PathBuf::new();
    let mut last_meta: Option<fs::Metadata> = None;

    for comp in abs_path.components() {
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir | Component::Normal(_) => {
                cur.push(comp.as_os_str());
                let Some(meta) = stat_no_symlink(&cur, display_path, policy)? else {
                    return Ok(None);
                };
                last_meta = Some(meta);
            }
        }
    }

    match last_meta {
        Some(meta) => Ok(Some(meta)),
        None => stat_no_symlink(abs_path, display_path, policy),
    }
}

fn verify_no_symlink_chain(
    abs_path: &Path,
    display_path: &Path,
) -> Result<fs::Metadata, ToolError> {
    walk_no_symlink_chain(abs_path, display_path, MissingPathPolicy::Reject)?
        .ok_or_else(|| io_err(display_path, "目标路径不存在"))
}

fn validate_regular_file_meta(meta: &fs::Metadata, display_path: &Path) -> Result<(), ToolError> {
    if meta.file_type().is_symlink() {
        return Err(io_err(display_path, "安全策略拒绝读取符号链接文件"));
    }
    if !meta.file_type().is_file() {
        return Err(io_err(display_path, "目标路径不是普通文件"));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(io_err(
            display_path,
            format!(
                "文件体积超出安全上限（实际 {} 字节，最大允许 {MAX_FILE_BYTES} 字节）",
                meta.len()
            ),
        ));
    }
    Ok(())
}

/// 按 Linux 目标架构返回 `O_NOFOLLOW | O_NONBLOCK` 标志位；未知架构回退为 `0`（依赖后续 `(dev, ino)` 与 `fstat` 校验）。
#[cfg(target_os = "linux")]
const fn linux_safe_open_flags() -> i32 {
    #[cfg(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    ))]
    {
        // O_NOFOLLOW (0x20000) | O_NONBLOCK (0x800)
        0x20000 | 0x800
    }
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    ))]
    {
        // O_NOFOLLOW (0x8000) | O_NONBLOCK (0x800)
        0x8000 | 0x800
    }
    #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
    {
        // O_NOFOLLOW (0x20000) | O_NONBLOCK (0x80)
        0x20000 | 0x80
    }
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
    )))]
    {
        0
    }
}

fn read_bounded_utf8(
    target: &Path,
    display_path: &Path,
    lstat_meta: &fs::Metadata,
) -> Result<String, ToolError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        // 按目标架构附加 O_NOFOLLOW | O_NONBLOCK，阻断打开窗口软链替换与 FIFO 阻塞。
        opts.custom_flags(linux_safe_open_flags());
    }
    let file = opts
        .open(target)
        .map_err(|e| io_err(display_path, e.to_string()))?;
    let handle_meta = file
        .metadata()
        .map_err(|e| io_err(display_path, e.to_string()))?;
    #[cfg(unix)]
    if (lstat_meta.dev(), lstat_meta.ino()) != (handle_meta.dev(), handle_meta.ino()) {
        return Err(io_err(
            display_path,
            "安全策略拒绝读取：文件在校验与打开之间发生替换（dev/ino 不一致）",
        ));
    }
    #[cfg(not(unix))]
    let _ = lstat_meta;
    validate_regular_file_meta(&handle_meta, display_path)?;
    let mut buf = Vec::new();
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| io_err(display_path, e.to_string()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(io_err(
            display_path,
            format!("文件读取字节数超出安全上限（最大允许 {MAX_FILE_BYTES} 字节）"),
        ));
    }
    String::from_utf8(buf).map_err(|e| io_err(display_path, format!("文件内容非合法 UTF-8：{e}")))
}

fn validate_contained_rel_path<'a>(base: &Path, rel: &'a str) -> Result<Vec<&'a str>, ToolError> {
    let rel_path = Path::new(rel);
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return Err(io_err(
            base,
            format!("受控相对路径非法（空/NUL/反斜杠）：{rel}"),
        ));
    }
    if rel.starts_with('/')
        || rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
    {
        return Err(io_err(base, format!("受控相对路径禁止使用绝对路径：{rel}")));
    }
    let mut segments = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(io_err(
                base,
                format!("受控相对路径禁止包含空段或相对穿越段 \"{seg}\"：{rel}"),
            ));
        }
        segments.push(seg);
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        probe_optional_path, read_contained_utf8_no_symlink, read_json_file, read_utf8_no_symlink,
    };
    use crate::error::ToolError;
    use crate::json::JsonValue;
    use crate::MAX_FILE_BYTES;

    static FS_SAFE_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn to_err(err: impl std::fmt::Display) -> String {
        err.to_string()
    }

    fn expect_io_err<T>(res: &Result<T, ToolError>, msg: &str) -> Result<(), String> {
        matches!(res, Err(ToolError::Io { .. }))
            .then_some(())
            .ok_or_else(|| msg.to_string())
    }

    fn make_temp_dir(tag: &str) -> Result<PathBuf, String> {
        let seq = FS_SAFE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "guds-validator-fs-safe-{}-{seq}-{tag}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("创建临时目录失败：{e}"))?;
        Ok(dir)
    }

    #[test]
    fn read_json_file_rejects_leaf_parent_and_dangling_symlinks() -> Result<(), String> {
        let (dir, outside) = (make_temp_dir("symlink")?, make_temp_dir("outside")?);
        let regular = dir.join("ok.json");
        fs::write(&regular, r#"{"ok": true}"#).map_err(to_err)?;
        if read_json_file(&regular)
            .map_err(to_err)?
            .get("ok")
            .and_then(JsonValue::as_bool)
            != Some(true)
        {
            return Err("常规 JSON 文件解析结果应为 ok=true".to_string());
        }
        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&regular, &link).map_err(to_err)?;
            expect_io_err(&read_utf8_no_symlink(&link), "叶软链必须被拒绝")?;
            fs::write(outside.join("secret.json"), r#"{"secret": true}"#).map_err(to_err)?;
            let link_dir = dir.join("linked_dir");
            std::os::unix::fs::symlink(&outside, &link_dir).map_err(to_err)?;
            expect_io_err(
                &read_utf8_no_symlink(&link_dir.join("secret.json")),
                "父目录软链必须被拒绝",
            )?;
            let dangling = dir.join("dangling.json");
            std::os::unix::fs::symlink(outside.join("nonexistent.json"), &dangling)
                .map_err(to_err)?;
            expect_io_err(&probe_optional_path(&dangling), "悬空软链必须被拒绝")?;
        }
        let _ = (fs::remove_dir_all(&dir), fs::remove_dir_all(&outside));
        Ok(())
    }

    #[test]
    fn read_contained_and_oversized_security_boundaries() -> Result<(), String> {
        let base = make_temp_dir("contained")?;
        let nested = base.join("crates").join("alpha");
        fs::create_dir_all(&nested).map_err(to_err)?;
        fs::write(nested.join("Cargo.toml"), "[package]\nname = \"alpha\"\n").map_err(to_err)?;
        if !read_contained_utf8_no_symlink(&base, "crates/alpha/Cargo.toml")
            .map_err(to_err)?
            .contains("alpha")
        {
            return Err("应正确读取受控相对路径文件".to_string());
        }
        for bad in [
            "",
            "/etc/passwd",
            "../outside.txt",
            "crates/../crates/alpha/Cargo.toml",
            "./crates/alpha/Cargo.toml",
            "crates//alpha/Cargo.toml",
            "crates/alpha/",
            "crates\\alpha\\Cargo.toml",
            "crates/alpha\0/Cargo.toml",
        ] {
            expect_io_err(
                &read_contained_utf8_no_symlink(&base, bad),
                &format!("非法相对路径 {bad:?} 必须被拒绝"),
            )?;
        }
        let big_path = base.join("oversized.json");
        File::create(&big_path)
            .map_err(to_err)?
            .set_len(MAX_FILE_BYTES + 1)
            .map_err(to_err)?;
        expect_io_err(&read_utf8_no_symlink(&big_path), "超 16 MiB 文件必须被拒绝")?;
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
