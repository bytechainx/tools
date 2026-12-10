// [INPUT]: 依赖 `crate::error::ToolError`、`crate::impact_graph::norm_repo_name`、`crate::json::{parse_json, JsonValue}`、`crate::probe_optional_path`、`crate::read_contained_utf8_no_symlink` 与 `std::process::Command`。
// [OUTPUT]: 导出 `LockRepoIndex`、`load_known_lock_repos`、`validate_git_ref`、`verify_git_commit_ref`、`collect_git_changed_files`、`resolve_git_diff_files` 与 `has_windows_drive_prefix`。
// [POS]: `src/impact.rs` 的只读 Git 差异采集与 `crates.lock.json` 受管仓路径索引子模块，负责 Git 引用白名单校验、提交存在性核验、NUL 分隔 diff 采集与锁仓路径防越界。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 变更影响分析的 Git 差异采集与 `crates.lock.json` 仓索引子模块。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use crate::error::ToolError;
use crate::impact_graph::norm_repo_name;
use crate::json::{parse_json, JsonValue};

/// `crates.lock.json` 已登记受管仓的路径映射与仓名集合索引。
#[derive(Debug, Default)]
pub(crate) struct LockRepoIndex {
    /// 归一化相对路径到受管仓名的映射（如 `type/kernel -> kernel`）。
    pub(crate) by_path: BTreeMap<String, String>,
    /// 已登记受管仓名集合。
    pub(crate) known_names: BTreeSet<String>,
}

/// 读取 `crates.lock.json`（兼容 `repos`/`crates`）中已登记的 `path -> name` 映射与仓名集合。
///
/// # Errors
///
/// 当 `crates.lock.json` 命中符号链接、无法安全读取、JSON 非法、缺少 `repos`/`crates` 数组
/// 或条目含越界/非法路径时返回 `ToolError`。
pub(crate) fn load_known_lock_repos(root: &Path) -> Result<LockRepoIndex, ToolError> {
    let mut idx = LockRepoIndex::default();
    if !crate::probe_optional_path(&root.join("crates.lock.json"))? {
        return Ok(idx);
    }
    let raw = crate::read_contained_utf8_no_symlink(root, "crates.lock.json")?;
    let doc = parse_json(&raw).map_err(|detail| ToolError::Parse {
        path: String::from("crates.lock.json"),
        detail,
    })?;
    let Some(repos) = doc
        .get("repos")
        .or_else(|| doc.get("crates"))
        .and_then(JsonValue::as_array)
    else {
        return Err(ToolError::Parse {
            path: String::from("crates.lock.json"),
            detail: String::from("crates.lock.json 缺少有效的 repos/crates 数组"),
        });
    };
    for item in repos {
        let Some(raw_name) = item
            .get("name")
            .and_then(JsonValue::as_str)
            .map(norm_repo_name)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        idx.known_names.insert(raw_name.clone());
        match item.get("path") {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::Str(raw_path)) => {
                idx.by_path
                    .insert(validate_lock_repo_path(&raw_name, raw_path)?, raw_name);
            }
            Some(_) => {
                return Err(ToolError::InvalidArg(format!(
                    "crates.lock.json 仓库 {raw_name} 的 path 必须为字符串"
                )));
            }
        }
    }
    Ok(idx)
}

/// 校验并归一化 `crates.lock.json` 中单条受管仓相对路径，拒绝绝对路径、控制字符与 `..` 越界段。
fn validate_lock_repo_path(repo_name: &str, raw_path: &str) -> Result<String, ToolError> {
    let trimmed_ws = raw_path.trim();
    if trimmed_ws.is_empty()
        || trimmed_ws.contains('\0')
        || trimmed_ws.chars().any(char::is_control)
        || trimmed_ws.starts_with('/')
        || trimmed_ws.starts_with('\\')
        || has_windows_drive_prefix(trimmed_ws)
    {
        return Err(ToolError::InvalidArg(format!(
            "crates.lock.json 仓库 {repo_name} 含非法或绝对路径：{raw_path}"
        )));
    }
    let norm = trimmed_ws.replace('\\', "/");
    let mut stripped = norm.as_str();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    stripped = stripped.trim_end_matches('/');
    if stripped.is_empty()
        || stripped
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ToolError::InvalidArg(format!(
            "crates.lock.json 仓库 {repo_name} 含非法越界路径：{raw_path}"
        )));
    }
    Ok(stripped.to_string())
}

/// 判断字符串是否以 Windows 盘符前缀（如 `C:`）开头。
pub(crate) fn has_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// 严格按字符白名单校验 Git 引用，禁止参数注入、空白控制字符与范围操作符。
///
/// # Errors
///
/// 当引用为空、以 `-` 开头、含非法路径段/范围符或包含白名单外字符时返回 `ToolError::InvalidArg`。
pub(crate) fn validate_git_ref(label: &str, value: &str) -> Result<(), ToolError> {
    if value.is_empty() {
        return Err(ToolError::InvalidArg(format!("Git 引用 {label} 不能为空")));
    }
    if value.starts_with('-') {
        return Err(ToolError::InvalidArg(format!(
            "Git 引用 {label} 不允许以 '-' 开头：{value}"
        )));
    }
    if value.starts_with('/')
        || value.ends_with('/')
        || value.starts_with('.')
        || value.ends_with('.')
        || value.strip_suffix(".lock").is_some()
        || value.contains("..")
        || value.contains("//")
        || value.contains("@{")
    {
        return Err(ToolError::InvalidArg(format!(
            "Git 引用 {label} 包含非法路径段或范围符：{value}"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'^' | b'~'))
    {
        return Err(ToolError::InvalidArg(format!(
            "Git 引用 {label} 包含白名单外非法字符：{value}"
        )));
    }
    Ok(())
}

/// 调用 `git rev-parse --verify --end-of-options <ref>^{commit}` 验证目标引用指向有效提交。
///
/// # Errors
///
/// 当 `git rev-parse` 启动失败或目标引用未解析为有效提交时返回 `ToolError::Git`。
pub(crate) fn verify_git_commit_ref(
    root: &Path,
    label: &str,
    reference: &str,
) -> Result<(), ToolError> {
    let commit_spec = format!("{reference}^{{commit}}");
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "--end-of-options", &commit_spec])
        .output()
        .map_err(|err| ToolError::Git(format!("调用 git rev-parse 校验 {label} 失败：{err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ToolError::Git(format!(
            "Git 引用 {label}（{reference}）不是有效提交：{stderr}"
        )));
    }
    Ok(())
}

/// 调用安全隔离参数的 `git diff -z` 并按 `\0` 拆分采集变更文件路径列表。
///
/// # Errors
///
/// 当 `git diff` 执行失败或输出包含非 UTF-8 路径字节时返回 `ToolError::Git`。
pub(crate) fn collect_git_changed_files(
    root: &Path,
    base: &str,
    head: &str,
) -> Result<Vec<String>, ToolError> {
    let range = format!("{base}...{head}");
    let args = [
        "-c",
        "core.quotePath=false",
        "diff",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--name-only",
        "-z",
        &range,
        "--",
    ];
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|err| ToolError::Git(format!("调用 git diff 失败：{err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ToolError::Git(format!(
            "git diff --name-only -z {range} 执行失败：{stderr}"
        )));
    }
    let mut files = Vec::new();
    for raw_bytes in output.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let path_str = String::from_utf8(raw_bytes.to_vec())
            .map_err(|err| ToolError::Git(format!("git diff 输出路径非合法 UTF-8：{err}")))?;
        files.push(path_str);
    }
    Ok(files)
}

/// 校验并解析可选 `base_ref`/`head_ref` 后采集 Git diff 变更文件与实际使用的引用名。
///
/// # Errors
///
/// 当引用语法非法时返回 `ToolError::InvalidArg`；当提交不存在或 `git diff` 失败时返回 `ToolError::Git`。
pub(crate) fn resolve_git_diff_files(
    root: &Path,
    base_ref: Option<&str>,
    head_ref: Option<&str>,
) -> Result<(Vec<String>, Option<String>, Option<String>), ToolError> {
    let base = base_ref.unwrap_or("origin/main");
    let head = head_ref.unwrap_or("HEAD");
    validate_git_ref("base_ref", base)?;
    validate_git_ref("head_ref", head)?;
    verify_git_commit_ref(root, "base_ref", base)?;
    verify_git_commit_ref(root, "head_ref", head)?;
    Ok((
        collect_git_changed_files(root, base, head)?,
        Some(base.to_string()),
        Some(head.to_string()),
    ))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn reject_unsafe_git_refs() {
        for bad in ["-rf", "HEAD..main", "a b", "refs/@{0}", "main.lock", "a//b"] {
            assert!(
                validate_git_ref("base_ref", bad).is_err(),
                "非法 Git 引用 {bad} 必须被拒绝"
            );
        }
        assert!(
            validate_git_ref("base_ref", "origin/main").is_ok(),
            "常规分支引用应通过校验"
        );
    }

    #[test]
    fn load_known_lock_repos_rejects_escape_path() -> Result<(), String> {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let guard = TempDirGuard(
            std::env::temp_dir().join(format!("guds-impact-git-lock-{}", std::process::id())),
        );
        std::fs::create_dir_all(&guard.0).map_err(|e| e.to_string())?;
        std::fs::write(
            guard.0.join("crates.lock.json"),
            r#"{"schema_version":1,"repos":[{"name":"evil","path":"../escape"}]}"#,
        )
        .map_err(|e| e.to_string())?;
        let res = load_known_lock_repos(&guard.0);
        if !matches!(res, Err(ToolError::InvalidArg(_))) {
            return Err(format!("越界 lock 路径须抛 InvalidArg：{res:?}"));
        }
        Ok(())
    }
}
