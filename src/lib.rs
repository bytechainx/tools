// [INPUT]: 依赖标准库 std::collections、std::fs、std::path 与同 crate 子模块 deps、error、evidence、impact、json、ownership、registry
// [OUTPUT]: 提供安全文件读取 read_utf8_no_symlink / read_json_file、选项结构体及 run_validate / run_impact / run_release_check 顶层校验入口
// [POS]: guds-validator 的库根与编排门面，统一解析默认路径、汇总去重发现项并生成确定性 ValidationReport
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS v1.0.0 独立离线 Rust 治理校验器库入口与统一编排门面。

#![forbid(unsafe_code)]

pub mod deps;
pub mod error;
pub mod evidence;
pub mod impact;
pub mod json;
pub mod ownership;
pub mod registry;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Finding, ToolError, ValidationReport};
use crate::json::JsonValue;

/// 报告结构 Schema 版本号。
pub const SCHEMA_VERSION: u32 = 1;

/// 校验器名称与版本号标识。
pub const CHECKER_VERSION: &str = "guds-validator-rs/0.1.0";

/// 默认 GUDS 契约目录相对路径。
const DEFAULT_CONTRACTS_DIR: &str = "specs/features/042-global-unified-data-standard/contracts";

/// 默认类型所有权注册表文件名（位于契约目录内）。
const DEFAULT_OWNERSHIP_FILE_NAME: &str = "type-ownership-registry.json";

/// 兼容回退的类型所有权注册表相对路径。
const FALLBACK_OWNERSHIP_FILE: &str = "specs/global/guds/registries/type-ownership.json";

/// 默认子仓版本锁文件相对路径。
const DEFAULT_LOCK_FILE: &str = "crates.lock.json";

/// 默认跨仓依赖边白名单相对路径。
const DEFAULT_EDGE_ROSTER: &str =
    "specs/features/040-global-eight-unification-type-storage/contracts/edge-roster.json";

/// `run_validate` 允许的全部校验项名称（固定顺序）。
const ALL_VALIDATE_CHECKS: [&str; 5] = [
    "registry",
    "ownership",
    "dependencies",
    "contracts",
    "evidence",
];

/// `validate` 子命令执行选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateOptions {
    /// 目标工作区根目录。
    pub root: PathBuf,
    /// 可选契约目录路径（未提供时默认指向 Feature 042 契约目录）。
    pub contracts_dir: Option<PathBuf>,
    /// 可选类型所有权注册表文件路径。
    pub ownership_file: Option<PathBuf>,
    /// 可选 `crates.lock.json` 路径。
    pub lock_file: Option<PathBuf>,
    /// 可选跨仓边白名单（`edge-roster.json`）路径。
    pub edge_roster: Option<PathBuf>,
    /// 可选证据回执 JSON 文件路径。
    pub evidence_file: Option<PathBuf>,
    /// 是否强制要求提供有效验证证据。
    pub require_evidence: bool,
    /// 是否扫描各子仓 `Cargo.toml` 声明的跨仓依赖。
    pub scan_cargo: bool,
    /// 可选用于过期窗口判定的当前 UTC ISO-8601 时间戳。
    pub now_utc: Option<String>,
    /// 要执行的校验项列表；为空时执行全部 5 项校验。
    pub checks: Vec<String>,
}

/// `impact` 子命令执行选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpactOptions {
    /// 目标工作区根目录。
    pub root: PathBuf,
    /// Git 差异比较基准引用。
    pub base_ref: Option<String>,
    /// Git 差异比较目标引用。
    pub head_ref: Option<String>,
    /// 显式变更文件路径列表（提供时不调用 `git diff`）。
    pub explicit_files: Option<Vec<String>>,
}

/// `release-check` 子命令执行选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseCheckOptions {
    /// 目标工作区根目录。
    pub root: PathBuf,
    /// 可选契约目录路径。
    pub contracts_dir: Option<PathBuf>,
    /// 是否以只读观测模式运行（未就绪时仍返回 `status = "PASS"` 退出码 `0`）。
    pub advisory: bool,
}

/// 安全读取 UTF-8 普通文本文件：先调用 `fs::symlink_metadata` 拒绝符号链接，再读取普通文件。
///
/// # Errors
///
/// 当路径不存在、指向符号链接、不是普通文件或内容非合法 UTF-8 时返回 `ToolError::Io`。
pub fn read_utf8_no_symlink(path: &Path) -> Result<String, ToolError> {
    let meta = fs::symlink_metadata(path).map_err(|err| ToolError::Io {
        path: path.display().to_string(),
        detail: err.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(ToolError::Io {
            path: path.display().to_string(),
            detail: String::from("安全策略拒绝读取符号链接文件"),
        });
    }
    if !meta.file_type().is_file() {
        return Err(ToolError::Io {
            path: path.display().to_string(),
            detail: String::from("目标路径不是普通文件"),
        });
    }
    fs::read_to_string(path).map_err(|err| ToolError::Io {
        path: path.display().to_string(),
        detail: err.to_string(),
    })
}

/// 安全读取并严格按 RFC 8259 解析 JSON 文件。
///
/// # Errors
///
/// 文件不可安全读取时返回 `ToolError::Io`，JSON 语法非法、存在重复键或超深度时返回 `ToolError::Parse`。
pub fn read_json_file(path: &Path) -> Result<JsonValue, ToolError> {
    let raw = read_utf8_no_symlink(path)?;
    json::parse_json(&raw).map_err(|detail| ToolError::Parse {
        path: path.display().to_string(),
        detail,
    })
}

/// 执行 GUDS 全量或选定子项治理校验，并汇总确定性排序去重后的发现项与摘要报告。
///
/// # Errors
///
/// 当 `opts.checks` 包含未知校验项、`opts.root` 非有效目录或底层文件读取/解析失败时返回 `ToolError`。
pub fn run_validate(opts: &ValidateOptions) -> Result<ValidationReport, ToolError> {
    ensure_root_dir(&opts.root)?;
    let selected = resolve_selected_checks(&opts.checks)?;

    let contracts_dir = resolve_contracts_dir(&opts.root, opts.contracts_dir.as_deref());
    let ownership_file =
        resolve_ownership_file(&opts.root, &contracts_dir, opts.ownership_file.as_deref());
    let lock_file =
        resolve_optional_from_root(&opts.root, opts.lock_file.as_deref(), DEFAULT_LOCK_FILE);
    let edge_roster = resolve_edge_roster(&opts.root, opts.edge_roster.as_deref());
    let evidence_file = opts
        .evidence_file
        .as_deref()
        .map(|p| resolve_from_root(&opts.root, p));

    let mut findings = Vec::new();
    let mut summary = BTreeMap::new();
    summary.insert(
        String::from("checks"),
        JsonValue::Array(
            selected
                .iter()
                .map(|name| JsonValue::Str((*name).to_string()))
                .collect(),
        ),
    );

    if selected.contains("registry") || selected.contains("contracts") {
        let (sub_findings, sub_summary) =
            registry::check_registry_and_contracts(&opts.root, &contracts_dir)?;
        findings.extend(sub_findings);
        summary.insert(String::from("registry_and_contracts"), sub_summary);
    }

    if selected.contains("ownership") {
        let (sub_findings, sub_summary) =
            ownership::check_type_ownership(&opts.root, &ownership_file, &lock_file)?;
        findings.extend(sub_findings);
        summary.insert(String::from("ownership"), sub_summary);
    }

    if selected.contains("dependencies") {
        let (sub_findings, sub_summary) = deps::check_dependencies(
            &opts.root,
            &lock_file,
            edge_roster.as_deref(),
            opts.scan_cargo,
        )?;
        findings.extend(sub_findings);
        summary.insert(String::from("dependencies"), sub_summary);
    }

    if selected.contains("evidence") {
        let (sub_findings, sub_summary) = evidence::check_evidence(
            &opts.root,
            evidence_file.as_deref(),
            &contracts_dir,
            opts.require_evidence,
            opts.now_utc.as_deref(),
        )?;
        findings.extend(sub_findings);
        summary.insert(String::from("evidence"), sub_summary);
    }

    normalize_findings(&mut findings);
    let finding_count = i64::try_from(findings.len()).unwrap_or(i64::MAX);
    summary.insert(String::from("finding_count"), JsonValue::Int(finding_count));

    let status = if findings.is_empty() {
        String::from("PASS")
    } else {
        String::from("FAIL")
    };

    Ok(ValidationReport {
        schema_version: SCHEMA_VERSION,
        checker_version: String::from(CHECKER_VERSION),
        command: String::from("validate"),
        status,
        findings,
        summary: JsonValue::Object(summary),
    })
}

/// 执行变更影响分析并返回结构化 `ValidationReport`。
///
/// # Errors
///
/// 当工作区根目录无效、Git 引用参数非法或 `git diff` 执行失败时返回 `ToolError`。
pub fn run_impact(opts: &ImpactOptions) -> Result<ValidationReport, ToolError> {
    ensure_root_dir(&opts.root)?;
    let (mut findings, summary) = impact::analyze_impact(
        &opts.root,
        opts.base_ref.as_deref(),
        opts.head_ref.as_deref(),
        opts.explicit_files.as_deref(),
    )?;
    normalize_findings(&mut findings);
    let status = if findings.is_empty() {
        String::from("PASS")
    } else {
        String::from("FAIL")
    };

    Ok(ValidationReport {
        schema_version: SCHEMA_VERSION,
        checker_version: String::from(CHECKER_VERSION),
        command: String::from("impact"),
        status,
        findings,
        summary,
    })
}

/// 执行 GUDS 发布就绪门禁检查并返回结构化 `ValidationReport`。
///
/// # Errors
///
/// 当工作区根目录无效，或验收矩阵文件缺失、为符号链接或 JSON 非法时返回 `ToolError`。
pub fn run_release_check(opts: &ReleaseCheckOptions) -> Result<ValidationReport, ToolError> {
    ensure_root_dir(&opts.root)?;
    let contracts_dir = resolve_contracts_dir(&opts.root, opts.contracts_dir.as_deref());
    let (status, mut findings, summary) =
        registry::check_release_readiness(&opts.root, &contracts_dir, opts.advisory)?;
    normalize_findings(&mut findings);

    Ok(ValidationReport {
        schema_version: SCHEMA_VERSION,
        checker_version: String::from(CHECKER_VERSION),
        command: String::from("release-check"),
        status,
        findings,
        summary,
    })
}

/// 校验工作区根目录存在且为普通目录。
fn ensure_root_dir(root: &Path) -> Result<(), ToolError> {
    if !root.is_dir() {
        return Err(ToolError::Io {
            path: root.display().to_string(),
            detail: String::from("工作区根目录不存在或不是目录"),
        });
    }
    Ok(())
}

/// 解析待执行的校验项集合；空列表展开为全部 5 项，未知项立即返回 `ToolError::InvalidArg`。
fn resolve_selected_checks(checks: &[String]) -> Result<BTreeSet<&'static str>, ToolError> {
    if checks.is_empty() {
        return Ok(ALL_VALIDATE_CHECKS.into_iter().collect());
    }
    let mut selected = BTreeSet::new();
    for raw in checks {
        let trimmed = raw.trim();
        let matched = ALL_VALIDATE_CHECKS
            .iter()
            .copied()
            .find(|&allowed| allowed == trimmed);
        match matched {
            Some(name) => {
                selected.insert(name);
            }
            None => {
                return Err(ToolError::InvalidArg(format!(
                    "未知校验项：{trimmed}（允许范围：{}）",
                    ALL_VALIDATE_CHECKS.join(", ")
                )));
            }
        }
    }
    Ok(selected)
}

/// 将相对路径基于工作区根目录归一化，绝对路径保持原样。
fn resolve_from_root(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

/// 解析可选路径参数，未指定时使用根目录下的默认相对路径。
fn resolve_optional_from_root(root: &Path, explicit: Option<&Path>, default_rel: &str) -> PathBuf {
    match explicit {
        Some(path) => resolve_from_root(root, path),
        None => root.join(default_rel),
    }
}

/// 解析契约目录路径。
fn resolve_contracts_dir(root: &Path, explicit: Option<&Path>) -> PathBuf {
    resolve_optional_from_root(root, explicit, DEFAULT_CONTRACTS_DIR)
}

/// 解析类型所有权注册表文件路径：优先显式参数，其次契约目录内正本，最后回退全局规范路径。
fn resolve_ownership_file(root: &Path, contracts_dir: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return resolve_from_root(root, path);
    }
    let primary = contracts_dir.join(DEFAULT_OWNERSHIP_FILE_NAME);
    if primary.exists() {
        return primary;
    }
    let fallback = root.join(FALLBACK_OWNERSHIP_FILE);
    if fallback.exists() {
        return fallback;
    }
    primary
}

/// 解析跨仓边白名单路径：显式传入始终生效，未传时仅在默认文件存在时自动启用。
fn resolve_edge_roster(root: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(resolve_from_root(root, path));
    }
    let candidate = root.join(DEFAULT_EDGE_ROSTER);
    if candidate.exists() {
        Some(candidate)
    } else {
        None
    }
}

/// 按 `(code, file, path, message)` 确定性排序并去重发现项列表。
fn normalize_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        (&a.code, &a.file, &a.path, &a.message).cmp(&(&b.code, &b.file, &b.path, &b.message))
    });
    findings.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static LIB_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(tag: &str) -> Result<PathBuf, String> {
        let seq = LIB_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "guds-validator-lib-{}-{seq}-{tag}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("创建临时目录失败：{e}"))?;
        Ok(dir)
    }

    #[test]
    fn normalize_findings_sorts_and_dedups_deterministically() {
        let mut items = vec![
            Finding::new("B", "b.json", "$[1]", "msg2"),
            Finding::new("A", "a.json", "$[0]", "msg1"),
            Finding::new("A", "a.json", "$[0]", "msg1"),
            Finding::new("A", "a.json", "$[0]", "msg0"),
        ];
        normalize_findings(&mut items);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].message, "msg0");
        assert_eq!(items[1].message, "msg1");
        assert_eq!(items[2].code, "B");
    }

    #[test]
    fn resolve_selected_checks_rejects_unknown_name() {
        let all = resolve_selected_checks(&[]);
        assert_eq!(all.as_ref().map(BTreeSet::len), Ok(5));

        let err = resolve_selected_checks(&[String::from("unknown_check")]);
        assert!(matches!(err, Err(ToolError::InvalidArg(_))));
    }

    #[test]
    fn read_json_file_rejects_symlink_and_parses_regular_file() -> Result<(), String> {
        let dir = make_temp_dir("symlink")?;
        let regular = dir.join("ok.json");
        fs::write(&regular, r#"{"ok": true}"#).map_err(|e| e.to_string())?;

        let parsed = read_json_file(&regular).map_err(|e| e.to_string())?;
        assert_eq!(parsed.get("ok").and_then(JsonValue::as_bool), Some(true));

        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&regular, &link).map_err(|e| e.to_string())?;
            let res = read_utf8_no_symlink(&link);
            assert!(matches!(res, Err(ToolError::Io { .. })));
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
