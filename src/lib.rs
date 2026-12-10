// [INPUT]: 依赖标准库 std::collections、std::fs、std::io、std::path 与同 crate 子模块 deps、error、evidence、impact、json、ownership、registry
// [OUTPUT]: 提供安全限长文件读取 MAX_FILE_BYTES / read_utf8_no_symlink / read_contained_utf8_no_symlink / read_json_file、ALL_VALIDATE_CHECKS、选项结构体及 run_validate / run_impact / run_release_check 顶层校验入口
// [POS]: guds-validator 的库根与编排门面，统一执行祖先链防软链与目录约束安全读取、解析默认路径、汇总去重发现项并生成确定性 ValidationReport
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS v1.0.0 独立离线 Rust 治理校验器库入口与统一编排门面。

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::dbg_macro
)]

pub(crate) mod cargo_toml;
pub mod deps;
pub mod error;
pub mod evidence;
pub mod impact;
pub mod json;
pub mod ownership;
pub mod registry;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use crate::error::{Finding, ToolError, ValidationReport};
use crate::json::JsonValue;

/// 报告结构 Schema 版本号。
pub const SCHEMA_VERSION: u32 = 1;
/// 校验器名称与版本号标识。
pub const CHECKER_VERSION: &str = "guds-validator-rs/0.1.0";
/// 允许读取的单个文本文件最大字节数（16 MiB，防大文件内存耗尽）。
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// `run_validate` 允许的全部校验项名称（固定顺序）。
pub const ALL_VALIDATE_CHECKS: [&str; 5] = [
    "registry",
    "ownership",
    "dependencies",
    "contracts",
    "evidence",
];

const DEFAULT_CONTRACTS_DIR: &str = "specs/features/042-global-unified-data-standard/contracts";
const DEFAULT_OWNERSHIP_FILE_NAME: &str = "type-ownership-registry.json";
const FALLBACK_OWNERSHIP_FILE: &str = "specs/global/guds/registries/type-ownership.json";
const DEFAULT_LOCK_FILE: &str = "crates.lock.json";
const DEFAULT_EDGE_ROSTER: &str =
    "specs/features/040-global-eight-unification-type-storage/contracts/edge-roster.json";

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
    /// 是否以只读观测模式运行（未就绪时仍以退出码 `0` 结束）。
    pub advisory: bool,
}

/// 安全读取 UTF-8 普通文本文件：逐段校验从根到目标的完整祖先链，
/// 拒绝任意层级符号链接（含父目录软链），并限制最大字节数为 [`MAX_FILE_BYTES`]（16 MiB）。
///
/// # Errors
///
/// 当路径为空、不存在、祖先或目标为符号链接、非普通文件、超出 16 MiB 或非 UTF-8 时返回 `ToolError::Io`。
pub fn read_utf8_no_symlink(path: &Path) -> Result<String, ToolError> {
    let abs_path = to_absolute_path(path)?;
    let meta = verify_no_symlink_chain(&abs_path, path)?;
    validate_regular_file_meta(&meta, path)?;
    read_bounded_utf8(&abs_path, path)
}

/// 在受控基目录 `base` 内安全读取相对路径 `rel` 指向的 UTF-8 普通文本文件：
/// 拒绝绝对路径、`..`、`.`、空段、反斜杠、NUL 与任意层级符号链接，
/// 校验规范路径严格位于 `base` 内，并限制最大字节数为 [`MAX_FILE_BYTES`]（16 MiB）。
///
/// # Errors
///
/// 当 `rel` 非法、`base` 无效、存在符号链接、目标逃逸 `base`、非普通文件、超出 16 MiB 或非 UTF-8 时返回 `ToolError::Io`。
pub fn read_contained_utf8_no_symlink(base: &Path, rel: &str) -> Result<String, ToolError> {
    let segments = validate_contained_rel_path(base, rel)?;
    let abs_base = to_absolute_path(base)?;
    let base_meta = verify_no_symlink_chain(&abs_base, base)?;
    if !base_meta.file_type().is_dir() {
        return Err(io_err(base, "基目录不存在或不是普通目录"));
    }
    let canonical_base =
        fs::canonicalize(&abs_base).map_err(|err| io_err(base, err.to_string()))?;

    let mut cur = abs_base;
    let mut last_meta: Option<fs::Metadata> = None;
    for seg in segments {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|err| io_err(&cur, err.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(io_err(
                &cur,
                format!(
                    "安全策略拒绝读取符号链接路径（命中软链：{}）",
                    cur.display()
                ),
            ));
        }
        last_meta = Some(meta);
    }

    let Some(leaf_meta) = last_meta else {
        return Err(io_err(base, "受控相对路径不能为空"));
    };
    validate_regular_file_meta(&leaf_meta, &cur)?;

    let canonical_target = fs::canonicalize(&cur).map_err(|err| io_err(&cur, err.to_string()))?;
    if !canonical_target.starts_with(&canonical_base) || canonical_target == canonical_base {
        return Err(io_err(
            &cur,
            format!(
                "安全策略拒绝路径逃逸：目标未严格位于基目录 {} 内",
                base.display()
            ),
        ));
    }
    read_bounded_utf8(&cur, &cur)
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
        resolve_ownership_file(&opts.root, &contracts_dir, opts.ownership_file.as_deref())?;
    let lock_file =
        resolve_optional_from_root(&opts.root, opts.lock_file.as_deref(), DEFAULT_LOCK_FILE);
    let edge_roster = resolve_edge_roster(&opts.root, opts.edge_roster.as_deref())?;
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
    let (status, mut findings, mut summary) =
        registry::check_release_readiness(&opts.root, &contracts_dir, opts.advisory)?;
    normalize_findings(&mut findings);
    if let JsonValue::Object(ref mut map) = summary {
        map.entry(String::from("advisory"))
            .or_insert(JsonValue::Bool(opts.advisory));
    }

    Ok(ValidationReport {
        schema_version: SCHEMA_VERSION,
        checker_version: String::from(CHECKER_VERSION),
        command: String::from("release-check"),
        status,
        findings,
        summary,
    })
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

/// 逐段检查从根到目标的祖先链：命中任意符号链接立即返回 `ToolError::Io`。
/// `allow_missing` 为真时遇 `NotFound` 返回 `Ok(None)`，否则报错。
fn walk_no_symlink_chain(
    abs_path: &Path,
    display_path: &Path,
    allow_missing: bool,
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
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(io_err(
                                display_path,
                                format!(
                                    "安全策略拒绝读取符号链接路径（命中软链：{}）",
                                    cur.display()
                                ),
                            ));
                        }
                        last_meta = Some(meta);
                    }
                    Err(err) if allow_missing && err.kind() == ErrorKind::NotFound => {
                        return Ok(None);
                    }
                    Err(err) => return Err(io_err(display_path, err.to_string())),
                }
            }
        }
    }

    match last_meta {
        Some(meta) => Ok(Some(meta)),
        None => match fs::symlink_metadata(abs_path) {
            Ok(meta) => Ok(Some(meta)),
            Err(err) if allow_missing && err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io_err(display_path, err.to_string())),
        },
    }
}

fn verify_no_symlink_chain(
    abs_path: &Path,
    display_path: &Path,
) -> Result<fs::Metadata, ToolError> {
    walk_no_symlink_chain(abs_path, display_path, false)?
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

fn read_bounded_utf8(target: &Path, display_path: &Path) -> Result<String, ToolError> {
    let file = File::open(target).map_err(|err| io_err(display_path, err.to_string()))?;
    let handle_meta = file
        .metadata()
        .map_err(|err| io_err(display_path, err.to_string()))?;
    validate_regular_file_meta(&handle_meta, display_path)?;

    let mut buf = Vec::new();
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| io_err(display_path, err.to_string()))?;

    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(io_err(
            display_path,
            format!("文件读取字节数超出安全上限（最大允许 {MAX_FILE_BYTES} 字节）"),
        ));
    }
    String::from_utf8(buf)
        .map_err(|err| io_err(display_path, format!("文件内容非合法 UTF-8：{err}")))
}

fn validate_contained_rel_path<'a>(base: &Path, rel: &'a str) -> Result<Vec<&'a str>, ToolError> {
    let rel_path = Path::new(rel);
    if rel.is_empty() {
        return Err(io_err(base, "受控相对路径不能为空"));
    }
    if rel.contains('\0') {
        return Err(io_err(base, "受控相对路径禁止包含 NUL 控制字节"));
    }
    if rel.contains('\\') {
        return Err(io_err(base, format!("受控相对路径禁止包含反斜杠：{rel}")));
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
        if seg.is_empty() {
            return Err(io_err(base, format!("受控相对路径禁止包含空路径段：{rel}")));
        }
        if seg == "." || seg == ".." {
            return Err(io_err(
                base,
                format!("受控相对路径禁止包含相对穿越段 \"{seg}\"：{rel}"),
            ));
        }
        segments.push(seg);
    }
    Ok(segments)
}

fn ensure_root_dir(root: &Path) -> Result<(), ToolError> {
    let abs_root = to_absolute_path(root)?;
    let meta = verify_no_symlink_chain(&abs_root, root)?;
    if !meta.file_type().is_dir() {
        return Err(io_err(root, "工作区根目录不存在或不是目录"));
    }
    Ok(())
}

fn probe_optional_path(candidate: &Path) -> Result<bool, ToolError> {
    let abs = to_absolute_path(candidate)?;
    Ok(walk_no_symlink_chain(&abs, candidate, true)?.is_some())
}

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

fn resolve_from_root(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn resolve_optional_from_root(root: &Path, explicit: Option<&Path>, default_rel: &str) -> PathBuf {
    match explicit {
        Some(path) => resolve_from_root(root, path),
        None => root.join(default_rel),
    }
}

fn resolve_contracts_dir(root: &Path, explicit: Option<&Path>) -> PathBuf {
    resolve_optional_from_root(root, explicit, DEFAULT_CONTRACTS_DIR)
}

fn resolve_ownership_file(
    root: &Path,
    contracts_dir: &Path,
    explicit: Option<&Path>,
) -> Result<PathBuf, ToolError> {
    if let Some(path) = explicit {
        return Ok(resolve_from_root(root, path));
    }
    let primary = contracts_dir.join(DEFAULT_OWNERSHIP_FILE_NAME);
    if probe_optional_path(&primary)? {
        return Ok(primary);
    }
    let fallback = root.join(FALLBACK_OWNERSHIP_FILE);
    if probe_optional_path(&fallback)? {
        return Ok(fallback);
    }
    Ok(primary)
}

fn resolve_edge_roster(root: &Path, explicit: Option<&Path>) -> Result<Option<PathBuf>, ToolError> {
    if let Some(path) = explicit {
        return Ok(Some(resolve_from_root(root, path)));
    }
    let candidate = root.join(DEFAULT_EDGE_ROSTER);
    if probe_optional_path(&candidate)? {
        Ok(Some(candidate))
    } else {
        Ok(None)
    }
}

fn normalize_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        (&a.code, &a.file, &a.path, &a.message).cmp(&(&b.code, &b.file, &b.path, &b.message))
    });
    findings.dedup();
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs::{self, File};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        normalize_findings, probe_optional_path, read_contained_utf8_no_symlink, read_json_file,
        read_utf8_no_symlink, resolve_selected_checks, MAX_FILE_BYTES,
    };
    use crate::error::{Finding, ToolError};
    use crate::json::JsonValue;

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
    fn read_json_file_rejects_leaf_parent_and_dangling_symlinks() -> Result<(), String> {
        let dir = make_temp_dir("symlink")?;
        let outside = make_temp_dir("outside")?;
        let regular = dir.join("ok.json");
        fs::write(&regular, r#"{"ok": true}"#).map_err(|e| e.to_string())?;
        let parsed = read_json_file(&regular).map_err(|e| e.to_string())?;
        if parsed.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            return Err("常规 JSON 文件解析结果应为 ok=true".to_string());
        }

        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&regular, &link).map_err(|e| e.to_string())?;
            if !matches!(read_utf8_no_symlink(&link), Err(ToolError::Io { .. })) {
                return Err("叶软链必须被拒绝".to_string());
            }

            let out_file = outside.join("secret.json");
            fs::write(&out_file, r#"{"secret": true}"#).map_err(|e| e.to_string())?;
            let link_dir = dir.join("linked_dir");
            std::os::unix::fs::symlink(&outside, &link_dir).map_err(|e| e.to_string())?;
            if !matches!(
                read_utf8_no_symlink(&link_dir.join("secret.json")),
                Err(ToolError::Io { .. })
            ) {
                return Err("父目录软链必须被拒绝".to_string());
            }

            let dangling = dir.join("dangling.json");
            std::os::unix::fs::symlink(outside.join("nonexistent.json"), &dangling)
                .map_err(|e| e.to_string())?;
            if !matches!(probe_optional_path(&dangling), Err(ToolError::Io { .. })) {
                return Err("悬空软链必须被拒绝".to_string());
            }
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }

    #[test]
    fn read_contained_utf8_enforces_containment_and_rejects_escapes() -> Result<(), String> {
        let base = make_temp_dir("contained")?;
        let nested = base.join("crates").join("alpha");
        fs::create_dir_all(&nested).map_err(|e| e.to_string())?;
        fs::write(nested.join("Cargo.toml"), "[package]\nname = \"alpha\"\n")
            .map_err(|e| e.to_string())?;

        let content = read_contained_utf8_no_symlink(&base, "crates/alpha/Cargo.toml")
            .map_err(|e| e.to_string())?;
        if !content.contains("alpha") {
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
            if !matches!(
                read_contained_utf8_no_symlink(&base, bad),
                Err(ToolError::Io { .. })
            ) {
                return Err(format!("非法相对路径 {bad:?} 必须被拒绝"));
            }
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn read_utf8_no_symlink_rejects_oversized_file() -> Result<(), String> {
        let dir = make_temp_dir("oversized")?;
        let big_path = dir.join("oversized.json");
        let file = File::create(&big_path).map_err(|e| e.to_string())?;
        file.set_len(MAX_FILE_BYTES + 1)
            .map_err(|e| e.to_string())?;
        drop(file);

        if !matches!(read_utf8_no_symlink(&big_path), Err(ToolError::Io { .. })) {
            return Err("超 16 MiB 文件必须被拒绝".to_string());
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
