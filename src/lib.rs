// [INPUT]: 依赖标准库 std::collections、std::path 与同 crate 子模块 cargo_toml、cargo_workspace、deps、deps_cargo、error、evidence、evidence_checks、fs_safe、impact、impact_git、impact_graph、json、json_render、ownership、ownership_rules、registry、registry_parse、release、time_parse、toml_cursor、toml_schema、toml_strings
// [OUTPUT]: 重导出安全限长文件读取 read_utf8_no_symlink / read_contained_utf8_no_symlink / read_json_file / probe_optional_path，导出常量 SCHEMA_VERSION / CHECKER_VERSION / MAX_FILE_BYTES / ALL_VALIDATE_CHECKS、选项结构体及 run_validate / run_impact / run_release_check 顶层校验入口
// [POS]: guds-validator 的库根与编排门面，解析默认路径、调度各校验子模块、汇总去重发现项并生成与 JS 同构的确定性 ValidationReport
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
mod cargo_workspace;
pub mod deps;
mod deps_cargo;
pub mod error;
pub mod evidence;
mod evidence_checks;
mod fs_safe;
pub mod impact;
mod impact_git;
mod impact_graph;
pub mod json;
mod json_render;
pub mod ownership;
mod ownership_rules;
pub mod registry;
mod registry_parse;
mod release;
mod time_parse;
pub(crate) mod toml_cursor;
mod toml_schema;
mod toml_strings;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::error::{Finding, ToolError, ValidationReport};
use crate::json::JsonValue;

pub(crate) use crate::fs_safe::probe_optional_path;
pub use crate::fs_safe::{read_contained_utf8_no_symlink, read_json_file, read_utf8_no_symlink};

/// 报告结构 Schema 版本号。
pub const SCHEMA_VERSION: u32 = 1;
/// 校验器名称与版本号标识。
pub const CHECKER_VERSION: &str = concat!("guds-validator-rs/", env!("CARGO_PKG_VERSION"));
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

/// 执行 GUDS 全量或选定子项治理校验，并汇总确定性排序去重后的发现项与摘要报告。
///
/// # Errors
///
/// 当工作区根目录不存在或含软链、校验项名称非法、时间戳格式非法、受检文件命中符号链接/读取失败或 JSON/锁文件解析失败时返回 [`ToolError`]。
pub fn run_validate(opts: &ValidateOptions) -> Result<ValidationReport, ToolError> {
    fs_safe::ensure_root_dir(&opts.root)?;
    let selected = resolve_selected_checks(&opts.checks)?;
    let contracts_dir = resolve_optional_from_root(
        &opts.root,
        opts.contracts_dir.as_deref(),
        DEFAULT_CONTRACTS_DIR,
    );
    let ownership_file =
        resolve_ownership_file(&opts.root, &contracts_dir, opts.ownership_file.as_deref())?;
    let lock_file =
        resolve_optional_from_root(&opts.root, opts.lock_file.as_deref(), DEFAULT_LOCK_FILE);
    let edge_roster = resolve_edge_roster(&opts.root, opts.edge_roster.as_deref())?;
    let evidence_file = opts
        .evidence_file
        .as_deref()
        .map(|p| resolve_from_root(&opts.root, p));

    let mut acc = ValidateAcc::default();
    let checks_requested: Vec<JsonValue> = ALL_VALIDATE_CHECKS
        .iter()
        .filter(|&&name| selected.contains(name))
        .map(|&name| JsonValue::Str(name.to_string()))
        .collect();

    if selected.contains("registry") || selected.contains("contracts") {
        let (f, s) = registry::check_registry_and_contracts(&opts.root, &contracts_dir)?;
        let enriched = attach_check_status(s, if f.is_empty() { "PASS" } else { "FAIL" });
        acc.findings.extend(f);
        for name in ["registry", "contracts"] {
            if selected.contains(name) {
                acc.checks_executed.push(JsonValue::str(name));
                acc.check_results.insert(name.to_string(), enriched.clone());
            }
        }
    }
    if selected.contains("ownership") {
        let (f, s) = ownership::check_type_ownership(&opts.root, &ownership_file, &lock_file)?;
        acc.record("ownership", f, s);
    }
    if selected.contains("dependencies") {
        let (f, s) = deps::check_dependencies(
            &opts.root,
            &lock_file,
            edge_roster.as_deref(),
            opts.scan_cargo,
        )?;
        acc.record("dependencies", f, s);
    }
    if selected.contains("evidence") {
        let (f, s) = evidence::check_evidence(
            &opts.root,
            evidence_file.as_deref(),
            &contracts_dir,
            opts.require_evidence,
            opts.now_utc.as_deref(),
        )?;
        acc.record("evidence", f, s);
    }

    normalize_findings(&mut acc.findings);
    let finding_count = i64::try_from(acc.findings.len()).unwrap_or(i64::MAX);
    let summary = JsonValue::Object(BTreeMap::from([
        (
            String::from("checks_requested"),
            JsonValue::Array(checks_requested),
        ),
        (
            String::from("checks_executed"),
            JsonValue::Array(acc.checks_executed),
        ),
        (String::from("finding_count"), JsonValue::Int(finding_count)),
        (
            String::from("check_results"),
            JsonValue::Object(acc.check_results),
        ),
    ]));
    let status = if acc.findings.is_empty() {
        "PASS"
    } else {
        "FAIL"
    };
    Ok(build_report("validate", status, acc.findings, summary))
}

/// 执行变更影响分析并返回结构化 `ValidationReport`。
///
/// # Errors
///
/// 当工作区根目录无效、`explicit_files` 与 `base_ref`/`head_ref` 冲突、Git 引用非法、
/// `crates.lock.json` 含越界路径、受检文件命中软链或解析失败、或 `git` 子进程执行失败时返回 [`ToolError`]。
pub fn run_impact(opts: &ImpactOptions) -> Result<ValidationReport, ToolError> {
    fs_safe::ensure_root_dir(&opts.root)?;
    let (mut findings, summary) = impact::analyze_impact(
        &opts.root,
        opts.base_ref.as_deref(),
        opts.head_ref.as_deref(),
        opts.explicit_files.as_deref(),
    )?;
    normalize_findings(&mut findings);
    let status = if findings.is_empty() { "PASS" } else { "FAIL" };
    Ok(build_report("impact", status, findings, summary))
}

/// 执行 GUDS 发布就绪门禁检查并返回结构化 `ValidationReport`。
/// 无论 `opts.advisory` 是否为真，均忠实输出 `status`（`"READY"` / `"NOT_READY"`）并完整保留 `findings`；
/// 当 `opts.advisory == true` 时在 `summary.advisory` 写入 `true`，使 `ValidationReport::exit_code()` 返回 `0`。
///
/// # Errors
///
/// 当工作区根目录无效，或 `acceptance-matrix.json` 缺失、命中符号链接、读取失败或 JSON 非法时返回 [`ToolError`]。
pub fn run_release_check(opts: &ReleaseCheckOptions) -> Result<ValidationReport, ToolError> {
    fs_safe::ensure_root_dir(&opts.root)?;
    let contracts_dir = resolve_optional_from_root(
        &opts.root,
        opts.contracts_dir.as_deref(),
        DEFAULT_CONTRACTS_DIR,
    );
    // 始终以严格模式执行矩阵评估，避免 advisory 模式吞掉 findings 或伪造 PASS 状态。
    let (raw_status, mut findings, mut summary) =
        registry::check_release_readiness(&opts.root, &contracts_dir, false)?;
    normalize_findings(&mut findings);
    let is_ready = summary
        .get("readiness")
        .and_then(JsonValue::as_str)
        .map_or_else(
            || raw_status == "READY" || raw_status == "PASS",
            |r| r == "READY",
        );
    let status = if is_ready { "READY" } else { "NOT_READY" };
    if let JsonValue::Object(ref mut map) = summary {
        map.insert(String::from("advisory"), JsonValue::Bool(opts.advisory));
    }
    Ok(build_report("release-check", status, findings, summary))
}

#[derive(Default)]
struct ValidateAcc {
    findings: Vec<Finding>,
    checks_executed: Vec<JsonValue>,
    check_results: BTreeMap<String, JsonValue>,
}

impl ValidateAcc {
    fn record(&mut self, name: &str, sub_findings: Vec<Finding>, sub_summary: JsonValue) {
        let status = if sub_findings.is_empty() {
            "PASS"
        } else {
            "FAIL"
        };
        self.findings.extend(sub_findings);
        self.checks_executed.push(JsonValue::str(name));
        self.check_results
            .insert(name.to_string(), attach_check_status(sub_summary, status));
    }
}

fn build_report(
    command: &str,
    status: &str,
    findings: Vec<Finding>,
    summary: JsonValue,
) -> ValidationReport {
    ValidationReport {
        schema_version: SCHEMA_VERSION,
        checker_version: String::from(CHECKER_VERSION),
        command: command.to_string(),
        status: status.to_string(),
        findings,
        summary,
    }
}

fn attach_check_status(mut summary: JsonValue, status: &str) -> JsonValue {
    if let JsonValue::Object(ref mut map) = summary {
        map.entry(String::from("status"))
            .or_insert_with(|| JsonValue::Str(status.to_string()));
    }
    summary
}

fn resolve_selected_checks(checks: &[String]) -> Result<BTreeSet<&'static str>, ToolError> {
    if checks.is_empty() {
        return Ok(ALL_VALIDATE_CHECKS.into_iter().collect());
    }
    let mut selected = BTreeSet::new();
    for raw in checks {
        let trimmed = raw.trim();
        let Some(name) = ALL_VALIDATE_CHECKS
            .iter()
            .copied()
            .find(|&allowed| allowed == trimmed)
        else {
            return Err(ToolError::InvalidArg(format!(
                "未知校验项：{trimmed}（允许范围：{}）",
                ALL_VALIDATE_CHECKS.join(", ")
            )));
        };
        selected.insert(name);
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
    explicit.map_or_else(|| root.join(default_rel), |p| resolve_from_root(root, p))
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
    Ok(if probe_optional_path(&fallback)? {
        fallback
    } else {
        primary
    })
}

fn resolve_edge_roster(root: &Path, explicit: Option<&Path>) -> Result<Option<PathBuf>, ToolError> {
    if let Some(path) = explicit {
        return Ok(Some(resolve_from_root(root, path)));
    }
    let candidate = root.join(DEFAULT_EDGE_ROSTER);
    Ok(probe_optional_path(&candidate)?.then_some(candidate))
}

fn normalize_findings(findings: &mut Vec<Finding>) {
    findings.sort();
    findings.dedup();
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        normalize_findings, resolve_selected_checks, run_release_check, ReleaseCheckOptions,
    };
    use crate::error::{Finding, ToolError};
    use crate::json::JsonValue;

    static LIB_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn to_err(err: impl std::fmt::Display) -> String {
        err.to_string()
    }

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
    fn normalize_findings_and_select_checks_contracts() {
        let mut items = vec![
            Finding::new("B", "b.json", "$[1]", "msg2"),
            Finding::new("A", "a.json", "$[0]", "msg1"),
            Finding::new("A", "a.json", "$[0]", "msg1"),
            Finding::new("A", "a.json", "$[0]", "msg0"),
        ];
        normalize_findings(&mut items);
        assert_eq!(items.len(), 3, "重复发现项应去重为 3 条");
        assert_eq!(items[0].message, "msg0", "第 1 条应按字典序排在 msg0");
        assert_eq!(items[1].message, "msg1", "第 2 条应按字典序排在 msg1");
        assert_eq!(items[2].code, "B", "第 3 条应为错误码 B");
        assert_eq!(
            resolve_selected_checks(&[]).as_ref().map(BTreeSet::len),
            Ok(5),
            "空列表应展开全部 5 项校验"
        );
        assert!(
            matches!(
                resolve_selected_checks(&[String::from("unknown_check")]),
                Err(ToolError::InvalidArg(_))
            ),
            "未知校验名必须返回 InvalidArg"
        );
    }

    #[test]
    fn run_release_check_preserves_not_ready_and_findings_in_advisory_mode() -> Result<(), String> {
        let dir = make_temp_dir("release-advisory")?;
        let contracts = dir.join("contracts");
        fs::create_dir_all(&contracts).map_err(to_err)?;
        let matrix = contracts.join("acceptance-matrix.json");
        let build = |tail: &str| {
            let ac = (1..=20).map(|n| {
                let st = if n == 20 { tail } else { "PASS" };
                format!("{{\"id\":\"AC-{n:03}\",\"status\":\"{st}\",\"evidence_refs\":[\"ev:ok\"],\"approval_ref\":\"DDR-057\"}}")
            });
            let gates = (0..=9).map(|n| {
                format!("{{\"id\":\"GATE-L{n}\",\"status\":\"PASS\",\"evidence_refs\":[\"ev:ok\"],\"approval_ref\":\"DDR-057\"}}")
            });
            format!(
                "{{\"schema_version\":1,\"items\":[{}]}}",
                ac.chain(gates).collect::<Vec<_>>().join(",")
            )
        };
        let run = |advisory: bool| {
            run_release_check(&ReleaseCheckOptions {
                root: dir.clone(),
                contracts_dir: Some(contracts.clone()),
                advisory,
            })
            .map_err(to_err)
        };
        fs::write(&matrix, build("PASS")).map_err(to_err)?;
        let ready = run(false)?;
        if ready.status != "READY" || !ready.findings.is_empty() || ready.exit_code() != 0 {
            return Err(format!("全 PASS 应为 READY 且 exit=0，实际={ready:?}"));
        }
        fs::write(&matrix, build("NOT_RUN")).map_err(to_err)?;
        let (strict, adv) = (run(false)?, run(true)?);
        if strict.status != "NOT_READY" || strict.findings.is_empty() || strict.exit_code() != 1 {
            return Err(format!("严格未就绪应为 NOT_READY/exit=1，实际={strict:?}"));
        }
        let has_code = adv
            .findings
            .iter()
            .any(|f| f.code == "GUDS.RELEASE.NOT_READY");
        if adv.status != "NOT_READY"
            || !has_code
            || adv.summary.get("advisory").and_then(JsonValue::as_bool) != Some(true)
            || adv.exit_code() != 0
        {
            return Err(format!(
                "advisory 未就绪须保留 NOT_READY 与 findings 且 exit=0，实际={adv:?}"
            ));
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
