//! GUDS 变更影响分析引擎（与工作区 W3 规则同构，fail-closed 全量回退）。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::read_json_file` 与 `std::process::Command`，接收显式变更文件列表或 Git diff 引用范围。
//! [OUTPUT]: 导出 `analyze_impact`，输出受影响的 GUDS 检查项、子仓、Gate 与是否触发全量回退。
//! [POS]: `guds-validator` 的精准路径映射与未知路径 fail-closed 影响分析引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// Rust 独立校验器支持的全部 5 项核心检查（与 JS `VALID_CHECKS` 100% 同构）。
const ALL_CHECKS: &[&str] = &[
    "registry",
    "ownership",
    "dependencies",
    "contracts",
    "evidence",
];

/// GUDS 4 个核心类型基础子仓。
const CORE_TYPE_SUBREPOS: &[&str] = &["kernel", "decimalx", "temporal", "domainx"];

/// GUDS 全量 10 道门禁列表（`GATE-L0`..`GATE-L9`）。
const ALL_GATES: &[&str] = &[
    "GATE-L0", "GATE-L1", "GATE-L2", "GATE-L3", "GATE-L4", "GATE-L5", "GATE-L6", "GATE-L7",
    "GATE-L8", "GATE-L9",
];

/// 分析给定变更文件集（或 Git diff 范围）对 GUDS 校验项、子仓与门禁的影响范围。
///
/// 当提供 `explicit_files` 时直接使用该文件列表而不调用 `git`；
/// 否则严格校验 `base_ref` 与 `head_ref` 字符白名单与 commit 存在性，并执行 NUL 分隔的
/// `git -C <root> -c core.quotePath=false diff --no-renames --name-only -z <base>...<head> --`。
/// 任意绝对路径、含 `..`/空段的路径、未知子目录或未命中安全规则的路径均按 fail-closed
/// 原则归入 `unknown_files` 并设置 `fallback_full = true`。
///
/// # Errors
///
/// 当 `base_ref` / `head_ref` 非法（含注入字符、空白或范围符）时返回 `ToolError::InvalidArg`；
/// 当 `git rev-parse` 或 `git diff` 执行失败或输出非 UTF-8 时返回 `ToolError::Git`。
pub fn analyze_impact(
    root: &Path,
    base_ref: Option<&str>,
    head_ref: Option<&str>,
    explicit_files: Option<&[String]>,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let (raw_files, used_base, used_head) = if let Some(files) = explicit_files {
        (files.to_vec(), None, None)
    } else {
        let base = base_ref.unwrap_or("origin/main");
        let head = head_ref.unwrap_or("HEAD");
        validate_git_ref("base_ref", base)?;
        validate_git_ref("head_ref", head)?;
        verify_git_commit_ref(root, "base_ref", base)?;
        verify_git_commit_ref(root, "head_ref", head)?;
        let diff_files = collect_git_changed_files(root, base, head)?;
        (diff_files, Some(base.to_string()), Some(head.to_string()))
    };

    let mut normalized_map: BTreeMap<String, PathSafety> = BTreeMap::new();
    for raw in &raw_files {
        let Some((norm, safety)) = normalize_candidate_path(raw) else {
            continue;
        };
        normalized_map
            .entry(norm)
            .and_modify(|prev| {
                if safety == PathSafety::Unsafe {
                    *prev = PathSafety::Unsafe;
                }
            })
            .or_insert(safety);
    }

    let known_lock_paths = load_known_lock_paths(root);
    let mut state = ImpactState::new(root, &known_lock_paths);

    for (file, safety) in &normalized_map {
        if *safety == PathSafety::Unsafe {
            state.record_unknown(file);
        } else {
            apply_path_rule(&mut state, file);
        }
    }

    if state.fallback_full {
        for &check in ALL_CHECKS {
            state.checks.insert(check.to_string());
        }
        state.subrepos.clear();
        state.subrepos.insert("*".to_string());
        for &gate in ALL_GATES {
            state.gates.insert(gate.to_string());
        }
    } else if state.subrepos.contains("*") {
        state.subrepos.clear();
        state.subrepos.insert("*".to_string());
    }

    let changed_files: Vec<JsonValue> = normalized_map.into_keys().map(JsonValue::Str).collect();
    let affected_checks: Vec<JsonValue> = ALL_CHECKS
        .iter()
        .filter(|&&c| state.checks.contains(c))
        .map(|&c| JsonValue::Str(c.to_string()))
        .collect();

    let mut summary = BTreeMap::new();
    summary.insert(
        "base_ref".to_string(),
        used_base.map_or(JsonValue::Null, JsonValue::Str),
    );
    summary.insert(
        "head_ref".to_string(),
        used_head.map_or(JsonValue::Null, JsonValue::Str),
    );
    summary.insert("changed_files".to_string(), JsonValue::Array(changed_files));
    summary.insert(
        "matched_rules".to_string(),
        JsonValue::Array(
            state
                .matched_rules
                .into_iter()
                .map(JsonValue::Str)
                .collect(),
        ),
    );
    summary.insert(
        "affected_checks".to_string(),
        JsonValue::Array(affected_checks),
    );
    summary.insert(
        "affected_subrepos".to_string(),
        JsonValue::Array(state.subrepos.into_iter().map(JsonValue::Str).collect()),
    );
    summary.insert(
        "affected_gates".to_string(),
        JsonValue::Array(state.gates.into_iter().map(JsonValue::Str).collect()),
    );
    summary.insert(
        "fallback_full".to_string(),
        JsonValue::Bool(state.fallback_full),
    );
    summary.insert(
        "unknown_files".to_string(),
        JsonValue::Array(
            state
                .unknown_files
                .into_iter()
                .map(JsonValue::Str)
                .collect(),
        ),
    );

    Ok((Vec::new(), JsonValue::Object(summary)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathSafety {
    Safe,
    Unsafe,
}

struct ImpactState<'a> {
    root: &'a Path,
    known_lock_paths: &'a BTreeSet<String>,
    matched_rules: BTreeSet<String>,
    checks: BTreeSet<String>,
    subrepos: BTreeSet<String>,
    gates: BTreeSet<String>,
    unknown_files: BTreeSet<String>,
    fallback_full: bool,
}

impl<'a> ImpactState<'a> {
    fn new(root: &'a Path, known_lock_paths: &'a BTreeSet<String>) -> Self {
        Self {
            root,
            known_lock_paths,
            matched_rules: BTreeSet::new(),
            checks: BTreeSet::new(),
            subrepos: BTreeSet::new(),
            gates: BTreeSet::new(),
            unknown_files: BTreeSet::new(),
            fallback_full: false,
        }
    }

    fn record_unknown(&mut self, file: &str) {
        self.unknown_files.insert(file.to_string());
        self.matched_rules
            .insert("unknown-path-fail-closed".to_string());
        self.fallback_full = true;
    }
}

/// 校验单条归一化安全 POSIX 相对路径并填充受影响集合（与 W3 规则集严格同构）。
fn apply_path_rule(state: &mut ImpactState<'_>, file: &str) {
    if file.starts_with(
        "specs/features/042-global-unified-data-standard/contracts/type-ownership-registry",
    ) {
        state
            .matched_rules
            .insert("guds-ownership-contract".to_string());
        insert_all(&mut state.checks, &["ownership", "registry", "contracts"]);
        insert_all(&mut state.subrepos, CORE_TYPE_SUBREPOS);
        insert_all(&mut state.gates, &["GATE-L1", "GATE-L2"]);
    } else if file.starts_with("specs/features/042-global-unified-data-standard/contracts/") {
        state.matched_rules.insert("guds-contracts".to_string());
        insert_all(&mut state.checks, &["registry", "contracts", "evidence"]);
        insert_all(&mut state.subrepos, CORE_TYPE_SUBREPOS);
        insert_all(
            &mut state.gates,
            &["GATE-L0", "GATE-L2", "GATE-L3", "GATE-L6"],
        );
    } else if file.starts_with("specs/features/042-global-unified-data-standard/") {
        state.matched_rules.insert("guds-spec-docs".to_string());
        insert_all(&mut state.checks, &["registry", "evidence"]);
        insert_all(&mut state.gates, &["GATE-L0", "GATE-L9"]);
    } else if file.starts_with("governance/semantic-ontology/") {
        state.matched_rules.insert("semantic-ontology".to_string());
        insert_all(&mut state.checks, &["registry", "ownership", "contracts"]);
        insert_all(&mut state.subrepos, CORE_TYPE_SUBREPOS);
        insert_all(&mut state.gates, &["GATE-L0", "GATE-L1"]);
    } else if (file.starts_with("specs/features/040-")
        && file.ends_with("/contracts/edge-roster.json"))
        || file.starts_with("specs/features/008-")
    {
        state
            .matched_rules
            .insert("dependency-edge-roster".to_string());
        insert_all(&mut state.checks, &["dependencies", "ownership"]);
        state.subrepos.insert("*".to_string());
        insert_all(&mut state.gates, &["GATE-L1", "GATE-L7"]);
    } else if is_full_fallback_governance_path(file) {
        state
            .matched_rules
            .insert("workspace-tooling-or-lock".to_string());
        state.fallback_full = true;
    } else if let Some(crate_name) = extract_second_segment(file, "type/") {
        if is_existing_subrepo(state.root, state.known_lock_paths, "type", crate_name) {
            state.matched_rules.insert("type-subrepo".to_string());
            insert_all(
                &mut state.checks,
                &["ownership", "dependencies", "contracts"],
            );
            state.subrepos.insert(crate_name.to_string());
            insert_all(&mut state.gates, &["GATE-L1", "GATE-L3"]);
        } else {
            state.record_unknown(file);
        }
    } else if let Some(crate_name) = extract_second_segment(file, "infra/") {
        if is_existing_subrepo(state.root, state.known_lock_paths, "infra", crate_name) {
            state.matched_rules.insert("infra-subrepo".to_string());
            insert_all(&mut state.checks, &["dependencies"]);
            state.subrepos.insert(crate_name.to_string());
            insert_all(&mut state.gates, &["GATE-L1", "GATE-L5", "GATE-L7"]);
        } else {
            state.record_unknown(file);
        }
    } else if let Some(subrepo) = extract_data_domain_subrepo(file) {
        state
            .matched_rules
            .insert("data-domain-subrepo".to_string());
        insert_all(
            &mut state.checks,
            &["dependencies", "contracts", "evidence"],
        );
        state.subrepos.insert(subrepo.to_string());
        insert_all(&mut state.gates, &["GATE-L3", "GATE-L4", "GATE-L7"]);
    } else if file.starts_with("changelogs/") || file == "docs/decisions/DDR-057.md" {
        state
            .matched_rules
            .insert("changelog-or-ddr057".to_string());
        insert_all(&mut state.checks, &["registry"]);
        insert_all(&mut state.gates, &["GATE-L0", "GATE-L9"]);
    } else {
        state.record_unknown(file);
    }
}

/// 判断路径是否命中触发全量回退的工作区锁文件、CI 或校验脚本规则。
fn is_full_fallback_governance_path(file: &str) -> bool {
    file == "crates.lock.json"
        || file == ".gitlab-ci.yml"
        || file == ".agents/ci/planner.mjs"
        || file.starts_with("scripts/lib/")
        || file == "scripts/guds-validator.mjs"
        || file.starts_with("scripts/check-guds-")
        || file == "scripts/gen-guds-projections.mjs"
        || file == "scripts/guds-attestation.mjs"
        || file == "scripts/check-gsts-deps.mjs"
}

/// 读取 `crates.lock.json` 中已登记的相对子仓路径集合（缺文件时返回空集合，回退磁盘目录检查）。
fn load_known_lock_paths(root: &Path) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let lock_path = root.join("crates.lock.json");
    let Ok(doc) = crate::read_json_file(&lock_path) else {
        return set;
    };
    let repos = doc.get("repos").or_else(|| doc.get("crates"));
    for item in repos.and_then(JsonValue::as_array).into_iter().flatten() {
        if let Some(raw) = item.get("path").and_then(JsonValue::as_str) {
            let norm = raw.trim().replace('\\', "/");
            let trimmed = norm.trim_start_matches("./").trim_end_matches('/');
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
    }
    set
}

/// 校验 `type/<crate>` 或 `infra/<crate>` 子目录是否存在于受管锁文件或工作区真实普通目录（非软链）。
fn is_existing_subrepo(
    root: &Path,
    known_lock_paths: &BTreeSet<String>,
    layer: &str,
    crate_name: &str,
) -> bool {
    if !is_safe_repo_name(crate_name) {
        return false;
    }
    let rel = format!("{layer}/{crate_name}");
    if known_lock_paths.contains(&rel) {
        return true;
    }
    let layer_dir = root.join(layer);
    let Ok(layer_meta) = fs::symlink_metadata(&layer_dir) else {
        return false;
    };
    if layer_meta.file_type().is_symlink() || !layer_meta.file_type().is_dir() {
        return false;
    }
    let target = layer_dir.join(crate_name);
    fs::symlink_metadata(&target)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
}

/// 从带目录前缀的路径（如 `type/<crate>/...`）提取安全二级仓名。
fn extract_second_segment<'a>(file: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = file.strip_prefix(prefix)?;
    let (seg, tail) = rest.split_once('/')?;
    if seg.is_empty() || tail.is_empty() || !is_safe_repo_name(seg) {
        None
    } else {
        Some(seg)
    }
}

/// 提取 `market_data*` / `macro_data*` 数据领域路径对应的受管子仓名。
///
/// 对顶层 2 段文件（如 `market_data/README.md`）归属顶层领域名，对 3+ 段路径提取子仓名。
fn extract_data_domain_subrepo(file: &str) -> Option<&str> {
    let mut parts = file.split('/');
    let top = parts.next()?;
    let second = parts.next()?;
    let has_third = parts.next().is_some();
    match top {
        "market_data.rs" | "macro_data.rs" if !second.is_empty() => Some(top),
        "market_data" | "macro_data" => {
            if !has_third {
                Some(top)
            } else if is_safe_repo_name(second) {
                Some(second)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_safe_repo_name(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// 严格按字符白名单校验 Git 引用，禁止参数注入、空白控制字符与范围操作符。
fn validate_git_ref(label: &str, value: &str) -> Result<(), ToolError> {
    if value.is_empty() {
        return Err(ToolError::InvalidArg(format!("Git 引用 {label} 不能为空")));
    }
    if value.starts_with('-') {
        return Err(ToolError::InvalidArg(format!(
            "Git 引用 {label} 不允许以 '-' 开头以防参数注入：{value}"
        )));
    }
    if value.starts_with('/')
        || value.ends_with('/')
        || value.starts_with('.')
        || value.ends_with('.')
        || value.ends_with(".lock")
        || value.contains("..")
        || value.contains("//")
        || value.contains("@{")
    {
        return Err(ToolError::InvalidArg(format!(
            "Git 引用 {label} 包含非法路径段或范围符：{value}"
        )));
    }
    let valid_chars = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'^' | b'~'));
    if !valid_chars {
        return Err(ToolError::InvalidArg(format!(
            "Git 引用 {label} 包含白名单外非法字符：{value}"
        )));
    }
    Ok(())
}

/// 调用 `git rev-parse --verify --end-of-options <ref>^{commit}` 验证目标引用指向有效提交。
fn verify_git_commit_ref(root: &Path, label: &str, reference: &str) -> Result<(), ToolError> {
    let commit_spec = format!("{reference}^{{commit}}");
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("rev-parse")
        .arg("--verify")
        .arg("--end-of-options")
        .arg(&commit_spec)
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
fn collect_git_changed_files(
    root: &Path,
    base: &str,
    head: &str,
) -> Result<Vec<String>, ToolError> {
    let range = format!("{base}...{head}");
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("diff")
        .arg("--no-renames")
        .arg("--no-ext-diff")
        .arg("--no-textconv")
        .arg("--name-only")
        .arg("-z")
        .arg(&range)
        .arg("--")
        .output()
        .map_err(|err| ToolError::Git(format!("调用 git diff 失败：{err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ToolError::Git(format!(
            "git diff --name-only -z {range} 执行失败：{stderr}"
        )));
    }

    let mut files = Vec::new();
    for raw_bytes in output.stdout.split(|&b| b == 0) {
        if raw_bytes.is_empty() {
            continue;
        }
        let path_str = String::from_utf8(raw_bytes.to_vec())
            .map_err(|err| ToolError::Git(format!("git diff 输出路径非合法 UTF-8：{err}")))?;
        files.push(path_str);
    }
    Ok(files)
}

/// 归一化候选变更路径并判定安全性：任何绝对路径、驱动器前缀、`..` 或空段均标为 `PathSafety::Unsafe`。
fn normalize_candidate_path(raw: &str) -> Option<(String, PathSafety)> {
    let trimmed = raw.trim_end_matches(['\r', '\n']).trim();
    if trimmed.is_empty() {
        return None;
    }

    let posix = trimmed.replace('\\', "/");
    let has_control = posix.chars().any(char::is_control);
    let is_abs = posix.starts_with('/') || has_windows_drive_prefix(&posix);

    let mut stripped = posix.as_str();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    if stripped.len() > 1 && stripped.ends_with('/') {
        stripped = stripped.trim_end_matches('/');
    }

    let has_bad_seg = stripped.is_empty()
        || stripped
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..");

    let safety = if has_control || is_abs || has_bad_seg {
        PathSafety::Unsafe
    } else {
        PathSafety::Safe
    };

    Some((stripped.to_string(), safety))
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// 批量插入字符串常量切片至有序集合。
fn insert_all(target: &mut BTreeSet<String>, items: &[&str]) {
    for &item in items {
        target.insert(item.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_unsafe_git_refs() {
        for bad in ["-rf", "HEAD..main", "a b", "refs/@{0}", "main.lock", "a//b"] {
            let err = validate_git_ref("base_ref", bad);
            assert!(err.is_err(), "非法 Git 引用 {bad} 必须被拒绝");
        }
        assert!(
            validate_git_ref("base_ref", "origin/main").is_ok(),
            "常规分支引用应通过校验"
        );
    }

    #[test]
    fn traversal_absolute_and_unknown_subrepo_trigger_fail_closed() {
        let cases = [
            "changelogs/../crates.lock.json",
            "/type/kernel/src/lib.rs",
            "type//kernel/src/lib.rs",
            "type/nonexistent_crate/src/lib.rs",
            "infra/ghost_infra/Cargo.toml",
            "untracked/mystery.txt",
        ];
        for path in cases {
            let files = vec![path.to_string()];
            let result = analyze_impact(Path::new("."), None, None, Some(&files));
            assert!(result.is_ok(), "路径 {path} 影响分析不应抛工具错误");
            if let Ok((findings, summary)) = result {
                assert!(findings.is_empty(), "impact 不产生内容 finding");
                assert_eq!(
                    summary.get("fallback_full").and_then(JsonValue::as_bool),
                    Some(true),
                    "不安全或未知路径 {path} 必须触发 fallback_full=true"
                );
                assert_eq!(
                    summary
                        .get("affected_checks")
                        .and_then(JsonValue::as_array)
                        .map(<[JsonValue]>::len),
                    Some(5),
                    "全量回退必须展开全部 5 项核心检查"
                );
            }
        }
    }

    #[test]
    fn data_domain_top_level_file_maps_to_domain_name() {
        assert_eq!(
            extract_data_domain_subrepo("market_data/README.md"),
            Some("market_data"),
            "数据域顶层文件应映射为领域名而非文件名"
        );
        assert_eq!(
            extract_data_domain_subrepo("market_data/binance/src/lib.rs"),
            Some("binance"),
            "数据域子仓文件应映射为具体子仓名"
        );
    }
}
