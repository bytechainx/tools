//! GUDS 变更影响分析引擎（与工作区 W3 规则同构，fail-closed 全量回退）。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json` 与 `std::process::Command`，接收显式变更文件列表或 Git diff 引用范围。
//! [OUTPUT]: 导出 `analyze_impact`，输出受影响的 GUDS 检查项、子仓、Gate 与是否触发全量回退。
//! [POS]: `guds-validator` 的精准路径映射与未知路径 fail-closed 影响分析引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// Rust 独立校验器支持的全部 5 项核心检查（按规范顺序排列）。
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
/// 否则校验 `base_ref` 与 `head_ref` 安全性并执行 `git -C <root> diff --name-only <base>...<head>`。
/// 任意未命中已知安全规则的路径均按 fail-closed 原则设置 `fallback_full = true` 并展开全部 5 项检查。
///
/// # Errors
///
/// 当 `base_ref` / `head_ref` 非法（例如以 `-` 开头防参数注入）时返回 `ToolError::InvalidArg`；
/// 当 `git diff` 执行失败或输出非 UTF-8 时返回 `ToolError::Git`。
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
        let diff_files = collect_git_changed_files(root, base, head)?;
        (diff_files, Some(base.to_string()), Some(head.to_string()))
    };

    let changed_files: Vec<String> = raw_files
        .iter()
        .map(|p| normalize_posix_path(p))
        .filter(|p| !p.is_empty())
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();

    let mut matched_rules = BTreeSet::new();
    let mut checks_set = BTreeSet::new();
    let mut subrepos_set = BTreeSet::new();
    let mut gates_set = BTreeSet::new();
    let mut unknown_files = BTreeSet::new();
    let mut fallback_full = false;

    for file in &changed_files {
        apply_path_rule(
            file,
            &mut matched_rules,
            &mut checks_set,
            &mut subrepos_set,
            &mut gates_set,
            &mut unknown_files,
            &mut fallback_full,
        );
    }

    if fallback_full {
        for &check in ALL_CHECKS {
            checks_set.insert(check.to_string());
        }
        subrepos_set.clear();
        subrepos_set.insert("*".to_string());
        for &gate in ALL_GATES {
            gates_set.insert(gate.to_string());
        }
    }

    let affected_checks: Vec<JsonValue> = ALL_CHECKS
        .iter()
        .filter(|&&c| checks_set.contains(c))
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
    summary.insert(
        "changed_files".to_string(),
        JsonValue::Array(changed_files.into_iter().map(JsonValue::Str).collect()),
    );
    summary.insert(
        "matched_rules".to_string(),
        JsonValue::Array(matched_rules.into_iter().map(JsonValue::Str).collect()),
    );
    summary.insert(
        "affected_checks".to_string(),
        JsonValue::Array(affected_checks),
    );
    summary.insert(
        "affected_subrepos".to_string(),
        JsonValue::Array(subrepos_set.into_iter().map(JsonValue::Str).collect()),
    );
    summary.insert(
        "affected_gates".to_string(),
        JsonValue::Array(gates_set.into_iter().map(JsonValue::Str).collect()),
    );
    summary.insert("fallback_full".to_string(), JsonValue::Bool(fallback_full));
    summary.insert(
        "unknown_files".to_string(),
        JsonValue::Array(unknown_files.into_iter().map(JsonValue::Str).collect()),
    );

    Ok((Vec::new(), JsonValue::Object(summary)))
}

/// 校验单条归一化 POSIX 相对路径并填充受影响集合（与 W3 规则集严格同构）。
fn apply_path_rule(
    file: &str,
    matched_rules: &mut BTreeSet<String>,
    checks: &mut BTreeSet<String>,
    subrepos: &mut BTreeSet<String>,
    gates: &mut BTreeSet<String>,
    unknown_files: &mut BTreeSet<String>,
    fallback_full: &mut bool,
) {
    if file.starts_with(
        "specs/features/042-global-unified-data-standard/contracts/type-ownership-registry",
    ) {
        matched_rules.insert("guds-ownership-contract".to_string());
        insert_all(checks, &["ownership", "registry", "contracts"]);
        insert_all(subrepos, CORE_TYPE_SUBREPOS);
        insert_all(gates, &["GATE-L1", "GATE-L2"]);
    } else if file.starts_with("specs/features/042-global-unified-data-standard/contracts/") {
        matched_rules.insert("guds-contracts".to_string());
        insert_all(checks, &["registry", "contracts", "evidence"]);
        insert_all(subrepos, CORE_TYPE_SUBREPOS);
        insert_all(gates, &["GATE-L0", "GATE-L2", "GATE-L3", "GATE-L6"]);
    } else if file.starts_with("specs/features/042-global-unified-data-standard/") {
        matched_rules.insert("guds-spec-docs".to_string());
        insert_all(checks, &["registry", "evidence"]);
        insert_all(gates, &["GATE-L0", "GATE-L9"]);
    } else if file.starts_with("governance/semantic-ontology/") {
        matched_rules.insert("semantic-ontology".to_string());
        insert_all(checks, &["registry", "ownership", "contracts"]);
        insert_all(subrepos, CORE_TYPE_SUBREPOS);
        insert_all(gates, &["GATE-L0", "GATE-L1"]);
    } else if (file.starts_with("specs/features/040-")
        && file.ends_with("/contracts/edge-roster.json"))
        || file.starts_with("specs/features/008-")
    {
        matched_rules.insert("dependency-edge-roster".to_string());
        insert_all(checks, &["dependencies", "ownership"]);
        subrepos.insert("*".to_string());
        insert_all(gates, &["GATE-L1", "GATE-L7"]);
    } else if is_full_fallback_governance_path(file) {
        matched_rules.insert("workspace-tooling-or-lock".to_string());
        *fallback_full = true;
    } else if let Some(crate_name) = extract_second_segment(file, "type/") {
        matched_rules.insert("type-subrepo".to_string());
        insert_all(checks, &["ownership", "dependencies", "contracts"]);
        subrepos.insert(crate_name.to_string());
        insert_all(gates, &["GATE-L1", "GATE-L3"]);
    } else if let Some(crate_name) = extract_second_segment(file, "infra/") {
        matched_rules.insert("infra-subrepo".to_string());
        insert_all(checks, &["dependencies"]);
        subrepos.insert(crate_name.to_string());
        insert_all(gates, &["GATE-L1", "GATE-L5", "GATE-L7"]);
    } else if let Some(subrepo) = extract_data_domain_subrepo(file) {
        matched_rules.insert("data-domain-subrepo".to_string());
        insert_all(checks, &["dependencies", "contracts", "evidence"]);
        subrepos.insert(subrepo.to_string());
        insert_all(gates, &["GATE-L3", "GATE-L4", "GATE-L7"]);
    } else if file.starts_with("changelogs/") || file == "docs/decisions/DDR-057.md" {
        matched_rules.insert("changelog-or-ddr057".to_string());
        insert_all(checks, &["registry"]);
        insert_all(gates, &["GATE-L0", "GATE-L9"]);
    } else {
        unknown_files.insert(file.to_string());
        matched_rules.insert("unknown-path-fail-closed".to_string());
        *fallback_full = true;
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

/// 从带目录前缀的路径（如 `type/<crate>/...`）提取二级仓名。
fn extract_second_segment<'a>(file: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = file.strip_prefix(prefix)?;
    let (seg, tail) = rest.split_once('/')?;
    if seg.is_empty() || tail.is_empty() {
        None
    } else {
        Some(seg)
    }
}

/// 提取 `market_data*` / `macro_data*` 数据领域路径对应的受管子仓名。
fn extract_data_domain_subrepo(file: &str) -> Option<&str> {
    if file.starts_with("market_data.rs/") {
        return Some("market_data.rs");
    }
    if file.starts_with("macro_data.rs/") {
        return Some("macro_data.rs");
    }
    if let Some(rest) = file.strip_prefix("market_data/") {
        let seg = rest.split('/').next().unwrap_or("");
        if !seg.is_empty() {
            return Some(seg);
        }
    }
    if let Some(rest) = file.strip_prefix("macro_data/") {
        let seg = rest.split('/').next().unwrap_or("");
        if !seg.is_empty() {
            return Some(seg);
        }
    }
    None
}

/// 校验 Git 引用非空、不以 `-` 开头且不含空白或控制字符，防止命令参数注入。
fn validate_git_ref(label: &str, value: &str) -> Result<(), ToolError> {
    if value.is_empty() {
        return Err(ToolError::InvalidArg(format!("Git 引用 {label} 不能为空")));
    }
    if value.starts_with('-') {
        return Err(ToolError::InvalidArg(format!(
            "Git 引用 {label} 不允许以 '-' 开头以防参数注入：{value}"
        )));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ToolError::InvalidArg(format!(
            "Git 引用 {label} 包含非法空白或控制字符：{value}"
        )));
    }
    Ok(())
}

/// 调用 `git -C <root> diff --name-only <base>...<head>` 采集变更文件路径列表。
fn collect_git_changed_files(
    root: &Path,
    base: &str,
    head: &str,
) -> Result<Vec<String>, ToolError> {
    let range = format!("{base}...{head}");
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("diff")
        .arg("--name-only")
        .arg(&range)
        .output()
        .map_err(|err| ToolError::Git(format!("调用 git diff 失败：{err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ToolError::Git(format!(
            "git diff --name-only {range} 执行失败：{stderr}"
        )));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|err| ToolError::Git(format!("git diff 输出非合法 UTF-8：{err}")))?;
    Ok(stdout.lines().map(ToString::to_string).collect())
}

/// 将任意文件路径规范化为不含前导 `./` 或 `/` 的 POSIX 相对路径。
fn normalize_posix_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    loop {
        if let Some(stripped) = s.strip_prefix("./") {
            s = stripped.to_string();
        } else if let Some(stripped) = s.strip_prefix('/') {
            s = stripped.to_string();
        } else {
            break;
        }
    }
    s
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
    fn reject_dash_prefixed_git_ref() {
        let err = analyze_impact(Path::new("."), Some("-rf"), Some("HEAD"), None);
        assert!(matches!(err, Err(ToolError::InvalidArg(_))));
    }

    #[test]
    fn unknown_path_triggers_fail_closed_full_fallback() {
        let files = vec!["untracked/mystery.txt".to_string()];
        let result = analyze_impact(Path::new("."), None, None, Some(&files));
        assert!(result.is_ok());
        if let Ok((findings, summary)) = result {
            assert!(findings.is_empty());
            assert_eq!(
                summary.get("fallback_full").and_then(JsonValue::as_bool),
                Some(true)
            );
            assert_eq!(
                summary
                    .get("affected_checks")
                    .and_then(JsonValue::as_array)
                    .map(<[JsonValue]>::len),
                Some(5)
            );
        }
    }
}
