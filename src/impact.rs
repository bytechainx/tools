// [INPUT]: 依赖 `crate::impact_graph`、`crate::error`、`crate::json`、`crate::probe_optional_path`、`crate::read_contained_utf8_no_symlink`、`crate::ALL_VALIDATE_CHECKS` 与 `std::process::Command`，接收显式变更文件列表或 Git diff 引用范围。
// [OUTPUT]: 导出 `analyze_impact`，结合 `crates.lock.json` 与 `impact_graph` 反向传递闭包输出受影响的 GUDS 检查项、子仓、Gate、是否触发全量回退以及 `fallback_reasons` / `fallback_reasons_count`。
// [POS]: `guds-validator` 的精准路径映射、Git 差异采集与未知路径 fail-closed 影响分析主入口。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 变更影响分析引擎（与工作区 W3 规则同构，fail-closed 全量回退）。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use crate::error::{Finding, ToolError};
use crate::impact_graph::{expand_reverse_impact, norm_repo_name, ReverseImpactOutcome};
use crate::json::{parse_json, JsonValue};

/// GUDS 4 个核心类型基础子仓。
const CORE_TYPE_SUBREPOS: &[&str] = &["kernel", "decimalx", "temporal", "domainx"];

/// GUDS 全量 10 道门禁列表（`GATE-L0`..`GATE-L9`）。
const ALL_GATES: &[&str] = &[
    "GATE-L0", "GATE-L1", "GATE-L2", "GATE-L3", "GATE-L4", "GATE-L5", "GATE-L6", "GATE-L7",
    "GATE-L8", "GATE-L9",
];

type PrefixRule = (
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

/// 按最长前缀优先排列的静态路径影响映射规则表（与工作区 W3 规则严格同构）。
const PREFIX_RULES: &[PrefixRule] = &[
    (
        "specs/features/042-global-unified-data-standard/contracts/type-ownership-registry",
        "guds-ownership-contract",
        &["ownership", "registry", "contracts"],
        CORE_TYPE_SUBREPOS,
        &["GATE-L1", "GATE-L2"],
    ),
    (
        "specs/features/042-global-unified-data-standard/contracts/",
        "guds-contracts",
        &["registry", "contracts", "evidence"],
        CORE_TYPE_SUBREPOS,
        &["GATE-L0", "GATE-L2", "GATE-L3", "GATE-L6"],
    ),
    (
        "specs/features/042-global-unified-data-standard/",
        "guds-spec-docs",
        &["registry", "evidence"],
        &[],
        &["GATE-L0", "GATE-L9"],
    ),
    (
        "governance/semantic-ontology/",
        "semantic-ontology",
        &["registry", "ownership", "contracts"],
        CORE_TYPE_SUBREPOS,
        &["GATE-L0", "GATE-L1"],
    ),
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
/// 当 `explicit_files` 与 `base_ref`/`head_ref` 同时指定、`base_ref`/`head_ref` 非法或
/// `crates.lock.json` 含越界路径时返回 `ToolError::InvalidArg`；
/// 当 `crates.lock.json` / `edge-roster.json` 命中符号链接或 JSON 非法时返回 `ToolError`；
/// 当 `git rev-parse` 或 `git diff` 执行失败或输出非 UTF-8 时返回 `ToolError::Git`。
pub fn analyze_impact(
    root: &Path,
    base_ref: Option<&str>,
    head_ref: Option<&str>,
    explicit_files: Option<&[String]>,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    if explicit_files.is_some() && (base_ref.is_some() || head_ref.is_some()) {
        return Err(ToolError::InvalidArg(String::from(
            "impact 分析的 explicit_files 与 base_ref/head_ref 互斥，不能同时指定",
        )));
    }
    let (raw_files, used_base, used_head) = if let Some(files) = explicit_files {
        (files.to_vec(), None, None)
    } else {
        let (base, head) = (
            base_ref.unwrap_or("origin/main"),
            head_ref.unwrap_or("HEAD"),
        );
        validate_git_ref("base_ref", base)?;
        validate_git_ref("head_ref", head)?;
        verify_git_commit_ref(root, "base_ref", base)?;
        verify_git_commit_ref(root, "head_ref", head)?;
        (
            collect_git_changed_files(root, base, head)?,
            Some(base.to_string()),
            Some(head.to_string()),
        )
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

    let lock_index = load_known_lock_repos(root)?;
    let mut state = ImpactState::new(&lock_index.by_path);
    for (file, safety) in &normalized_map {
        if *safety == PathSafety::Unsafe {
            state.record_unknown(file);
        } else {
            apply_path_rule(&mut state, file);
        }
    }

    if !normalized_map.is_empty()
        && !state.fallback_full
        && expand_reverse_impact(
            root,
            &lock_index.known_names,
            &mut state.subrepos,
            &mut state.fallback_reasons,
        )? == ReverseImpactOutcome::FallbackFull
    {
        state.fallback_full = true;
    }

    if state.fallback_full {
        insert_all(&mut state.checks, &crate::ALL_VALIDATE_CHECKS);
        state.subrepos.clear();
        state.subrepos.insert("*".to_string());
        insert_all(&mut state.gates, ALL_GATES);
    } else if state.subrepos.contains("*") {
        state.subrepos.clear();
        state.subrepos.insert("*".to_string());
    }

    Ok((
        Vec::new(),
        build_impact_summary(used_base, used_head, normalized_map, state),
    ))
}

fn build_impact_summary(
    used_base: Option<String>,
    used_head: Option<String>,
    normalized_map: BTreeMap<String, PathSafety>,
    state: ImpactState<'_>,
) -> JsonValue {
    let to_i = |n: usize| JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let to_arr = |v: Vec<String>| JsonValue::Array(v.into_iter().map(JsonValue::Str).collect());
    let changed: Vec<String> = normalized_map.into_keys().collect();
    let rules: Vec<String> = state.matched_rules.into_iter().collect();
    let checks: Vec<String> = state.checks.into_iter().collect();
    let subrepos: Vec<String> = state.subrepos.into_iter().collect();
    let gates: Vec<String> = state.gates.into_iter().collect();
    let unknown: Vec<String> = state.unknown_files.into_iter().collect();
    let reasons: Vec<String> = state.fallback_reasons.into_iter().collect();
    JsonValue::Object(BTreeMap::from([
        (
            "base_ref".into(),
            used_base.map_or(JsonValue::Null, JsonValue::Str),
        ),
        (
            "head_ref".into(),
            used_head.map_or(JsonValue::Null, JsonValue::Str),
        ),
        ("changed_files_count".into(), to_i(changed.len())),
        ("matched_rules_count".into(), to_i(rules.len())),
        ("affected_checks_count".into(), to_i(checks.len())),
        ("affected_subrepos_count".into(), to_i(subrepos.len())),
        ("affected_gates_count".into(), to_i(gates.len())),
        ("unknown_files_count".into(), to_i(unknown.len())),
        ("fallback_reasons_count".into(), to_i(reasons.len())),
        ("finding_count".into(), JsonValue::Int(0)),
        ("changed_files".into(), to_arr(changed)),
        ("matched_rules".into(), to_arr(rules)),
        ("affected_checks".into(), to_arr(checks)),
        ("affected_subrepos".into(), to_arr(subrepos)),
        ("affected_gates".into(), to_arr(gates)),
        ("fallback_full".into(), JsonValue::Bool(state.fallback_full)),
        ("fallback_reasons".into(), to_arr(reasons)),
        ("unknown_files".into(), to_arr(unknown)),
    ]))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathSafety {
    Safe,
    Unsafe,
}

struct ImpactState<'a> {
    known_lock_repos: &'a BTreeMap<String, String>,
    matched_rules: BTreeSet<String>,
    checks: BTreeSet<String>,
    subrepos: BTreeSet<String>,
    gates: BTreeSet<String>,
    unknown_files: BTreeSet<String>,
    fallback_reasons: BTreeSet<String>,
    fallback_full: bool,
}

impl<'a> ImpactState<'a> {
    fn new(known_lock_repos: &'a BTreeMap<String, String>) -> Self {
        Self {
            known_lock_repos,
            matched_rules: BTreeSet::new(),
            checks: BTreeSet::new(),
            subrepos: BTreeSet::new(),
            gates: BTreeSet::new(),
            unknown_files: BTreeSet::new(),
            fallback_reasons: BTreeSet::new(),
            fallback_full: false,
        }
    }

    fn hit(&mut self, rule: &str, checks: &[&str], subrepos: &[&str], gates: &[&str]) {
        self.matched_rules.insert(rule.to_string());
        insert_all(&mut self.checks, checks);
        insert_all(&mut self.subrepos, subrepos);
        insert_all(&mut self.gates, gates);
    }

    fn record_unknown(&mut self, file: &str) {
        self.unknown_files.insert(file.to_string());
        self.matched_rules.insert("unknown-path-fail-closed".into());
        self.fallback_reasons
            .insert("存在未映射或非法变更路径（fail-closed）".into());
        self.fallback_full = true;
    }
}

/// 校验单条归一化安全 POSIX 相对路径并填充受影响集合（与 W3 规则集严格同构）。
fn apply_path_rule(state: &mut ImpactState<'_>, file: &str) {
    for &(prefix, rule, checks, subrepos, gates) in PREFIX_RULES {
        if file.starts_with(prefix) {
            state.hit(rule, checks, subrepos, gates);
            return;
        }
    }
    if (file.starts_with("specs/features/040-") && file.ends_with("/contracts/edge-roster.json"))
        || file.starts_with("specs/features/008-")
    {
        state.hit(
            "dependency-edge-roster",
            &["dependencies", "ownership"],
            &["*"],
            &["GATE-L1", "GATE-L7"],
        );
    } else if is_full_fallback_governance_path(file) {
        state
            .matched_rules
            .insert("workspace-tooling-or-lock".into());
        state
            .fallback_reasons
            .insert("命中控制面全量回退规则：workspace-tooling-or-lock".into());
        state.fallback_full = true;
    } else if let Some(crate_name) = extract_second_segment(file, "type/") {
        if let Some(reg) = lookup_registered_repo(state.known_lock_repos, "type", crate_name) {
            state.hit(
                "type-subrepo",
                &["ownership", "dependencies", "contracts"],
                &[reg],
                &["GATE-L1", "GATE-L3"],
            );
        } else {
            state.record_unknown(file);
        }
    } else if let Some(crate_name) = extract_second_segment(file, "infra/") {
        if let Some(reg) = lookup_registered_repo(state.known_lock_repos, "infra", crate_name) {
            state.hit(
                "infra-subrepo",
                &["dependencies"],
                &[reg],
                &["GATE-L1", "GATE-L5", "GATE-L7"],
            );
        } else {
            state.record_unknown(file);
        }
    } else if let Some(subrepo) = extract_data_domain_subrepo(file, state.known_lock_repos) {
        state.hit(
            "data-domain-subrepo",
            &["dependencies", "contracts", "evidence"],
            &[subrepo],
            &["GATE-L3", "GATE-L4", "GATE-L7"],
        );
    } else if file.starts_with("changelogs/") || file == "docs/decisions/DDR-057.md" {
        state.hit(
            "changelog-or-ddr057",
            &["registry"],
            &[],
            &["GATE-L0", "GATE-L9"],
        );
    } else {
        state.record_unknown(file);
    }
}

/// 判断路径是否命中触发全量回退的工作区锁文件、CI 或校验脚本规则。
fn is_full_fallback_governance_path(file: &str) -> bool {
    matches!(
        file,
        "crates.lock.json"
            | ".gitlab-ci.yml"
            | ".agents/ci/planner.mjs"
            | "scripts/guds-validator.mjs"
            | "scripts/gen-guds-projections.mjs"
            | "scripts/guds-attestation.mjs"
            | "scripts/check-gsts-deps.mjs"
    ) || file.starts_with("scripts/lib/")
        || file.starts_with("scripts/check-guds-")
}

#[derive(Default)]
struct LockRepoIndex {
    by_path: BTreeMap<String, String>,
    known_names: BTreeSet<String>,
}

/// 读取 `crates.lock.json`（兼容 `repos`/`crates`）中已登记的 `path -> name` 映射与仓名集合。
fn load_known_lock_repos(root: &Path) -> Result<LockRepoIndex, ToolError> {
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

fn lookup_registered_repo<'a>(
    known_lock_repos: &'a BTreeMap<String, String>,
    layer: &str,
    crate_name: &str,
) -> Option<&'a str> {
    is_safe_repo_name(crate_name)
        .then(|| {
            known_lock_repos
                .get(&format!("{layer}/{crate_name}"))
                .map(String::as_str)
        })
        .flatten()
}

fn extract_second_segment<'a>(file: &'a str, prefix: &str) -> Option<&'a str> {
    let (seg, tail) = file.strip_prefix(prefix)?.split_once('/')?;
    (!seg.is_empty() && !tail.is_empty() && is_safe_repo_name(seg)).then_some(seg)
}

fn extract_data_domain_subrepo<'a>(
    file: &str,
    known_lock_repos: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    let mut parts = file.split('/');
    let (top, second, has_third) = (parts.next()?, parts.next()?, parts.next().is_some());
    match top {
        "market_data.rs" | "macro_data.rs" if !second.is_empty() => {
            known_lock_repos.get(top).map(String::as_str)
        }
        "market_data" if has_third && is_safe_repo_name(second) => known_lock_repos
            .get(&format!("market_data/{second}"))
            .map(String::as_str),
        "market_data" if !has_third => known_lock_repos.get("market_data").map(String::as_str),
        "macro_data" if has_third && is_safe_repo_name(second) => known_lock_repos
            .get(&format!("macro_data/{second}"))
            .map(String::as_str),
        _ => None,
    }
}

fn is_safe_repo_name(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// 严格按字符白名单校验 Git 引用，禁止参数注入、空白控制字符与范围操作符。
fn validate_git_ref(label: &str, value: &str) -> Result<(), ToolError> {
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
fn verify_git_commit_ref(root: &Path, label: &str, reference: &str) -> Result<(), ToolError> {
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
fn collect_git_changed_files(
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
    fn traversal_absolute_and_unknown_subrepo_trigger_fail_closed() {
        for path in [
            "changelogs/../crates.lock.json",
            "/type/kernel/src/lib.rs",
            "type//kernel/src/lib.rs",
            "type/nonexistent_crate/src/lib.rs",
            "infra/ghost_infra/Cargo.toml",
            "untracked/mystery.txt",
        ] {
            let result = analyze_impact(Path::new("."), None, None, Some(&[path.to_string()]));
            assert!(result.is_ok(), "路径 {path} 影响分析不应抛工具错误");
            if let Ok((findings, summary)) = result {
                assert!(findings.is_empty(), "impact 不产生内容 finding");
                assert_eq!(
                    summary.get("fallback_full").and_then(JsonValue::as_bool),
                    Some(true),
                    "不安全路径 {path} 须 fallback_full=true"
                );
                assert!(
                    summary
                        .get("fallback_reasons_count")
                        .and_then(JsonValue::as_i64)
                        .unwrap_or(0)
                        >= 1,
                    "不安全路径 {path} 须记录非空 fallback_reasons"
                );
                assert_eq!(
                    summary
                        .get("affected_checks")
                        .and_then(JsonValue::as_array)
                        .map(<[JsonValue]>::len),
                    Some(5),
                    "全量回退须展开 5 项检查"
                );
            }
        }
    }

    #[test]
    fn data_domain_subrepo_requires_lock_registration_and_rejects_readmes() {
        let lock = BTreeMap::from([
            (String::from("market_data.rs"), String::from("market_data")),
            (
                String::from("market_data/binance.rs"),
                String::from("binance"),
            ),
            (String::from("macro_data.rs"), String::from("macro_data.rs")),
            (String::from("macro_data/fred.rs"), String::from("fred.rs")),
        ]);
        for (path, expected) in [
            ("market_data.rs/src/lib.rs", Some("market_data")),
            ("market_data/binance.rs/src/lib.rs", Some("binance")),
            ("market_data/nonexistent_sub/src/lib.rs", None),
            ("macro_data/fred.rs/src/lib.rs", Some("fred.rs")),
            ("market_data/README.md", None),
            ("macro_data/README.md", None),
        ] {
            assert_eq!(
                extract_data_domain_subrepo(path, &lock),
                expected,
                "数据域路径 {path} 映射结果不符合预期"
            );
        }
        assert_eq!(
            extract_data_domain_subrepo("market_data/binance.rs/src/lib.rs", &BTreeMap::new()),
            None,
            "缺锁须 fail-closed"
        );
    }

    #[test]
    fn bad_lock_path_exclusive_args_and_codepoint_order() -> Result<(), String> {
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let guard = TempDirGuard(
            std::env::temp_dir().join(format!("guds-impact-lock-{}", std::process::id())),
        );
        std::fs::create_dir_all(&guard.0).map_err(|e| e.to_string())?;
        std::fs::write(
            guard.0.join("crates.lock.json"),
            r#"{"schema_version":1,"repos":[{"name":"evil","path":"../escape"}]}"#,
        )
        .map_err(|e| e.to_string())?;
        let err = |e: ToolError| e.to_string();
        let bad_lock = analyze_impact(
            &guard.0,
            None,
            None,
            Some(&[String::from("type/temporal/src/lib.rs")]),
        );
        let mutex_err = analyze_impact(
            &guard.0,
            Some("main"),
            None,
            Some(&[String::from("type/temporal/src/lib.rs")]),
        );
        if !matches!(bad_lock, Err(ToolError::InvalidArg(_)))
            || !matches!(mutex_err, Err(ToolError::InvalidArg(_)))
        {
            return Err(format!(
                "越界 lock 或互斥参数须抛 InvalidArg：{bad_lock:?} / {mutex_err:?}"
            ));
        }
        std::fs::write(
            guard.0.join("crates.lock.json"),
            r#"{"schema_version":1,"repos":[{"name":"kernel","path":"type/kernel"}]}"#,
        )
        .map_err(|e| e.to_string())?;
        let (_, missing_roster) = analyze_impact(
            &guard.0,
            None,
            None,
            Some(&[String::from("type/kernel/src/lib.rs")]),
        )
        .map_err(err)?;
        let missing_sub: Vec<&str> = missing_roster
            .get("affected_subrepos")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().filter_map(JsonValue::as_str).collect())
            .unwrap_or_default();
        if missing_roster
            .get("fallback_full")
            .and_then(JsonValue::as_bool)
            != Some(true)
            || missing_sub != ["*"]
            || missing_roster
                .get("fallback_reasons_count")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                < 1
        {
            return Err(format!(
                "缺失 edge-roster.json 须触发全量回退与原因：{missing_roster:?}"
            ));
        }
        let (_, summary) = analyze_impact(
            Path::new("."),
            None,
            None,
            Some(&[String::from("crates.lock.json")]),
        )
        .map_err(err)?;
        let checks: Vec<&str> = summary
            .get("affected_checks")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().filter_map(JsonValue::as_str).collect())
            .unwrap_or_default();
        if checks
            != [
                "contracts",
                "dependencies",
                "evidence",
                "ownership",
                "registry",
            ]
            || summary
                .get("fallback_reasons_count")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                < 1
        {
            return Err(format!(
                "affected_checks 须按码点序输出且含回退原因：{checks:?}"
            ));
        }
        Ok(())
    }
}
