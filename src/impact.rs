//! GUDS 变更影响分析引擎（与工作区 W3 规则同构，fail-closed 全量回退）。
//!
//! [INPUT]: 依赖 `crate::deps::detect_cycles`、`crate::error`、`crate::json`、`crate::probe_optional_path`、`crate::read_contained_utf8_no_symlink`、`crate::ALL_VALIDATE_CHECKS` 与 `std::process::Command`，接收显式变更文件列表或 Git diff 引用范围。
//! [OUTPUT]: 导出 `analyze_impact`，结合 `crates.lock.json` 与 `edge-roster.json` 反向传递闭包输出受影响的 GUDS 检查项、子仓、Gate 与是否触发全量回退。
//! [POS]: `guds-validator` 的精准路径映射、反向依赖传递闭包与未知路径 fail-closed 影响分析引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Command;

use crate::error::{Finding, ToolError};
use crate::json::{parse_json, JsonValue};

/// 默认跨仓依赖边白名单相对路径。
const DEFAULT_EDGE_ROSTER_REL: &str =
    "specs/features/040-global-eight-unification-type-storage/contracts/edge-roster.json";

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

    let lock_index = load_known_lock_repos(root)?;
    let mut state = ImpactState::new(&lock_index.by_path);

    for (file, safety) in &normalized_map {
        if *safety == PathSafety::Unsafe {
            state.record_unknown(file);
        } else {
            apply_path_rule(&mut state, file);
        }
    }

    if !normalized_map.is_empty() && !state.fallback_full {
        expand_reverse_dependents(root, &lock_index.known_names, &mut state)?;
    }

    if state.fallback_full {
        for check in crate::ALL_VALIDATE_CHECKS {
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

    let summary = build_impact_summary(used_base, used_head, normalized_map, state);
    Ok((Vec::new(), summary))
}

fn build_impact_summary(
    used_base: Option<String>,
    used_head: Option<String>,
    normalized_map: BTreeMap<String, PathSafety>,
    state: ImpactState<'_>,
) -> JsonValue {
    let to_i64 = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let changed_files: Vec<JsonValue> = normalized_map.into_keys().map(JsonValue::Str).collect();
    let matched_rules: Vec<JsonValue> = state
        .matched_rules
        .into_iter()
        .map(JsonValue::Str)
        .collect();
    let affected_checks: Vec<JsonValue> = state.checks.into_iter().map(JsonValue::Str).collect();
    let affected_subrepos: Vec<JsonValue> =
        state.subrepos.into_iter().map(JsonValue::Str).collect();
    let affected_gates: Vec<JsonValue> = state.gates.into_iter().map(JsonValue::Str).collect();
    let unknown_files: Vec<JsonValue> = state
        .unknown_files
        .into_iter()
        .map(JsonValue::Str)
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
        "changed_files_count".to_string(),
        JsonValue::Int(to_i64(changed_files.len())),
    );
    summary.insert(
        "matched_rules_count".to_string(),
        JsonValue::Int(to_i64(matched_rules.len())),
    );
    summary.insert(
        "affected_checks_count".to_string(),
        JsonValue::Int(to_i64(affected_checks.len())),
    );
    summary.insert(
        "affected_subrepos_count".to_string(),
        JsonValue::Int(to_i64(affected_subrepos.len())),
    );
    summary.insert(
        "affected_gates_count".to_string(),
        JsonValue::Int(to_i64(affected_gates.len())),
    );
    summary.insert(
        "unknown_files_count".to_string(),
        JsonValue::Int(to_i64(unknown_files.len())),
    );
    summary.insert("finding_count".to_string(), JsonValue::Int(0));
    summary.insert("changed_files".to_string(), JsonValue::Array(changed_files));
    summary.insert("matched_rules".to_string(), JsonValue::Array(matched_rules));
    summary.insert(
        "affected_checks".to_string(),
        JsonValue::Array(affected_checks),
    );
    summary.insert(
        "affected_subrepos".to_string(),
        JsonValue::Array(affected_subrepos),
    );
    summary.insert(
        "affected_gates".to_string(),
        JsonValue::Array(affected_gates),
    );
    summary.insert(
        "fallback_full".to_string(),
        JsonValue::Bool(state.fallback_full),
    );
    summary.insert("unknown_files".to_string(), JsonValue::Array(unknown_files));
    JsonValue::Object(summary)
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
        if let Some(reg_name) = lookup_registered_repo(state.known_lock_repos, "type", crate_name) {
            state.matched_rules.insert("type-subrepo".to_string());
            insert_all(
                &mut state.checks,
                &["ownership", "dependencies", "contracts"],
            );
            state.subrepos.insert(reg_name.to_string());
            insert_all(&mut state.gates, &["GATE-L1", "GATE-L3"]);
        } else {
            state.record_unknown(file);
        }
    } else if let Some(crate_name) = extract_second_segment(file, "infra/") {
        if let Some(reg_name) = lookup_registered_repo(state.known_lock_repos, "infra", crate_name)
        {
            state.matched_rules.insert("infra-subrepo".to_string());
            insert_all(&mut state.checks, &["dependencies"]);
            state.subrepos.insert(reg_name.to_string());
            insert_all(&mut state.gates, &["GATE-L1", "GATE-L5", "GATE-L7"]);
        } else {
            state.record_unknown(file);
        }
    } else if let Some(subrepo) = extract_data_domain_subrepo(file, state.known_lock_repos) {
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

#[derive(Default)]
struct LockRepoIndex {
    by_path: BTreeMap<String, String>,
    known_names: BTreeSet<String>,
}

/// 读取 `crates.lock.json`（兼容 `repos`/`crates`）中已登记的 `path -> name` 映射与仓名集合。
///
/// 锁文件缺失时返回空索引（促使全部子仓路径按 fail-closed 归入 `unknown_files` 并触发 `fallback_full = true`）；
/// 含非法越界 `path` 返回 `ToolError::InvalidArg`（exit 2）；为符号链接或非法 JSON 返回 `ToolError`。
fn load_known_lock_repos(root: &Path) -> Result<LockRepoIndex, ToolError> {
    let mut idx = LockRepoIndex::default();
    let lock_path = root.join("crates.lock.json");
    if !crate::probe_optional_path(&lock_path)? {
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
                let norm = validate_lock_repo_path(&raw_name, raw_path)?;
                idx.by_path.insert(norm, raw_name);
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

fn norm_repo_name(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix("bytechainx/")
        .or_else(|| t.strip_prefix("xhyperium/"))
        .unwrap_or(t)
        .trim()
        .to_string()
}

/// 加载 `edge-roster.json` 构建依赖图并判环与校验登记节点，通过反向邻接表 BFS 展开直接与传递下游受影响子仓。
fn expand_reverse_dependents(
    root: &Path,
    known_names: &BTreeSet<String>,
    state: &mut ImpactState<'_>,
) -> Result<(), ToolError> {
    let roster_path = root.join(DEFAULT_EDGE_ROSTER_REL);
    if !crate::probe_optional_path(&roster_path)? {
        return Ok(());
    }
    let raw = crate::read_contained_utf8_no_symlink(root, DEFAULT_EDGE_ROSTER_REL)?;
    let doc = parse_json(&raw).map_err(|detail| ToolError::Parse {
        path: String::from(DEFAULT_EDGE_ROSTER_REL),
        detail,
    })?;
    if doc.as_object().is_none() {
        state.fallback_full = true;
        return Ok(());
    }
    let (adj, rev) = extract_roster_graph(&doc);
    let has_unknown_node = adj.iter().any(|(from, tos)| {
        !known_names.contains(from) || tos.iter().any(|to| !known_names.contains(to))
    });
    if has_unknown_node || !crate::deps::detect_cycles(&adj).is_empty() {
        state.fallback_full = true;
        return Ok(());
    }
    if state.subrepos.is_empty() || state.subrepos.contains("*") {
        return Ok(());
    }
    let mut queue: VecDeque<String> = state.subrepos.iter().cloned().collect();
    while let Some(node) = queue.pop_front() {
        if let Some(dependents) = rev.get(&node) {
            for dep in dependents {
                if state.subrepos.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    Ok(())
}

type DepGraph = (
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeSet<String>>,
);

fn extract_roster_graph(doc: &JsonValue) -> DepGraph {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut add_edge = |from: String, to: String| {
        adj.entry(from.clone()).or_default().insert(to.clone());
        rev.entry(to).or_default().insert(from);
    };
    let has_allowed = doc
        .get("allowed_edges")
        .and_then(JsonValue::as_array)
        .is_some();
    if let Some(arr) = doc.get("allowed_edges").and_then(JsonValue::as_array) {
        for e in arr {
            if e.get("authorized").and_then(JsonValue::as_bool) != Some(true) {
                continue;
            }
            if let (Some(f), Some(t)) = (
                e.get("from")
                    .and_then(JsonValue::as_str)
                    .map(norm_repo_name),
                e.get("to").and_then(JsonValue::as_str).map(norm_repo_name),
            ) {
                if !f.is_empty() && !t.is_empty() {
                    add_edge(f, t);
                }
            }
        }
    }
    if let Some(arr) = doc.get("edges").and_then(JsonValue::as_array) {
        for e in arr {
            let st = e
                .get("admission_status")
                .and_then(JsonValue::as_str)
                .map_or("", str::trim);
            let auth = e.get("authorized").and_then(JsonValue::as_bool);
            if st == "FORBIDDEN" || auth == Some(false) {
                continue;
            }
            let has_direct_ft = e.get("from").is_some() && e.get("to").is_some();
            if has_allowed && !has_direct_ft {
                continue;
            }
            let admitted = match st {
                ""
                | "AUTHORIZED"
                | "EXISTING_AUTHORIZED_CONFIRMED"
                | "EXISTING_AUTHORIZED_CONFIRMED_D8A"
                | "EXISTING_RUNTIME_AUTHORIZED_D8A" => true,
                "ADMITTED" => auth == Some(true),
                _ => false,
            };
            if !admitted {
                continue;
            }
            let fr = e
                .get("from_repo")
                .or_else(|| e.get("from"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let tr = e
                .get("to_repo")
                .or_else(|| e.get("to"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if fr.is_empty() || tr.is_empty() || fr.contains('*') || tr.contains('*') {
                continue;
            }
            for f in fr.split(',').map(norm_repo_name).filter(|s| !s.is_empty()) {
                for t in tr.split(',').map(norm_repo_name).filter(|s| !s.is_empty()) {
                    add_edge(f.clone(), t);
                }
            }
        }
    }
    (adj, rev)
}

/// 校验 `<layer>/<crate>` 是否已在 `crates.lock.json` 中登记并返回其规范仓名。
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

/// 从带目录前缀的路径（如 `type/<crate>/...`）提取安全二级仓名。
fn extract_second_segment<'a>(file: &'a str, prefix: &str) -> Option<&'a str> {
    let (seg, tail) = file.strip_prefix(prefix)?.split_once('/')?;
    (!seg.is_empty() && !tail.is_empty() && is_safe_repo_name(seg)).then_some(seg)
}

/// 提取 `market_data*` / `macro_data*` 数据领域路径对应的受管登记子仓名。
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
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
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
        ])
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
        assert_eq!(
            extract_data_domain_subrepo("market_data.rs/src/lib.rs", &lock),
            Some("market_data"),
            "market_data.rs 应命中"
        );
        assert_eq!(
            extract_data_domain_subrepo("market_data/binance.rs/src/lib.rs", &lock),
            Some("binance"),
            "binance 应命中"
        );
        assert_eq!(
            extract_data_domain_subrepo("market_data/nonexistent_sub/src/lib.rs", &lock),
            None,
            "未登记子仓须返回 None"
        );
        assert_eq!(
            extract_data_domain_subrepo("macro_data/fred.rs/src/lib.rs", &lock),
            Some("fred.rs"),
            "fred.rs 应命中"
        );
        assert_eq!(
            extract_data_domain_subrepo("market_data/README.md", &lock),
            None,
            "market_data/README.md 禁止误匹配 market_data.rs"
        );
        assert_eq!(
            extract_data_domain_subrepo("macro_data/README.md", &lock),
            None,
            "macro_data/README.md 须 fail-closed"
        );
        assert_eq!(
            extract_data_domain_subrepo("market_data/binance.rs/src/lib.rs", &BTreeMap::new()),
            None,
            "缺锁须 fail-closed"
        );
    }

    #[test]
    fn reverse_bfs_cycle_unregistered_node_and_bad_lock_path() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!("guds-impact-unit-{}", std::process::id()));
        let roster_dir =
            base.join("specs/features/040-global-eight-unification-type-storage/contracts");
        std::fs::create_dir_all(&roster_dir).map_err(|e| e.to_string())?;
        std::fs::write(base.join("crates.lock.json"), r#"{"schema_version":1,"repos":[{"name":"temporal","path":"type/temporal"},{"name":"domainx","path":"type/domainx"},{"name":"bea.rs","path":"macro_data/bea.rs"}]}"#).map_err(|e| e.to_string())?;
        std::fs::write(roster_dir.join("edge-roster.json"), r#"{"schema_version":1,"allowed_edges":[{"from":"domainx","to":"temporal","authorized":true},{"from":"bea.rs","to":"domainx","authorized":true}]}"#).map_err(|e| e.to_string())?;
        let (_, summary) = analyze_impact(
            &base,
            None,
            None,
            Some(&[String::from("type/temporal/src/lib.rs")]),
        )
        .map_err(|e| e.to_string())?;
        let subs: Vec<&str> = summary
            .get("affected_subrepos")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().filter_map(JsonValue::as_str).collect())
            .unwrap_or_default();
        if subs != ["bea.rs", "domainx", "temporal"]
            || summary.get("fallback_full").and_then(JsonValue::as_bool) != Some(false)
        {
            return Err(format!("反向 BFS 异常：subs={subs:?}, summary={summary:?}"));
        }
        std::fs::write(roster_dir.join("edge-roster.json"), r#"{"schema_version":1,"allowed_edges":[{"from":"domainx","to":"temporal","authorized":true},{"from":"temporal","to":"domainx","authorized":true}]}"#).map_err(|e| e.to_string())?;
        let (_, cyc) = analyze_impact(
            &base,
            None,
            None,
            Some(&[String::from("type/temporal/src/lib.rs")]),
        )
        .map_err(|e| e.to_string())?;
        if cyc.get("fallback_full").and_then(JsonValue::as_bool) != Some(true) {
            return Err(format!("含环依赖图须 fail-closed：{cyc:?}"));
        }
        std::fs::write(roster_dir.join("edge-roster.json"), r#"{"schema_version":1,"allowed_edges":[{"from":"ghost","to":"temporal","authorized":true}]}"#).map_err(|e| e.to_string())?;
        let (_, unreg) = analyze_impact(
            &base,
            None,
            None,
            Some(&[String::from("type/temporal/src/lib.rs")]),
        )
        .map_err(|e| e.to_string())?;
        if unreg.get("fallback_full").and_then(JsonValue::as_bool) != Some(true) {
            return Err(format!("未登记节点须 fail-closed：{unreg:?}"));
        }
        std::fs::write(
            base.join("crates.lock.json"),
            r#"{"schema_version":1,"repos":[{"name":"evil","path":"../escape"}]}"#,
        )
        .map_err(|e| e.to_string())?;
        if !matches!(
            analyze_impact(
                &base,
                None,
                None,
                Some(&[String::from("type/temporal/src/lib.rs")])
            ),
            Err(ToolError::InvalidArg(_))
        ) {
            return Err(String::from("越界 lock path 须抛 InvalidArg"));
        }
        if !matches!(
            analyze_impact(
                &base,
                Some("main"),
                None,
                Some(&[String::from("type/temporal/src/lib.rs")])
            ),
            Err(ToolError::InvalidArg(_))
        ) {
            return Err(String::from("files 与 base 互斥须抛 InvalidArg"));
        }
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn affected_checks_are_sorted_in_codepoint_order() {
        let result = analyze_impact(
            Path::new("."),
            None,
            None,
            Some(&[String::from("crates.lock.json")]),
        );
        assert!(result.is_ok(), "控制面影响分析不应抛错");
        if let Ok((_, summary)) = result {
            let checks: Vec<&str> = summary
                .get("affected_checks")
                .and_then(JsonValue::as_array)
                .map(|arr| arr.iter().filter_map(JsonValue::as_str).collect())
                .unwrap_or_default();
            assert_eq!(
                checks,
                vec![
                    "contracts",
                    "dependencies",
                    "evidence",
                    "ownership",
                    "registry"
                ],
                "affected_checks 必须严格按码点序输出"
            );
        }
    }
}
