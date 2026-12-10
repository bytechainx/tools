// [INPUT]: 依赖 `crate::deps::detect_cycles`、`crate::error::ToolError`、`crate::json::{parse_json, JsonValue}`、`crate::probe_optional_path` 与 `crate::read_contained_utf8_no_symlink`，解析工作区 `edge-roster.json` 与受管仓集合。
// [OUTPUT]: 提供 `DepGraph`、`ReverseImpactOutcome`、`norm_repo_name`、`extract_roster_graph` 与 `expand_reverse_impact`，在 `type-unification-edges/v1` 下自动注入 Feature 008 基线边并执行反向 BFS 闭包展开，同时在缺名册/畸形名册/环/未登记节点 fail-closed 回退时写入 `fallback_reasons`。
// [POS]: `src/impact.rs` 的依赖图提取与反向传递闭包子模块，与工作区 JS `guds-impact.mjs` 保持边语义、畸形名册校验与基线边完全同构。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 跨仓依赖图提取与反向传递闭包分析引擎。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use crate::error::ToolError;
use crate::json::{parse_json, JsonValue};

/// 默认跨仓依赖边白名单相对路径。
const DEFAULT_EDGE_ROSTER_REL: &str =
    "specs/features/040-global-eight-unification-type-storage/contracts/edge-roster.json";

/// Feature 008 规定的基础类型层内合法基线边（与 `deps.rs` 及 JS `FEATURE_008_BASELINE_EDGES` 严格对齐）。
const FEATURE_008_BASELINE_EDGES: &[(&str, &str)] =
    &[("decimalx", "kernel"), ("domainx", "decimalx")];

/// 正向与反向邻接表二元组 `(adj, rev)`。
pub(crate) type DepGraph = (
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeSet<String>>,
);

/// 反向传递闭包展开结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReverseImpactOutcome {
    /// 已正常展开全部直接与传递下游受影响子仓。
    Expanded,
    /// 依赖图存在结构异常、未登记节点或循环依赖，须按 fail-closed 触发全量回退。
    FallbackFull,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EdgeAuthPolicy {
    AllowImplicit,
    RequireTrue,
}

/// 去除仓库名空白与 `bytechainx/`、`xhyperium/` 命名空间前缀。
pub(crate) fn norm_repo_name(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("bytechainx/")
        .or_else(|| trimmed.strip_prefix("xhyperium/"))
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

/// 加载 `edge-roster.json` 构建依赖图并校验登记节点与无环性，随后沿反向邻接表 BFS 展开直接与传递下游受影响子仓。
/// 触发全量回退时向 `fallback_reasons` 写入可诊断的简体中文原因。
///
/// # Errors
///
/// 当 `edge-roster.json` 命中符号链接、无法安全读取或 JSON 语法/重复键非法时返回 `ToolError`。
pub(crate) fn expand_reverse_impact(
    root: &Path,
    known_names: &BTreeSet<String>,
    subrepos: &mut BTreeSet<String>,
    fallback_reasons: &mut BTreeSet<String>,
) -> Result<ReverseImpactOutcome, ToolError> {
    let roster_path = root.join(DEFAULT_EDGE_ROSTER_REL);
    if !crate::probe_optional_path(&roster_path)? {
        if !subrepos.is_empty() && !subrepos.contains("*") {
            fallback_reasons.insert(format!(
                "缺少依赖图契约 {DEFAULT_EDGE_ROSTER_REL}，无法计算子仓反向传递闭包（fail-closed）"
            ));
            return Ok(ReverseImpactOutcome::FallbackFull);
        }
        return Ok(ReverseImpactOutcome::Expanded);
    }
    let raw = crate::read_contained_utf8_no_symlink(root, DEFAULT_EDGE_ROSTER_REL)?;
    let doc = parse_json(&raw).map_err(|detail| ToolError::Parse {
        path: String::from(DEFAULT_EDGE_ROSTER_REL),
        detail,
    })?;
    if doc.as_object().is_none() {
        fallback_reasons.insert(String::from("edge-roster.json 必须为 JSON 对象"));
        return Ok(ReverseImpactOutcome::FallbackFull);
    }
    let Some((adj, rev)) = extract_roster_graph(&doc) else {
        fallback_reasons.insert(String::from(
            "edge-roster.json 缺少合法边数组或包含畸形边条目（fail-closed）",
        ));
        return Ok(ReverseImpactOutcome::FallbackFull);
    };
    let mut missing_nodes = BTreeSet::new();
    for (from, tos) in &adj {
        if !known_names.contains(from) {
            missing_nodes.insert(from.clone());
        }
        for to in tos {
            if !known_names.contains(to) {
                missing_nodes.insert(to.clone());
            }
        }
    }
    let has_missing = !missing_nodes.is_empty();
    if has_missing {
        let joined = missing_nodes.into_iter().collect::<Vec<_>>().join(", ");
        fallback_reasons.insert(format!(
            "依赖图引用未在 crates.lock.json 登记的节点：{joined}"
        ));
    }
    let cycles = crate::deps::detect_cycles(&adj);
    if !cycles.is_empty() {
        let paths: Vec<String> = cycles.iter().map(|c| c.join(" -> ")).collect();
        fallback_reasons.insert(format!("依赖图存在循环依赖：{}", paths.join("; ")));
    }
    if has_missing || !cycles.is_empty() {
        return Ok(ReverseImpactOutcome::FallbackFull);
    }
    if subrepos.is_empty() || subrepos.contains("*") {
        return Ok(ReverseImpactOutcome::Expanded);
    }
    let mut queue: VecDeque<String> = subrepos.iter().cloned().collect();
    while let Some(node) = queue.pop_front() {
        if let Some(dependents) = rev.get(&node) {
            for dep in dependents {
                if subrepos.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    Ok(ReverseImpactOutcome::Expanded)
}

/// 从 `edge-roster.json` 文档提取正向与反向跨仓依赖图；当名册结构或边条目畸形时返回 `None` 触发 fail-closed。
///
/// 当 `policy_version == "type-unification-edges/v1"` 且 `type_crates` 非空时，自动注入
/// `FEATURE_008_BASELINE_EDGES`；并依次收集 `baseline_edges`、`authorized_edges`（无需
/// `authorized: true`）、`allowed_edges`（须 `authorized: true`）与 `edges` 中的有效授权边。
pub(crate) fn extract_roster_graph(doc: &JsonValue) -> Option<DepGraph> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let is_type_unification =
        doc.get("policy_version").and_then(JsonValue::as_str) == Some("type-unification-edges/v1");
    let has_type_crates = doc
        .get("type_crates")
        .and_then(JsonValue::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|v| v.as_str().is_some_and(|s| !norm_repo_name(s).is_empty()))
        });
    if is_type_unification && has_type_crates {
        for &(from, to) in FEATURE_008_BASELINE_EDGES {
            add_graph_edge(&mut adj, &mut rev, from.to_string(), to.to_string());
        }
    }

    let mut has_any_edge_field = false;
    for field in [
        "baseline_edges",
        "authorized_edges",
        "allowed_edges",
        "edges",
    ] {
        if let Some(val) = doc.get(field) {
            val.as_array()?;
            has_any_edge_field = true;
        }
    }
    if !has_any_edge_field && !is_type_unification {
        return None;
    }

    for (field, policy) in [
        ("baseline_edges", EdgeAuthPolicy::AllowImplicit),
        ("authorized_edges", EdgeAuthPolicy::AllowImplicit),
        ("allowed_edges", EdgeAuthPolicy::RequireTrue),
    ] {
        if !collect_named_edge_list(doc, field, policy, &mut adj, &mut rev) {
            return None;
        }
    }

    let has_allowed = doc
        .get("allowed_edges")
        .and_then(JsonValue::as_array)
        .is_some()
        || doc
            .get("authorized_edges")
            .and_then(JsonValue::as_array)
            .is_some();
    if !collect_legacy_edges(doc, has_allowed, &mut adj, &mut rev) {
        return None;
    }
    Some((adj, rev))
}

enum EntryEndpoints {
    Pairs(Vec<String>, Vec<String>),
    WildcardForbidden,
}

fn parse_optional_status(entry: &JsonValue) -> Option<&str> {
    match entry.get("admission_status") {
        None | Some(JsonValue::Null) => Some(""),
        Some(JsonValue::Str(s)) => Some(s.trim()),
        Some(_) => None,
    }
}

fn is_valid_node_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(char::is_control)
}

fn parse_entry_endpoints(entry: &JsonValue, status: &str) -> Option<EntryEndpoints> {
    entry.as_object()?;
    if entry.get("from").is_some() || entry.get("to").is_some() {
        let raw_f = entry.get("from").and_then(JsonValue::as_str)?;
        let raw_t = entry.get("to").and_then(JsonValue::as_str)?;
        if raw_f.chars().any(char::is_control) || raw_t.chars().any(char::is_control) {
            return None;
        }
        if raw_f.contains('*') || raw_t.contains('*') {
            return (status == "FORBIDDEN" && !raw_f.trim().is_empty() && !raw_t.trim().is_empty())
                .then_some(EntryEndpoints::WildcardForbidden);
        }
        let (f, t) = (norm_repo_name(raw_f), norm_repo_name(raw_t));
        if !is_valid_node_name(&f) || !is_valid_node_name(&t) {
            return None;
        }
        return Some(EntryEndpoints::Pairs(vec![f], vec![t]));
    }
    if entry.get("from_repo").is_some() || entry.get("to_repo").is_some() {
        let raw_f = entry.get("from_repo").and_then(JsonValue::as_str)?;
        let raw_t = entry.get("to_repo").and_then(JsonValue::as_str)?;
        if raw_f.chars().any(char::is_control) || raw_t.chars().any(char::is_control) {
            return None;
        }
        if raw_f.contains('*') || raw_t.contains('*') {
            return (status == "FORBIDDEN" && !raw_f.trim().is_empty() && !raw_t.trim().is_empty())
                .then_some(EntryEndpoints::WildcardForbidden);
        }
        let froms: Vec<String> = raw_f
            .split(',')
            .map(norm_repo_name)
            .filter(|s| !s.is_empty())
            .collect();
        let tos: Vec<String> = raw_t
            .split(',')
            .map(norm_repo_name)
            .filter(|s| !s.is_empty())
            .collect();
        if froms.is_empty() || tos.is_empty() {
            return None;
        }
        return Some(EntryEndpoints::Pairs(froms, tos));
    }
    None
}

fn collect_named_edge_list(
    doc: &JsonValue,
    field: &str,
    policy: EdgeAuthPolicy,
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    rev: &mut BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let Some(arr) = doc.get(field).and_then(JsonValue::as_array) else {
        return true;
    };
    for entry in arr {
        let Some(status) = parse_optional_status(entry) else {
            return false;
        };
        let Some(endpoints) = parse_entry_endpoints(entry, status) else {
            return false;
        };
        if status == "FORBIDDEN" {
            continue;
        }
        let auth = entry.get("authorized").and_then(JsonValue::as_bool);
        let permitted = match policy {
            EdgeAuthPolicy::RequireTrue => auth == Some(true),
            EdgeAuthPolicy::AllowImplicit => auth != Some(false),
        };
        if !permitted {
            continue;
        }
        if let EntryEndpoints::Pairs(froms, tos) = endpoints {
            insert_endpoint_pairs(adj, rev, &froms, &tos);
        }
    }
    true
}

fn collect_legacy_edges(
    doc: &JsonValue,
    has_allowed: bool,
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    rev: &mut BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let Some(arr) = doc.get("edges").and_then(JsonValue::as_array) else {
        return true;
    };
    for entry in arr {
        let Some(status) = parse_optional_status(entry) else {
            return false;
        };
        let Some(endpoints) = parse_entry_endpoints(entry, status) else {
            return false;
        };
        let auth = entry.get("authorized").and_then(JsonValue::as_bool);
        if status == "FORBIDDEN" || auth == Some(false) {
            continue;
        }
        let EntryEndpoints::Pairs(froms, tos) = endpoints else {
            continue;
        };
        let has_direct_ft = entry.get("from").is_some() && entry.get("to").is_some();
        if has_allowed && !has_direct_ft {
            continue;
        }
        let admitted = match status {
            ""
            | "AUTHORIZED"
            | "EXISTING_AUTHORIZED_CONFIRMED"
            | "EXISTING_AUTHORIZED_CONFIRMED_D8A"
            | "EXISTING_RUNTIME_AUTHORIZED_D8A" => true,
            "ADMITTED" => auth == Some(true),
            _ => false,
        };
        if admitted {
            insert_endpoint_pairs(adj, rev, &froms, &tos);
        }
    }
    true
}

fn insert_endpoint_pairs(
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    rev: &mut BTreeMap<String, BTreeSet<String>>,
    froms: &[String],
    tos: &[String],
) {
    for f in froms {
        for t in tos {
            add_graph_edge(adj, rev, f.clone(), t.clone());
        }
    }
}

fn add_graph_edge(
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    rev: &mut BTreeMap<String, BTreeSet<String>>,
    from: String,
    to: String,
) {
    if from.is_empty()
        || to.is_empty()
        || from.chars().any(char::is_control)
        || to.chars().any(char::is_control)
    {
        return;
    }
    adj.entry(from.clone()).or_default().insert(to.clone());
    rev.entry(to).or_default().insert(from);
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static GRAPH_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Result<Self, String> {
            let seq = GRAPH_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "guds-impact-graph-{tag}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            Ok(Self(dir))
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn parse_doc(raw: &str) -> Result<JsonValue, String> {
        parse_json(raw).map_err(|e| format!("测试 JSON 解析失败：{e}"))
    }

    #[test]
    fn type_unification_roster_injects_feature_008_baseline_edges() -> Result<(), String> {
        let doc = parse_doc(
            r#"{"policy_version":"type-unification-edges/v1","type_crates":["kernel","decimalx","temporal","domainx"],"allowed_edges":[{"from":"bea.rs","to":"kernel","authorized":true}]}"#,
        )?;
        let Some((adj, rev)) = extract_roster_graph(&doc) else {
            return Err(String::from("合法 type-unification-edges/v1 名册不应失败"));
        };
        if !adj.get("decimalx").is_some_and(|s| s.contains("kernel")) {
            return Err(String::from(
                "type-unification-edges/v1 须注入 decimalx -> kernel 基线边",
            ));
        }
        if !adj.get("domainx").is_some_and(|s| s.contains("decimalx")) {
            return Err(String::from(
                "type-unification-edges/v1 须注入 domainx -> decimalx 基线边",
            ));
        }
        if !rev
            .get("kernel")
            .is_some_and(|s| s.contains("decimalx") && s.contains("bea.rs"))
        {
            return Err(String::from("kernel 反向邻接表须包含 decimalx 与 bea.rs"));
        }

        let empty_tc = parse_doc(
            r#"{"policy_version":"type-unification-edges/v1","type_crates":[],"allowed_edges":[]}"#,
        )?;
        let Some((empty_adj, _)) = extract_roster_graph(&empty_tc) else {
            return Err(String::from("空 allowed_edges 合法名册不应失败"));
        };
        if !empty_adj.is_empty() {
            return Err(String::from(
                "type_crates 为空时不应注入 Feature 008 基线边",
            ));
        }
        Ok(())
    }

    #[test]
    fn baseline_authorized_and_allowed_edges_follow_auth_rules() -> Result<(), String> {
        let doc = parse_doc(
            r#"{
                "baseline_edges":[{"from":"a","to":"b"},{"from":"x","to":"y","authorized":false}],
                "authorized_edges":[{"from":"c","to":"a"},{"from":"d","to":"a","admission_status":"FORBIDDEN"}],
                "allowed_edges":[{"from":"e","to":"c","authorized":true},{"from":"f","to":"c"}]
            }"#,
        )?;
        let Some((adj, _)) = extract_roster_graph(&doc) else {
            return Err(String::from("合法三类边清单不应返回 None"));
        };
        if !adj.get("a").is_some_and(|s| s.contains("b")) || adj.contains_key("x") {
            return Err(format!("baseline_edges 授权策略异常：{adj:?}"));
        }
        if !adj.get("c").is_some_and(|s| s.contains("a")) || adj.contains_key("d") {
            return Err(format!("authorized_edges 授权策略异常：{adj:?}"));
        }
        if !adj.get("e").is_some_and(|s| s.contains("c")) || adj.contains_key("f") {
            return Err(format!("allowed_edges 授权策略异常：{adj:?}"));
        }
        Ok(())
    }

    #[test]
    fn malformed_roster_fields_and_missing_roster_trigger_fallback() -> Result<(), String> {
        for raw in [
            r#"{"schema_version":1}"#,
            r#"{"allowed_edges":"not-an-array"}"#,
            r#"{"edges":{}}"#,
            r#"{"baseline_edges":123}"#,
            r#"{"authorized_edges":null}"#,
            r#"{"allowed_edges":[{"from":"a"}]}"#,
            r#"{"edges":[{"edge_id":"E-99"}]}"#,
            r#"{"edges":[{"from_repo":"infra/*","to_repo":"type/*","admission_status":"AUTHORIZED"}]}"#,
            r#"{"edges":[{"from_repo":"yahoo.rs","to_repo":" , , ","admission_status":"AUTHORIZED"}]}"#,
        ] {
            let doc = parse_doc(raw)?;
            if extract_roster_graph(&doc).is_some() {
                return Err(format!("畸形名册须返回 None 触发 FallbackFull：{raw}"));
            }
        }
        let wildcard_forbidden = parse_doc(
            r#"{"edges":[{"from_repo":"infra/*","to_repo":"type/*","admission_status":"FORBIDDEN"}]}"#,
        )?;
        if extract_roster_graph(&wildcard_forbidden).is_none() {
            return Err(String::from("合法通配 FORBIDDEN 边不应触发畸形回退"));
        }

        let guard = TempDirGuard::new("missing-roster")?;
        let known = BTreeSet::from([String::from("kernel")]);
        let mut subs = BTreeSet::from([String::from("kernel")]);
        let mut reasons = BTreeSet::new();
        let missing = expand_reverse_impact(&guard.0, &known, &mut subs, &mut reasons)
            .map_err(|e| e.to_string())?;
        if missing != ReverseImpactOutcome::FallbackFull || reasons.is_empty() {
            return Err(format!(
                "缺失名册且 subrepos 非空须 FallbackFull 且含原因：{missing:?}, {reasons:?}"
            ));
        }
        let mut empty_subs = BTreeSet::new();
        let mut empty_reasons = BTreeSet::new();
        let no_sub = expand_reverse_impact(&guard.0, &known, &mut empty_subs, &mut empty_reasons)
            .map_err(|e| e.to_string())?;
        if no_sub != ReverseImpactOutcome::Expanded || !empty_reasons.is_empty() {
            return Err(format!(
                "缺失名册但 subrepos 为空应保持 Expanded：{no_sub:?}"
            ));
        }
        let mut star_subs = BTreeSet::from([String::from("*")]);
        let mut star_reasons = BTreeSet::new();
        let star = expand_reverse_impact(&guard.0, &known, &mut star_subs, &mut star_reasons)
            .map_err(|e| e.to_string())?;
        if star != ReverseImpactOutcome::Expanded || !star_reasons.is_empty() {
            return Err(format!("缺失名册且已含 * 应保持 Expanded：{star:?}"));
        }
        Ok(())
    }

    #[test]
    fn reverse_closure_matches_workspace_kernel_affected_subrepos() -> Result<(), String> {
        let guard = TempDirGuard::new("kernel")?;
        let roster_dir = guard
            .0
            .join("specs/features/040-global-eight-unification-type-storage/contracts");
        std::fs::create_dir_all(&roster_dir).map_err(|e| e.to_string())?;
        std::fs::write(
            roster_dir.join("edge-roster.json"),
            r#"{
                "schema_version":1,
                "policy_version":"type-unification-edges/v1",
                "type_crates":["kernel","decimalx","temporal","domainx"],
                "allowed_edges":[
                    {"from":"bea.rs","to":"kernel","authorized":true},
                    {"from":"bea.rs","to":"decimalx","authorized":true},
                    {"from":"bea.rs","to":"domainx","authorized":true},
                    {"from":"bea.rs","to":"temporal","authorized":true},
                    {"from":"binance","to":"decimalx","authorized":true},
                    {"from":"domainx","to":"temporal","authorized":true},
                    {"from":"yahoo.rs","to":"decimalx","authorized":true},
                    {"from":"market_data","to":"decimalx","authorized":true},
                    {"from":"market_data","to":"temporal","authorized":true},
                    {"from":"fred.rs","to":"decimalx","authorized":false}
                ]
            }"#,
        )
        .map_err(|e| e.to_string())?;
        let known: BTreeSet<String> = [
            "kernel",
            "decimalx",
            "temporal",
            "domainx",
            "bea.rs",
            "binance",
            "yahoo.rs",
            "market_data",
            "fred.rs",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut subs = BTreeSet::from([String::from("kernel")]);
        let mut reasons = BTreeSet::new();
        let outcome = expand_reverse_impact(&guard.0, &known, &mut subs, &mut reasons)
            .map_err(|e| e.to_string())?;
        if outcome != ReverseImpactOutcome::Expanded || !reasons.is_empty() {
            return Err(format!("合法依赖图不应触发全量回退：{outcome:?}"));
        }
        let got: Vec<&str> = subs.iter().map(String::as_str).collect();
        if got
            != [
                "bea.rs",
                "binance",
                "decimalx",
                "domainx",
                "kernel",
                "market_data",
                "yahoo.rs",
            ]
        {
            return Err(format!("kernel 反向闭包与工作区 JS 输出不一致：{got:?}"));
        }
        Ok(())
    }

    #[test]
    fn reverse_expand_cycle_and_unregistered_node_trigger_fallback() -> Result<(), String> {
        let guard = TempDirGuard::new("fallback")?;
        let roster_dir = guard
            .0
            .join("specs/features/040-global-eight-unification-type-storage/contracts");
        std::fs::create_dir_all(&roster_dir).map_err(|e| e.to_string())?;
        let known: BTreeSet<String> = ["temporal", "domainx"]
            .into_iter()
            .map(String::from)
            .collect();

        std::fs::write(
            roster_dir.join("edge-roster.json"),
            r#"{"schema_version":1,"allowed_edges":[{"from":"domainx","to":"temporal","authorized":true},{"from":"temporal","to":"domainx","authorized":true}]}"#,
        )
        .map_err(|e| e.to_string())?;
        let mut subs = BTreeSet::from([String::from("temporal")]);
        let mut cyc_reasons = BTreeSet::new();
        let cyc = expand_reverse_impact(&guard.0, &known, &mut subs, &mut cyc_reasons)
            .map_err(|e| e.to_string())?;
        if cyc != ReverseImpactOutcome::FallbackFull || cyc_reasons.is_empty() {
            return Err(format!(
                "含环依赖图须触发 fail-closed 全量回退并记录原因：{cyc:?}, {cyc_reasons:?}"
            ));
        }

        std::fs::write(
            roster_dir.join("edge-roster.json"),
            r#"{"schema_version":1,"allowed_edges":[{"from":"ghost","to":"temporal","authorized":true}]}"#,
        )
        .map_err(|e| e.to_string())?;
        let mut subs2 = BTreeSet::from([String::from("temporal")]);
        let mut unreg_reasons = BTreeSet::new();
        let unreg = expand_reverse_impact(&guard.0, &known, &mut subs2, &mut unreg_reasons)
            .map_err(|e| e.to_string())?;
        if unreg != ReverseImpactOutcome::FallbackFull || unreg_reasons.is_empty() {
            return Err(format!(
                "含未登记节点的依赖图须触发 fail-closed 全量回退并记录原因：{unreg:?}, {unreg_reasons:?}"
            ));
        }
        Ok(())
    }
}
