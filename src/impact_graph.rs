//! GUDS 跨仓依赖图提取与反向传递闭包分析引擎。
//!
//! [INPUT]: 依赖 `crate::deps::detect_cycles`、`crate::error::ToolError`、`crate::json::{parse_json, JsonValue}`、`crate::probe_optional_path` 与 `crate::read_contained_utf8_no_symlink`，解析工作区 `edge-roster.json` 与受管仓集合。
//! [OUTPUT]: 提供 `DepGraph`、`ReverseImpactOutcome`、`norm_repo_name`、`extract_roster_graph` 与 `expand_reverse_impact`，在 `type-unification-edges/v1` 下自动注入 Feature 008 基线边并执行反向 BFS 闭包展开与环/未登记节点 fail-closed 判定。
//! [POS]: `src/impact.rs` 的依赖图提取与反向传递闭包子模块，与工作区 JS `guds-impact.mjs` 保持边语义与基线边完全同构。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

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
///
/// # Errors
///
/// 当 `edge-roster.json` 命中符号链接、无法安全读取或 JSON 语法/重复键非法时返回 `ToolError`。
pub(crate) fn expand_reverse_impact(
    root: &Path,
    known_names: &BTreeSet<String>,
    subrepos: &mut BTreeSet<String>,
) -> Result<ReverseImpactOutcome, ToolError> {
    let roster_path = root.join(DEFAULT_EDGE_ROSTER_REL);
    if !crate::probe_optional_path(&roster_path)? {
        return Ok(ReverseImpactOutcome::Expanded);
    }
    let raw = crate::read_contained_utf8_no_symlink(root, DEFAULT_EDGE_ROSTER_REL)?;
    let doc = parse_json(&raw).map_err(|detail| ToolError::Parse {
        path: String::from(DEFAULT_EDGE_ROSTER_REL),
        detail,
    })?;
    if doc.as_object().is_none() {
        return Ok(ReverseImpactOutcome::FallbackFull);
    }
    let (adj, rev) = extract_roster_graph(&doc);
    let has_unknown_node = adj.iter().any(|(from, tos)| {
        !known_names.contains(from) || tos.iter().any(|to| !known_names.contains(to))
    });
    if has_unknown_node || !crate::deps::detect_cycles(&adj).is_empty() {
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

/// 从 `edge-roster.json` 文档提取正向与反向跨仓依赖图。
///
/// 当 `policy_version == "type-unification-edges/v1"` 且 `type_crates` 非空时，自动注入
/// `FEATURE_008_BASELINE_EDGES`；并依次收集 `baseline_edges`、`authorized_edges`（无需
/// `authorized: true`）、`allowed_edges`（须 `authorized: true`）与 `edges` 中的有效授权边。
pub(crate) fn extract_roster_graph(doc: &JsonValue) -> DepGraph {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let has_type_crates = doc
        .get("type_crates")
        .and_then(JsonValue::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|v| v.as_str().is_some_and(|s| !norm_repo_name(s).is_empty()))
        });
    if doc.get("policy_version").and_then(JsonValue::as_str) == Some("type-unification-edges/v1")
        && has_type_crates
    {
        for &(from, to) in FEATURE_008_BASELINE_EDGES {
            add_graph_edge(&mut adj, &mut rev, from.to_string(), to.to_string());
        }
    }

    for (field, policy) in [
        ("baseline_edges", EdgeAuthPolicy::AllowImplicit),
        ("authorized_edges", EdgeAuthPolicy::AllowImplicit),
        ("allowed_edges", EdgeAuthPolicy::RequireTrue),
    ] {
        collect_named_edge_list(doc, field, policy, &mut adj, &mut rev);
    }

    let has_allowed = doc
        .get("allowed_edges")
        .and_then(JsonValue::as_array)
        .is_some()
        || doc
            .get("authorized_edges")
            .and_then(JsonValue::as_array)
            .is_some();
    collect_legacy_edges(doc, has_allowed, &mut adj, &mut rev);
    (adj, rev)
}

fn collect_named_edge_list(
    doc: &JsonValue,
    field: &str,
    policy: EdgeAuthPolicy,
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    rev: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let Some(arr) = doc.get(field).and_then(JsonValue::as_array) else {
        return;
    };
    for entry in arr {
        let status = entry
            .get("admission_status")
            .and_then(JsonValue::as_str)
            .map_or("", str::trim);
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
        if entry.get("from").is_some() || entry.get("to").is_some() {
            if let (Some(f), Some(t)) = (
                entry
                    .get("from")
                    .and_then(JsonValue::as_str)
                    .map(norm_repo_name),
                entry
                    .get("to")
                    .and_then(JsonValue::as_str)
                    .map(norm_repo_name),
            ) {
                add_graph_edge(adj, rev, f, t);
            }
        } else {
            add_repo_pair_edges(entry, adj, rev);
        }
    }
}

fn collect_legacy_edges(
    doc: &JsonValue,
    has_allowed: bool,
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    rev: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let Some(arr) = doc.get("edges").and_then(JsonValue::as_array) else {
        return;
    };
    for entry in arr {
        let status = entry
            .get("admission_status")
            .and_then(JsonValue::as_str)
            .map_or("", str::trim);
        let auth = entry.get("authorized").and_then(JsonValue::as_bool);
        if status == "FORBIDDEN" || auth == Some(false) {
            continue;
        }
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
            add_repo_pair_edges(entry, adj, rev);
        }
    }
}

fn add_repo_pair_edges(
    entry: &JsonValue,
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    rev: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let fr = entry
        .get("from_repo")
        .or_else(|| entry.get("from"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let tr = entry
        .get("to_repo")
        .or_else(|| entry.get("to"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if fr.is_empty() || tr.is_empty() || fr.contains('*') || tr.contains('*') {
        return;
    }
    for f in fr.split(',').map(norm_repo_name).filter(|s| !s.is_empty()) {
        for t in tr.split(',').map(norm_repo_name).filter(|s| !s.is_empty()) {
            add_graph_edge(adj, rev, f.clone(), t);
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
    use super::*;

    fn parse_doc(raw: &str) -> Result<JsonValue, String> {
        parse_json(raw).map_err(|e| format!("测试 JSON 解析失败：{e}"))
    }

    #[test]
    fn type_unification_roster_injects_feature_008_baseline_edges() -> Result<(), String> {
        let doc = parse_doc(
            r#"{"policy_version":"type-unification-edges/v1","type_crates":["kernel","decimalx","temporal","domainx"],"allowed_edges":[{"from":"bea.rs","to":"kernel","authorized":true}]}"#,
        )?;
        let (adj, rev) = extract_roster_graph(&doc);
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
        if !extract_roster_graph(&empty_tc).0.is_empty() {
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
        let (adj, _) = extract_roster_graph(&doc);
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
    fn reverse_closure_matches_workspace_kernel_affected_subrepos() -> Result<(), String> {
        let base =
            std::env::temp_dir().join(format!("guds-impact-graph-kernel-{}", std::process::id()));
        let roster_dir =
            base.join("specs/features/040-global-eight-unification-type-storage/contracts");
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
        let outcome = expand_reverse_impact(&base, &known, &mut subs).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(&base);
        if outcome != ReverseImpactOutcome::Expanded {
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
        let base =
            std::env::temp_dir().join(format!("guds-impact-graph-fallback-{}", std::process::id()));
        let roster_dir =
            base.join("specs/features/040-global-eight-unification-type-storage/contracts");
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
        let cyc = expand_reverse_impact(&base, &known, &mut subs).map_err(|e| e.to_string())?;
        if cyc != ReverseImpactOutcome::FallbackFull {
            return Err(format!("含环依赖图须触发 fail-closed 全量回退：{cyc:?}"));
        }

        std::fs::write(
            roster_dir.join("edge-roster.json"),
            r#"{"schema_version":1,"allowed_edges":[{"from":"ghost","to":"temporal","authorized":true}]}"#,
        )
        .map_err(|e| e.to_string())?;
        let mut subs2 = BTreeSet::from([String::from("temporal")]);
        let unreg = expand_reverse_impact(&base, &known, &mut subs2).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(&base);
        if unreg != ReverseImpactOutcome::FallbackFull {
            return Err(format!(
                "含未登记节点的依赖图须触发 fail-closed 全量回退：{unreg:?}"
            ));
        }
        Ok(())
    }
}
