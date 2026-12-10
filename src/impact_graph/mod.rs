// [INPUT]: 依赖 `crate::deps::detect_cycles`、`crate::error::ToolError`、`crate::json::{parse_json, JsonValue}`、`crate::probe_optional_path` 与 `crate::read_contained_utf8_no_symlink`，解析工作区 `edge-roster.json` 与受管仓集合。
// [OUTPUT]: 提供 `RosterGraph`、`ReverseExpandPolicy`、`ReverseImpactOutcome`、`norm_repo_name`、`extract_roster_graph` 与 `expand_reverse_impact`，在 `type-unification-edges/v1` 下自动注入 Feature 008 基线边并执行反向 BFS 闭包展开，非对象名册返回 `ToolError::Parse`，缺名册/逐条畸形边/环/未登记节点按 fail-closed 写入 `fallback_reasons`。
// [POS]: `src/impact.rs` 的依赖图提取与反向传递闭包子模块，与工作区 JS `guds-impact.mjs` 保持边语义、逐条畸形名册校验与基线边完全同构。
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

/// 从 `edge-roster.json` 提取的正向/反向依赖图及畸形条目回退原因集合。
#[derive(Debug, Default)]
pub(crate) struct RosterGraph {
    /// 正向依赖邻接表（`from -> {to}`）。
    pub(crate) adj: BTreeMap<String, BTreeSet<String>>,
    /// 反向依赖邻接表（`to -> {from}`）。
    pub(crate) rev: BTreeMap<String, BTreeSet<String>>,
    /// 名册结构或边条目畸形导致的逐条回退原因列表。
    pub(crate) invalid_reasons: Vec<String>,
}

/// 反向闭包展开输入策略（指示是否存在子仓直改与既有全量回退）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ReverseExpandPolicy {
    /// 本次变更是否命中 `type-subrepo`、`infra-subrepo` 或 `data-domain-subrepo` 规则。
    pub(crate) has_subrepo_change: bool,
    /// 调用前是否已触发全量回退（已回退时跳过 BFS 展开，但仍校验名册完整性并汇总全部回退原因）。
    pub(crate) already_fallback_full: bool,
}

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
/// 触发全量回退时向 `fallback_reasons` 写入全部可诊断的简体中文原因。
///
/// # Errors
///
/// 当 `edge-roster.json` 命中符号链接、无法安全读取、JSON 语法/重复键非法或根值不是 JSON 对象时返回 `ToolError`。
pub(crate) fn expand_reverse_impact(
    root: &Path,
    known_names: &BTreeSet<String>,
    subrepos: &mut BTreeSet<String>,
    fallback_reasons: &mut BTreeSet<String>,
    policy: ReverseExpandPolicy,
) -> Result<ReverseImpactOutcome, ToolError> {
    let roster_path = root.join(DEFAULT_EDGE_ROSTER_REL);
    if !crate::probe_optional_path(&roster_path)? {
        if policy.has_subrepo_change || (!subrepos.is_empty() && !subrepos.contains("*")) {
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
        return Err(ToolError::Parse {
            path: String::from(DEFAULT_EDGE_ROSTER_REL),
            detail: String::from("edge-roster.json 必须为 JSON 对象"),
        });
    }
    let graph = extract_roster_graph(&doc);
    let mut has_roster_issue = !graph.invalid_reasons.is_empty();
    for reason in graph.invalid_reasons {
        fallback_reasons.insert(reason);
    }
    let mut missing_nodes = BTreeSet::new();
    for (from, tos) in &graph.adj {
        if !known_names.contains(from) {
            missing_nodes.insert(from.clone());
        }
        for to in tos {
            if !known_names.contains(to) {
                missing_nodes.insert(to.clone());
            }
        }
    }
    if !missing_nodes.is_empty() {
        has_roster_issue = true;
        let joined = missing_nodes.into_iter().collect::<Vec<_>>().join(", ");
        fallback_reasons.insert(format!(
            "依赖图引用未在 crates.lock.json 登记的节点：{joined}"
        ));
    }
    let cycles = crate::deps::detect_cycles(&graph.adj);
    if !cycles.is_empty() {
        has_roster_issue = true;
        let paths: Vec<String> = cycles.iter().map(|c| c.join(" -> ")).collect();
        fallback_reasons.insert(format!("依赖图存在循环依赖：{}", paths.join("; ")));
    }
    if has_roster_issue {
        return Ok(ReverseImpactOutcome::FallbackFull);
    }
    if policy.already_fallback_full || subrepos.is_empty() || subrepos.contains("*") {
        return Ok(ReverseImpactOutcome::Expanded);
    }
    let mut queue: VecDeque<String> = subrepos.iter().cloned().collect();
    while let Some(node) = queue.pop_front() {
        if let Some(dependents) = graph.rev.get(&node) {
            for dep in dependents {
                if subrepos.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    Ok(ReverseImpactOutcome::Expanded)
}

/// 从 `edge-roster.json` 文档提取正向/反向跨仓依赖图，并逐条记录全部畸形字段与畸形边原因。
///
/// 当 `policy_version == "type-unification-edges/v1"` 且 `type_crates` 非空时，自动注入
/// `FEATURE_008_BASELINE_EDGES`；并依次收集 `baseline_edges`、`authorized_edges`（无需
/// `authorized: true`）、`allowed_edges`（须 `authorized: true`）与 `edges` 中的有效授权边。
pub(crate) fn extract_roster_graph(doc: &JsonValue) -> RosterGraph {
    let mut graph = RosterGraph::default();
    let has_type_crates = doc
        .get("type_crates")
        .and_then(JsonValue::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|v| v.as_str().is_some_and(|s| !norm_repo_name(s).is_empty()))
        });
    let is_type_unification_roster = doc.get("policy_version").and_then(JsonValue::as_str)
        == Some("type-unification-edges/v1")
        && has_type_crates;
    if is_type_unification_roster {
        for &(from, to) in FEATURE_008_BASELINE_EDGES {
            add_graph_edge(
                &mut graph.adj,
                &mut graph.rev,
                from.to_string(),
                to.to_string(),
            );
        }
    }

    let mut present_edge_field_count = 0usize;
    for field in [
        "baseline_edges",
        "authorized_edges",
        "allowed_edges",
        "edges",
    ] {
        if let Some(val) = doc.get(field) {
            present_edge_field_count += 1;
            if val.as_array().is_none() {
                graph
                    .invalid_reasons
                    .push(format!("edge-roster.json 字段 {field} 必须为数组"));
            }
        }
    }
    if present_edge_field_count == 0 && !is_type_unification_roster {
        graph.invalid_reasons.push(String::from(
            "edge-roster.json 缺少边数组字段（baseline_edges/authorized_edges/allowed_edges/edges 均未定义）",
        ));
    }

    for (field, policy) in [
        ("baseline_edges", EdgeAuthPolicy::AllowImplicit),
        ("authorized_edges", EdgeAuthPolicy::AllowImplicit),
        ("allowed_edges", EdgeAuthPolicy::RequireTrue),
    ] {
        collect_named_edge_list(doc, field, policy, &mut graph);
    }

    let has_allowed = doc
        .get("allowed_edges")
        .and_then(JsonValue::as_array)
        .is_some()
        || doc
            .get("authorized_edges")
            .and_then(JsonValue::as_array)
            .is_some();
    collect_legacy_edges(doc, has_allowed, &mut graph);
    graph
}

/// 校验并写入单条有向边，当端点缺失、为空或含控制字符时记录逐条畸形原因。
fn push_edge(graph: &mut RosterGraph, raw_from: Option<&str>, raw_to: Option<&str>, label: &str) {
    let valid_node = |raw: Option<&str>| -> Option<String> {
        let s = raw?;
        if s.chars().any(char::is_control) {
            return None;
        }
        let norm = norm_repo_name(s);
        (!norm.is_empty() && !norm.chars().any(char::is_control)).then_some(norm)
    };
    match (valid_node(raw_from), valid_node(raw_to)) {
        (Some(from), Some(to)) => add_graph_edge(&mut graph.adj, &mut graph.rev, from, to),
        _ => graph.invalid_reasons.push(format!(
            "edge-roster.json {label} 包含非法空或控制字符节点名"
        )),
    }
}

/// 解析逗号分隔的 `from_repo`/`to_repo` 列表，若任一端解析后为空则记录畸形原因。
fn parse_repo_list(
    from_repo: &str,
    to_repo: &str,
    label: &str,
    invalid_reasons: &mut Vec<String>,
) -> Option<(Vec<String>, Vec<String>)> {
    let sources: Vec<String> = from_repo
        .split(',')
        .map(norm_repo_name)
        .filter(|s| !s.is_empty())
        .collect();
    let targets: Vec<String> = to_repo
        .split(',')
        .map(norm_repo_name)
        .filter(|s| !s.is_empty())
        .collect();
    if sources.is_empty() || targets.is_empty() {
        invalid_reasons.push(format!(
            "edge-roster.json {label} 的 from_repo/to_repo 解析后为空"
        ));
        return None;
    }
    Some((sources, targets))
}

/// 解析 `baseline_edges`/`authorized_edges`/`allowed_edges` 中的授权边并逐条收集畸形条目原因。
fn collect_named_edge_list(
    doc: &JsonValue,
    field: &str,
    policy: EdgeAuthPolicy,
    graph: &mut RosterGraph,
) {
    let Some(arr) = doc.get(field).and_then(JsonValue::as_array) else {
        return;
    };
    for (i, entry) in arr.iter().enumerate() {
        let label = format!("{field}[{i}]");
        if entry.as_object().is_none() {
            graph
                .invalid_reasons
                .push(format!("edge-roster.json {label} 必须为对象"));
            continue;
        }
        if entry.get("admission_status").and_then(JsonValue::as_str) == Some("FORBIDDEN") {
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
        let from_str = entry.get("from").and_then(JsonValue::as_str);
        let to_str = entry.get("to").and_then(JsonValue::as_str);
        if from_str.is_some() || to_str.is_some() {
            push_edge(graph, from_str, to_str, &label);
        } else if let Some((raw_f, raw_t)) = entry
            .get("from_repo")
            .and_then(JsonValue::as_str)
            .zip(entry.get("to_repo").and_then(JsonValue::as_str))
            .filter(|(f, t)| !f.contains('*') && !t.contains('*'))
        {
            if let Some((sources, targets)) =
                parse_repo_list(raw_f, raw_t, &label, &mut graph.invalid_reasons)
            {
                push_endpoint_pairs(graph, &sources, &targets, &label);
            }
        } else {
            graph
                .invalid_reasons
                .push(format!("edge-roster.json {label} 缺少合法 from/to 节点"));
        }
    }
}

/// 解析兼容 `edges` 数组中的授权边并逐条收集畸形条目原因。
fn collect_legacy_edges(doc: &JsonValue, has_allowed: bool, graph: &mut RosterGraph) {
    let Some(arr) = doc.get("edges").and_then(JsonValue::as_array) else {
        return;
    };
    for (i, entry) in arr.iter().enumerate() {
        let label = format!("edges[{i}]");
        if entry.as_object().is_none() {
            graph
                .invalid_reasons
                .push(format!("edge-roster.json {label} 必须为对象"));
            continue;
        }
        let status = entry
            .get("admission_status")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let is_forbid = status == "FORBIDDEN";
        let is_unauth = entry.get("authorized").and_then(JsonValue::as_bool) == Some(false);
        let raw_from_repo = entry.get("from_repo").and_then(JsonValue::as_str);
        let raw_to_repo = entry.get("to_repo").and_then(JsonValue::as_str);
        let is_wildcard_forbid = is_forbid
            && raw_from_repo
                .zip(raw_to_repo)
                .is_some_and(|(f, t)| f.contains('*') || t.contains('*'));
        if entry.get("from").is_some() || entry.get("to").is_some() {
            if !is_forbid && !is_unauth {
                push_edge(
                    graph,
                    entry.get("from").and_then(JsonValue::as_str),
                    entry.get("to").and_then(JsonValue::as_str),
                    &label,
                );
            }
        } else if let Some((raw_f, raw_t)) = raw_from_repo
            .zip(raw_to_repo)
            .filter(|(f, t)| !f.contains('*') && !t.contains('*'))
        {
            let Some((sources, targets)) =
                parse_repo_list(raw_f, raw_t, &label, &mut graph.invalid_reasons)
            else {
                continue;
            };
            if is_forbid || is_unauth {
                continue;
            }
            if !has_allowed && !status.starts_with("PENDING") && !status.starts_with("WAIVED") {
                push_endpoint_pairs(graph, &sources, &targets, &label);
            }
        } else if !is_wildcard_forbid {
            graph.invalid_reasons.push(format!(
                "edge-roster.json {label} 缺少合法 from/to 或 from_repo/to_repo 节点"
            ));
        }
    }
}

/// 将笛卡尔积形式的源/目标仓列表逐一写入依赖图。
fn push_endpoint_pairs(graph: &mut RosterGraph, froms: &[String], tos: &[String], label: &str) {
    for f in froms {
        for t in tos {
            push_edge(graph, Some(f.as_str()), Some(t.as_str()), label);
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
mod tests;
