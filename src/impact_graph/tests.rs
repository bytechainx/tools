// [INPUT]: 依赖父模块 `super::*` 导出的 `extract_roster_graph`、`expand_reverse_impact`、`ReverseExpandPolicy`、`ReverseImpactOutcome`、`parse_json`、`JsonValue`、`ToolError` 与标准库文件系统/原子计数。
// [OUTPUT]: 提供 `impact_graph` 依赖图提取、Feature 008 基线边注入、畸形名册逐条回退与反向传递闭包单元测试。
// [POS]: `src/impact_graph/tests.rs` 独立单元测试文件（由 `src/impact_graph/mod.rs` 内 `#[cfg(test)] mod tests;` 挂载）。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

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
    let graph = extract_roster_graph(&doc);
    if !graph.invalid_reasons.is_empty() {
        return Err(format!(
            "合法 type-unification-edges/v1 名册不应含畸形原因：{:?}",
            graph.invalid_reasons
        ));
    }
    if !graph
        .adj
        .get("decimalx")
        .is_some_and(|s| s.contains("kernel"))
    {
        return Err(String::from(
            "type-unification-edges/v1 须注入 decimalx -> kernel 基线边",
        ));
    }
    if !graph
        .adj
        .get("domainx")
        .is_some_and(|s| s.contains("decimalx"))
    {
        return Err(String::from(
            "type-unification-edges/v1 须注入 domainx -> decimalx 基线边",
        ));
    }
    if !graph
        .rev
        .get("kernel")
        .is_some_and(|s| s.contains("decimalx") && s.contains("bea.rs"))
    {
        return Err(String::from("kernel 反向邻接表须包含 decimalx 与 bea.rs"));
    }

    let empty_tc = parse_doc(
        r#"{"policy_version":"type-unification-edges/v1","type_crates":[],"allowed_edges":[]}"#,
    )?;
    let empty_graph = extract_roster_graph(&empty_tc);
    if !empty_graph.invalid_reasons.is_empty() || !empty_graph.adj.is_empty() {
        return Err(format!(
            "type_crates 为空时不应注入基线边或报错：{empty_graph:?}"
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
    let graph = extract_roster_graph(&doc);
    if !graph.invalid_reasons.is_empty() {
        return Err(format!(
            "合法三类边清单不应产生畸形原因：{:?}",
            graph.invalid_reasons
        ));
    }
    if !graph.adj.get("a").is_some_and(|s| s.contains("b")) || graph.adj.contains_key("x") {
        return Err(format!("baseline_edges 授权策略异常：{:?}", graph.adj));
    }
    if !graph.adj.get("c").is_some_and(|s| s.contains("a")) || graph.adj.contains_key("d") {
        return Err(format!("authorized_edges 授权策略异常：{:?}", graph.adj));
    }
    if !graph.adj.get("e").is_some_and(|s| s.contains("c")) || graph.adj.contains_key("f") {
        return Err(format!("allowed_edges 授权策略异常：{:?}", graph.adj));
    }
    Ok(())
}

#[test]
fn malformed_roster_fields_per_entry_reasons_and_non_object_parse_error() -> Result<(), String> {
    for raw in [
        r#"{"schema_version":1}"#,
        r#"{"allowed_edges":"not-an-array"}"#,
        r#"{"edges":{}}"#,
        r#"{"baseline_edges":123}"#,
        r#"{"authorized_edges":null}"#,
        r#"{"allowed_edges":[{"from":"a","authorized":true}]}"#,
        r#"{"edges":[{"edge_id":"E-99"}]}"#,
        r#"{"edges":[{"from_repo":"infra/*","to_repo":"type/*","admission_status":"AUTHORIZED"}]}"#,
        r#"{"edges":[{"from_repo":"yahoo.rs","to_repo":" , , ","admission_status":"AUTHORIZED"}]}"#,
    ] {
        let doc = parse_doc(raw)?;
        if extract_roster_graph(&doc).invalid_reasons.is_empty() {
            return Err(format!(
                "畸形名册须产出 invalid_reasons 触发 FallbackFull：{raw}"
            ));
        }
    }
    let multi_bad = parse_doc(
        r#"{"allowed_edges":[{"from":"a","authorized":true},{"from":"b","to":"","authorized":true},{"authorized":true}]}"#,
    )?;
    let multi_graph = extract_roster_graph(&multi_bad);
    if multi_graph.invalid_reasons.len() != 3 {
        return Err(format!(
            "多条畸形 authorized:true 边须逐条记录原因，期望 3 条，实际={:?}",
            multi_graph.invalid_reasons
        ));
    }
    let wildcard_forbidden = parse_doc(
        r#"{"edges":[{"from_repo":"infra/*","to_repo":"type/*","admission_status":"FORBIDDEN"}]}"#,
    )?;
    if !extract_roster_graph(&wildcard_forbidden)
        .invalid_reasons
        .is_empty()
    {
        return Err(String::from("合法通配 FORBIDDEN 边不应触发畸形回退"));
    }

    let guard = TempDirGuard::new("missing-roster")?;
    let known = BTreeSet::from([String::from("kernel")]);
    let mut subs = BTreeSet::from([String::from("kernel")]);
    let mut reasons = BTreeSet::new();
    let missing = expand_reverse_impact(
        &guard.0,
        &known,
        &mut subs,
        &mut reasons,
        ReverseExpandPolicy::default(),
    )
    .map_err(|e| e.to_string())?;
    if missing != ReverseImpactOutcome::FallbackFull || reasons.is_empty() {
        return Err(format!(
            "缺失名册且 subrepos 非空须 FallbackFull 且含原因：{missing:?}, {reasons:?}"
        ));
    }
    let mut empty_subs = BTreeSet::new();
    let mut empty_reasons = BTreeSet::new();
    let no_sub = expand_reverse_impact(
        &guard.0,
        &known,
        &mut empty_subs,
        &mut empty_reasons,
        ReverseExpandPolicy::default(),
    )
    .map_err(|e| e.to_string())?;
    if no_sub != ReverseImpactOutcome::Expanded || !empty_reasons.is_empty() {
        return Err(format!(
            "缺失名册但 subrepos 为空应保持 Expanded：{no_sub:?}"
        ));
    }
    let mut star_subs = BTreeSet::from([String::from("*")]);
    let mut star_reasons = BTreeSet::new();
    let star = expand_reverse_impact(
        &guard.0,
        &known,
        &mut star_subs,
        &mut star_reasons,
        ReverseExpandPolicy::default(),
    )
    .map_err(|e| e.to_string())?;
    if star != ReverseImpactOutcome::Expanded || !star_reasons.is_empty() {
        return Err(format!("缺失名册且已含 * 应保持 Expanded：{star:?}"));
    }

    let roster_dir = guard
        .0
        .join("specs/features/040-global-eight-unification-type-storage/contracts");
    std::fs::create_dir_all(&roster_dir).map_err(|e| e.to_string())?;
    std::fs::write(roster_dir.join("edge-roster.json"), "[]").map_err(|e| e.to_string())?;
    let mut non_obj_subs = BTreeSet::new();
    let mut non_obj_reasons = BTreeSet::new();
    let non_obj = expand_reverse_impact(
        &guard.0,
        &known,
        &mut non_obj_subs,
        &mut non_obj_reasons,
        ReverseExpandPolicy {
            has_subrepo_change: false,
            already_fallback_full: true,
        },
    );
    if !matches!(non_obj, Err(ToolError::Parse { .. })) {
        return Err(format!(
            "非对象 edge-roster.json 须直接返回 Err(ToolError::Parse)，实际={non_obj:?}"
        ));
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
    let outcome = expand_reverse_impact(
        &guard.0,
        &known,
        &mut subs,
        &mut reasons,
        ReverseExpandPolicy::default(),
    )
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
    let cyc = expand_reverse_impact(
        &guard.0,
        &known,
        &mut subs,
        &mut cyc_reasons,
        ReverseExpandPolicy::default(),
    )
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
    let unreg = expand_reverse_impact(
        &guard.0,
        &known,
        &mut subs2,
        &mut unreg_reasons,
        ReverseExpandPolicy::default(),
    )
    .map_err(|e| e.to_string())?;
    if unreg != ReverseImpactOutcome::FallbackFull || unreg_reasons.is_empty() {
        return Err(format!(
            "含未登记节点的依赖图须触发 fail-closed 全量回退并记录原因：{unreg:?}, {unreg_reasons:?}"
        ));
    }
    Ok(())
}
