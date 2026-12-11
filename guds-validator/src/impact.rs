// [INPUT]: 依赖 `crate::impact_git`、`crate::impact_graph`、`crate::error`、`crate::json` 与 `crate::ALL_VALIDATE_CHECKS`，接收显式变更文件列表或 Git diff 引用范围。
// [OUTPUT]: 导出 `analyze_impact`，结合 `impact_git` 的受管仓锁索引与 `impact_graph` 反向传递闭包输出受影响的 GUDS 检查项、子仓、Gate、是否触发全量回退以及 `fallback_reasons` / `fallback_reasons_count`。
// [POS]: `guds-validator` 的精准路径映射、未知路径 fail-closed 与影响范围汇总主入口。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 变更影响分析引擎（与工作区 W3 规则同构，fail-closed 全量回退）。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::impact_git::{has_windows_drive_prefix, load_known_lock_repos, resolve_git_diff_files};
use crate::impact_graph::{expand_reverse_impact, ReverseExpandPolicy, ReverseImpactOutcome};
use crate::json::JsonValue;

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
        resolve_git_diff_files(root, base_ref, head_ref)?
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
        && expand_reverse_impact(
            root,
            &lock_index.known_names,
            &mut state.subrepos,
            &mut state.fallback_reasons,
            ReverseExpandPolicy {
                has_subrepo_change: state.has_subrepo_change,
                already_fallback_full: state.fallback_full,
            },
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    has_subrepo_change: bool,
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
            has_subrepo_change: false,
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
    if is_feature_040_edge_roster(file) || is_feature_008_path(file) {
        state.hit(
            "dependency-edge-roster",
            &["dependencies", "ownership"],
            &["*"],
            &["GATE-L1", "GATE-L7"],
        );
    } else if is_full_fallback_governance_path(file) {
        state.hit(
            "control-plane-fallback",
            &crate::ALL_VALIDATE_CHECKS,
            &["*"],
            ALL_GATES,
        );
        state
            .fallback_reasons
            .insert("命中控制面全量回退规则：control-plane-fallback".into());
        state.fallback_full = true;
    } else if let Some(crate_name) = extract_second_segment(file, "type/") {
        if let Some(reg) = lookup_registered_repo(state.known_lock_repos, "type", crate_name) {
            state.has_subrepo_change = true;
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
            state.has_subrepo_change = true;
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
        state.has_subrepo_change = true;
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

/// 判断路径是否严格匹配单段 `specs/features/040-<slug>/contracts/edge-roster.json`。
fn is_feature_040_edge_roster(file: &str) -> bool {
    file.strip_prefix("specs/features/040-")
        .and_then(|s| s.strip_suffix("/contracts/edge-roster.json"))
        .is_some_and(|mid| !mid.is_empty() && !mid.contains('/'))
}

/// 判断路径是否严格匹配 `specs/features/008-<slug>[/...]`。
fn is_feature_008_path(file: &str) -> bool {
    file.strip_prefix("specs/features/008-")
        .is_some_and(|rest| rest.bytes().next().is_some_and(|b| b != b'/'))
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
        "market_data" | "macro_data" if !has_third => known_lock_repos.get(top).map(String::as_str),
        "market_data" | "macro_data" if is_safe_repo_name(second) => known_lock_repos
            .get(&format!("{top}/{second}"))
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

/// 归一化候选变更路径并判定安全性：拒绝尾 `/`、ASCII 控制字符（含 `\t`）、绝对路径、
/// 驱动器前缀、`..` 或空段；不安全路径保留原始 POSIX 文本并标为 `PathSafety::Unsafe`。
fn normalize_candidate_path(raw: &str) -> Option<(String, PathSafety)> {
    if raw.is_empty() {
        return None;
    }
    let has_control = raw.as_bytes().iter().any(u8::is_ascii_control);
    let posix = raw.replace('\\', "/");
    let is_abs = posix.starts_with('/') || has_windows_drive_prefix(&posix);
    let has_trailing_slash = posix.ends_with('/');
    let stripped = if is_abs {
        posix.as_str()
    } else {
        let mut cur = posix.as_str();
        while let Some(rest) = cur.strip_prefix("./") {
            cur = rest;
        }
        cur
    };
    let has_bad_seg = stripped.is_empty()
        || stripped
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if has_control || is_abs || has_trailing_slash || has_bad_seg {
        Some((posix, PathSafety::Unsafe))
    } else {
        Some((stripped.to_string(), PathSafety::Safe))
    }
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
    fn traversal_absolute_and_unknown_subrepo_trigger_fail_closed() {
        for path in [
            "changelogs/../crates.lock.json",
            "./a/../b",
            "/type/kernel/src/lib.rs",
            "type//kernel/src/lib.rs",
            "type/kernel/",
            "type/kernel/src/lib.rs\t",
            "type/kernel/src/\x7flib.rs",
            "specs/features/040-foo/bar/contracts/edge-roster.json",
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
        let macro_root = BTreeMap::from([(String::from("macro_data"), String::from("macro_data"))]);
        assert_eq!(
            extract_data_domain_subrepo("macro_data/Cargo.toml", &macro_root),
            Some("macro_data"),
            "已登记两段 macro_data 仓须正常命中"
        );
        assert_eq!(
            normalize_candidate_path("./a/../b"),
            Some((String::from("./a/../b"), PathSafety::Unsafe)),
            "不安全路径须保留原始 ./ 前缀"
        );
        assert!(
            is_feature_040_edge_roster("specs/features/040-demo/contracts/edge-roster.json")
                && !is_feature_040_edge_roster("specs/features/040-/contracts/edge-roster.json")
                && !is_feature_040_edge_roster(
                    "specs/features/040-foo/bar/contracts/edge-roster.json"
                ),
            "040- 路径匹配须为严格单段"
        );
    }

    #[test]
    fn exclusive_args_missing_roster_and_control_plane_codepoint_order() -> Result<(), String> {
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        fn str_arr<'a>(doc: &'a JsonValue, key: &str) -> Vec<&'a str> {
            doc.get(key)
                .and_then(JsonValue::as_array)
                .map(|a| a.iter().filter_map(JsonValue::as_str).collect())
                .unwrap_or_default()
        }
        let guard = TempDirGuard(
            std::env::temp_dir().join(format!("guds-impact-lock-{}", std::process::id())),
        );
        std::fs::create_dir_all(&guard.0).map_err(|e| e.to_string())?;
        let err = |e: ToolError| e.to_string();
        let mutex_err = analyze_impact(
            &guard.0,
            Some("main"),
            None,
            Some(&[String::from("type/temporal/src/lib.rs")]),
        );
        if !matches!(mutex_err, Err(ToolError::InvalidArg(_))) {
            return Err(format!("互斥参数须抛 InvalidArg：{mutex_err:?}"));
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
        if missing_roster
            .get("fallback_full")
            .and_then(JsonValue::as_bool)
            != Some(true)
            || str_arr(&missing_roster, "affected_subrepos") != ["*"]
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
        let (checks, rules) = (
            str_arr(&summary, "affected_checks"),
            str_arr(&summary, "matched_rules"),
        );
        if checks
            != [
                "contracts",
                "dependencies",
                "evidence",
                "ownership",
                "registry",
            ]
            || rules != ["control-plane-fallback"]
            || summary
                .get("fallback_reasons_count")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                < 1
        {
            return Err(format!(
                "控制面回退须命中 control-plane-fallback 且 checks 按码点序：{rules:?} / {checks:?}"
            ));
        }
        Ok(())
    }
}
