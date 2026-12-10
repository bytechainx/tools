//! GUDS 跨仓依赖图、FL-01 禁止边、白名单越权边与显式 DFS 判环引擎。
//!
//! [INPUT]: 依赖 `crate::cargo_toml`、`crate::error`、`crate::json`、`crate::read_json_file` 与 `crate::read_contained_utf8_no_symlink`，解析 `crates.lock.json`、`edge-roster.json` 与子仓根/工作区成员 `Cargo.toml`。
//! [OUTPUT]: 导出 `parse_cargo_deps`、`detect_cycles` 与 `check_dependencies`，校验节点引用、禁止边、白名单越权边并检测全部简单依赖环。
//! [POS]: `guds-validator` 的依赖图合规与循环依赖阻断核心引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::cargo_toml::{
    expand_workspace_members, parse_cargo_manifest, resolve_cargo_rel_no_symlink,
    validate_rel_segments, CargoManifest, RelPathKind,
};
use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// 防止极端稠密图组合爆炸的最大记录环数量上限。
const MAX_RECORDED_CYCLES: usize = 1024;
/// Feature 008 规定的基础类型层内合法基线边（允许于 `type-unification-edges/v1` 名册中）。
const F008_BASELINE: &[(&str, &str)] = &[("decimalx", "kernel"), ("domainx", "decimalx")];
/// FL-01 基础设施层禁连基础类型层的默认诊断说明。
const FL01_REASON: &str = "FL-01 infra 层严禁依赖 type 层";

/// 轻量扫描 `Cargo.toml` 文本，提取全部真实依赖包名（`package = "..."` 替换本地别名）。
pub fn parse_cargo_deps(toml_text: &str) -> Vec<String> {
    parse_cargo_manifest(toml_text)
        .deps
        .into_iter()
        .map(|d| d.pkg)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// 基于显式栈 DFS（Johnson 阻塞剪枝）检测有向邻接表中的全部简单循环。
pub fn detect_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let names: Vec<&str> = adj
        .iter()
        .flat_map(|(u, ts)| std::iter::once(u.as_str()).chain(ts.iter().map(String::as_str)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let n = names.len();
    let idx: BTreeMap<&str, usize> = names.iter().enumerate().map(|(i, &s)| (s, i)).collect();
    let mut graph = vec![Vec::new(); n];
    for (u, ts) in adj {
        if let Some(&ui) = idx.get(u.as_str()) {
            graph[ui].extend(ts.iter().filter_map(|v| idx.get(v.as_str()).copied()));
        }
    }
    let mut unique: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for start in 0..n {
        if unique.len() >= MAX_RECORDED_CYCLES {
            break;
        }
        let (mut blocked, mut b_map) = (vec![false; n], vec![Vec::<usize>::new(); n]);
        let (mut path, mut stack) = (vec![start], vec![(start, 0usize, false)]);
        blocked[start] = true;
        while let Some((node, cur, found)) = stack.last_mut() {
            let v = *node;
            if let Some(&w) = graph[v].get(*cur) {
                *cur += 1;
                if w == start {
                    let mut c: Vec<String> = path.iter().map(|&i| names[i].to_string()).collect();
                    c.push(names[start].to_string());
                    unique.insert(c.join(" -> "), c);
                    *found = true;
                    if unique.len() >= MAX_RECORDED_CYCLES {
                        break;
                    }
                } else if w > start && !blocked[w] {
                    blocked[w] = true;
                    path.push(w);
                    stack.push((w, 0, false));
                }
            } else {
                let hit = *found;
                stack.pop();
                path.pop();
                if hit {
                    let mut work = vec![v];
                    while let Some(u) = work.pop() {
                        if std::mem::replace(&mut blocked[u], false) {
                            let ws = std::mem::take(&mut b_map[u]);
                            work.extend(ws.into_iter().filter(|&x| blocked[x]));
                        }
                    }
                } else {
                    for &w in &graph[v] {
                        if w >= start && !b_map[w].contains(&v) {
                            b_map[w].push(v);
                        }
                    }
                }
                if let Some((_, _, pf)) = stack.last_mut() {
                    *pf |= hit;
                }
            }
        }
    }
    unique.into_values().collect()
}

/// 校验受管仓依赖图：检查路径安全、缺失节点引用、FL-01/自定义禁止边、白名单越权边与跨仓循环依赖。
///
/// # Errors
///
/// 当 `crates.lock.json` 结构非法或包含缺失 `name` 的条目时返回 `ToolError::Parse`；
/// 当 `crates.lock.json` 的 `path` 或 `[workspace].members` 包含越界或绝对路径时返回 `ToolError::InvalidArg`；
/// 当 `lock_file`、指定的 `edge_roster` 或子仓/工作区成员 `Cargo.toml` 为符号链接、无法读取或解析失败时返回 `ToolError`。
pub fn check_dependencies(
    root: &Path,
    lock_file: &Path,
    edge_roster: Option<&Path>,
    scan_cargo: bool,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let lock_doc = crate::read_json_file(lock_file)?;
    let (nodes, entries) = parse_lock_repos(&lock_doc, lock_file)?;
    let roster = match edge_roster {
        Some(rp) => load_edge_roster(&crate::read_json_file(rp)?, &rel(root, rp)),
        None => EdgeRoster::default(),
    };
    let mut edges: BTreeMap<(String, String), String> = BTreeMap::new();
    for (f, t, src) in &roster.roster_edges {
        edges
            .entry((f.clone(), t.clone()))
            .or_insert_with(|| src.clone());
    }
    let scanned = if scan_cargo {
        scan_local_cargo_edges(root, &entries, &roster, &mut edges)?
    } else {
        0
    };
    let mut findings = Vec::new();
    if scan_cargo && scanned == 0 {
        findings.push(Finding::new(
            "GUDS.DEPENDENCY.ZERO_SCANNED_CARGO",
            rel(root, lock_file),
            "$.scan_cargo",
            "已启用 --scan-cargo 但本地未扫描到任何子仓 Cargo.toml，按 fail-closed 拒止",
        ));
    }
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for ((f, t), src) in &edges {
        adj.entry(f.clone()).or_default().insert(t.clone());
        evaluate_edge(f, t, src, &nodes, &roster, &mut findings);
    }
    let cycles = detect_cycles(&adj);
    for c in &cycles {
        let p = c.join(" -> ");
        findings.push(Finding::new(
            "GUDS.DEPENDENCY.CYCLE",
            "dependency-graph",
            &p,
            format!("检测到跨仓循环依赖：{p}"),
        ));
    }
    let mut summary = BTreeMap::new();
    for (k, v) in [
        ("node_count", nodes.len()),
        ("edge_count", edges.len()),
        ("cycle_count", cycles.len()),
        ("cargo_manifests_scanned", scanned),
        ("finding_count", findings.len()),
    ] {
        summary.insert(
            k.into(),
            JsonValue::Int(i64::try_from(v).unwrap_or(i64::MAX)),
        );
    }
    let cycs = cycles
        .iter()
        .map(|c| JsonValue::Str(c.join(" -> ")))
        .collect();
    summary.insert("cycles".into(), JsonValue::Array(cycs));
    summary.insert(
        "cycles_truncated".into(),
        JsonValue::Bool(cycles.len() >= MAX_RECORDED_CYCLES),
    );
    summary.insert("scan_cargo".into(), JsonValue::Bool(scan_cargo));
    Ok((findings, JsonValue::Object(summary)))
}

#[derive(Default)]
struct EdgeRoster {
    is_type_unification: bool,
    type_crates: BTreeSet<String>,
    forbidden: BTreeMap<(String, String), String>,
    explicit_unauth: BTreeSet<(String, String)>,
    strict_allowed: Option<BTreeSet<(String, String)>>,
    type_allowed: BTreeSet<(String, String)>,
    roster_edges: Vec<(String, String, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ManifestOrigin {
    Root,
    WorkspaceMember,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthFlag {
    True,
    False,
    Unset,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RosterMode {
    WithAllowedEdges,
    EdgesOnly,
}

type LockEntries = (BTreeSet<String>, Vec<(String, String)>);
type ScannedManifest = (String, String, ManifestOrigin, CargoManifest);

fn parse_err(path: &str, detail: impl Into<String>) -> ToolError {
    ToolError::Parse {
        path: path.to_string(),
        detail: detail.into(),
    }
}

fn parse_lock_repos(lock_doc: &JsonValue, lock_path: &Path) -> Result<LockEntries, ToolError> {
    let p_str = lock_path.display().to_string();
    let Some(arr) = lock_doc
        .get("repos")
        .or_else(|| lock_doc.get("crates"))
        .and_then(JsonValue::as_array)
    else {
        return Err(parse_err(
            &p_str,
            "crates.lock.json 缺少有效的 repos/crates 数组",
        ));
    };
    let (mut nodes, mut entries) = (BTreeSet::new(), Vec::new());
    for (idx, item) in arr.iter().enumerate() {
        if item.as_object().is_none() {
            return Err(parse_err(
                &p_str,
                format!("crates.lock.json 第 {idx} 条目不是合法 JSON 对象"),
            ));
        }
        let Some(name) = norm_field(item, "name") else {
            return Err(parse_err(
                &p_str,
                format!("crates.lock.json 第 {idx} 条目缺少有效的非空 name 字符串"),
            ));
        };
        let path = match item.get("path") {
            None | Some(JsonValue::Null) => String::new(),
            Some(JsonValue::Str(raw_p)) => {
                validate_rel_segments(&name, raw_p, RelPathKind::LockRepo)?.join("/")
            }
            Some(_) => {
                return Err(parse_err(
                    &p_str,
                    format!("crates.lock.json 仓库 {name} 的 path 必须为字符串"),
                ));
            }
        };
        nodes.insert(name.clone());
        entries.push((name, path));
    }
    Ok((nodes, entries))
}

fn scan_local_cargo_edges(
    root: &Path,
    entries: &[(String, String)],
    roster: &EdgeRoster,
    edges: &mut BTreeMap<(String, String), String>,
) -> Result<usize, ToolError> {
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    for (name, _) in entries {
        aliases.insert(norm_key(name), name.clone());
        if let Some(stem) = name.strip_suffix(".rs").filter(|s| !s.is_empty()) {
            aliases
                .entry(norm_key(stem))
                .or_insert_with(|| name.clone());
        }
    }
    for (f, t) in roster
        .forbidden
        .keys()
        .chain(&roster.explicit_unauth)
        .chain(&roster.type_allowed)
    {
        aliases.entry(norm_key(f)).or_insert_with(|| f.clone());
        aliases.entry(norm_key(t)).or_insert_with(|| t.clone());
    }
    let (mut manifests, mut member_pkgs) =
        (Vec::new(), BTreeMap::<String, BTreeSet<String>>::new());
    for (name, rel_path) in entries {
        if !rel_path.is_empty() {
            scan_repo_manifests(
                root,
                name,
                rel_path,
                &mut aliases,
                &mut member_pkgs,
                &mut manifests,
            )?;
        }
    }
    let scanned = manifests.len();
    for (repo, src, origin, manifest) in manifests {
        for dep in manifest.deps {
            let dep_key = norm_key(&dep.pkg);
            let Some(target) = aliases.get(&dep_key) else {
                continue;
            };
            if *target == repo {
                let is_member_ref = member_pkgs
                    .get(&repo)
                    .is_some_and(|pkgs| pkgs.contains(&dep_key));
                if origin == ManifestOrigin::WorkspaceMember
                    || is_member_ref
                    || (dep.is_dev && dep.is_dot_path())
                {
                    continue;
                }
            }
            edges
                .entry((repo.clone(), target.clone()))
                .or_insert_with(|| src.clone());
        }
    }
    Ok(scanned)
}

fn scan_repo_manifests(
    root: &Path,
    name: &str,
    rel_path: &str,
    aliases: &mut BTreeMap<String, String>,
    member_pkgs: &mut BTreeMap<String, BTreeSet<String>>,
    manifests: &mut Vec<ScannedManifest>,
) -> Result<(), ToolError> {
    let Some(cargo_rel) = resolve_cargo_rel_no_symlink(root, rel_path)? else {
        return Ok(());
    };
    let parsed = parse_cargo_manifest(&crate::read_contained_utf8_no_symlink(root, &cargo_rel)?);
    let root_pkg_key = parsed.pkg_name.as_deref().map(norm_key);
    if let Some(ref key) = root_pkg_key {
        aliases.insert(key.clone(), name.to_string());
    }
    let member_dirs = expand_workspace_members(root, name, rel_path, &parsed.workspace_members)?;
    manifests.push((name.to_string(), cargo_rel, ManifestOrigin::Root, parsed));
    for member_rel in member_dirs {
        let Some(m_cargo) = resolve_cargo_rel_no_symlink(root, &member_rel)? else {
            continue;
        };
        let m_parsed =
            parse_cargo_manifest(&crate::read_contained_utf8_no_symlink(root, &m_cargo)?);
        if let Some(pkg) = m_parsed.pkg_name.as_deref() {
            let pk = norm_key(pkg);
            aliases
                .entry(pk.clone())
                .or_insert_with(|| name.to_string());
            if root_pkg_key.as_deref() != Some(pk.as_str()) && pk != norm_key(name) {
                member_pkgs.entry(name.to_string()).or_default().insert(pk);
            }
        }
        manifests.push((
            name.to_string(),
            m_cargo,
            ManifestOrigin::WorkspaceMember,
            m_parsed,
        ));
    }
    Ok(())
}

fn evaluate_edge(
    from: &str,
    to: &str,
    src: &str,
    nodes: &BTreeSet<String>,
    roster: &EdgeRoster,
    findings: &mut Vec<Finding>,
) {
    let key = format!("{from}->{to}");
    let pair = (from.to_string(), to.to_string());
    let (hf, ht) = (nodes.contains(from), nodes.contains(to));
    if !hf || !ht {
        let d = match (hf, ht) {
            (false, false) => format!("源节点 {from} 与目标节点 {to} 均未登记"),
            (false, true) => format!("源节点 {from} 未登记"),
            _ => format!("目标节点 {to} 未登记"),
        };
        let msg = format!("依赖边 {from} -> {to} 缺失 crates.lock.json 引用：{d}");
        findings.push(Finding::new("GUDS.DEPENDENCY.MISSING_REF", src, &key, msg));
    }
    if let Some(reason) = roster.forbidden.get(&pair) {
        let msg = format!("命中禁止依赖边：{from} -> {to}（{reason}）");
        findings.push(Finding::new("GUDS.DEPENDENCY.FORBIDDEN", src, &key, msg));
    } else if roster.explicit_unauth.contains(&pair) {
        let msg = format!("未授权跨仓依赖边：{from} -> {to} 在白名单中被标记为禁用或未授权");
        findings.push(Finding::new("GUDS.DEPENDENCY.UNAUTHORIZED", src, &key, msg));
    } else if let Some(strict) = roster.strict_allowed.as_ref() {
        if !strict.contains(&pair) {
            let msg = format!("未授权跨仓依赖边：{from} -> {to} 不在 allowed_edges 白名单中");
            findings.push(Finding::new("GUDS.DEPENDENCY.UNAUTHORIZED", src, &key, msg));
        }
    } else if (roster.is_type_unification || !roster.type_crates.is_empty())
        && roster.type_crates.contains(to)
        && !roster.type_allowed.contains(&pair)
    {
        let msg = format!("未授权指向 type/* 的跨仓依赖边：{from} -> {to} 未登记于白名单或基线");
        findings.push(Finding::new("GUDS.DEPENDENCY.UNAUTHORIZED", src, &key, msg));
    }
}

fn read_auth_flag(entry: &JsonValue) -> AuthFlag {
    match entry.get("authorized").and_then(JsonValue::as_bool) {
        Some(true) => AuthFlag::True,
        Some(false) => AuthFlag::False,
        None => AuthFlag::Unset,
    }
}

fn is_admitted_edge(status: &str, auth: AuthFlag) -> bool {
    if auth == AuthFlag::False {
        return false;
    }
    match status {
        "AUTHORIZED"
        | "EXISTING_AUTHORIZED_CONFIRMED"
        | "EXISTING_AUTHORIZED_CONFIRMED_D8A"
        | "EXISTING_RUNTIME_AUTHORIZED_D8A" => true,
        "ADMITTED" => auth == AuthFlag::True,
        _ => false,
    }
}

fn load_edge_roster(doc: &JsonValue, roster_rel: &str) -> EdgeRoster {
    let mut r = EdgeRoster::default();
    let arr = |k: &str| {
        doc.get(k)
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
    };
    let list = |k: &str| -> Vec<String> {
        arr(k)
            .filter_map(JsonValue::as_str)
            .map(norm_repo)
            .filter(|s| !s.is_empty())
            .collect()
    };
    r.type_crates.extend(list("type_crates"));
    r.is_type_unification = str_field(doc, "policy_version") == Some("type-unification-edges/v1")
        && !r.type_crates.is_empty();
    if r.is_type_unification || !r.type_crates.is_empty() {
        r.type_allowed.extend(
            F008_BASELINE
                .iter()
                .map(|&(f, t)| (f.to_string(), t.to_string())),
        );
    }
    for infra in list("infra_crates") {
        for ty in &r.type_crates {
            r.forbidden
                .insert((infra.clone(), ty.clone()), String::from(FL01_REASON));
        }
    }
    for p in arr("forbidden_pairs") {
        if let (Some(f), Some(t)) = (norm_field(p, "from"), norm_field(p, "to")) {
            let reason = str_field(p, "reason")
                .or_else(|| str_field(p, "rule"))
                .unwrap_or("FORBIDDEN");
            r.forbidden.insert((f, t), reason.to_string());
        }
    }
    let mode = if doc
        .get("allowed_edges")
        .and_then(JsonValue::as_array)
        .is_some()
    {
        if !r.is_type_unification {
            r.strict_allowed = Some(BTreeSet::new());
        }
        RosterMode::WithAllowedEdges
    } else {
        RosterMode::EdgesOnly
    };
    for e in arr("allowed_edges") {
        let (Some(f), Some(t)) = (norm_field(e, "from"), norm_field(e, "to")) else {
            continue;
        };
        if read_auth_flag(e) == AuthFlag::True {
            if let Some(strict) = r.strict_allowed.as_mut() {
                strict.insert((f.clone(), t.clone()));
            }
            r.type_allowed.insert((f.clone(), t.clone()));
            r.roster_edges.push((f, t, roster_rel.to_string()));
        } else {
            r.explicit_unauth.insert((f, t));
        }
    }
    load_roster_edges(arr("edges"), roster_rel, mode, &mut r);
    r
}

fn load_roster_edges<'a>(
    items: impl Iterator<Item = &'a JsonValue>,
    roster_rel: &str,
    mode: RosterMode,
    r: &mut EdgeRoster,
) {
    for e in items {
        let st = str_field(e, "admission_status").unwrap_or("");
        let fr = str_field(e, "from_repo")
            .or_else(|| str_field(e, "from"))
            .unwrap_or("");
        let tr = str_field(e, "to_repo")
            .or_else(|| str_field(e, "to"))
            .unwrap_or("");
        if fr.is_empty() || tr.is_empty() || fr.contains('*') || tr.contains('*') {
            continue;
        }
        let pairs: Vec<(String, String)> = fr
            .split(',')
            .map(norm_repo)
            .filter(|s| !s.is_empty())
            .flat_map(|f| {
                tr.split(',')
                    .map(norm_repo)
                    .filter(|s| !s.is_empty())
                    .map(move |t| (f.clone(), t))
            })
            .collect();
        if st == "FORBIDDEN" {
            let reason = str_field(e, "reason")
                .or_else(|| str_field(e, "authorization_basis"))
                .unwrap_or("FORBIDDEN");
            for pair in pairs {
                r.forbidden
                    .entry(pair)
                    .or_insert_with(|| reason.to_string());
            }
            continue;
        }
        let auth = read_auth_flag(e);
        if is_admitted_edge(st, auth) {
            if mode == RosterMode::EdgesOnly
                || (str_field(e, "from").is_some() && str_field(e, "to").is_some())
            {
                for (f, t) in pairs {
                    r.type_allowed.insert((f.clone(), t.clone()));
                    r.roster_edges.push((f, t, roster_rel.to_string()));
                }
            }
        } else {
            for pair in pairs {
                if auth == AuthFlag::False || !r.type_allowed.contains(&pair) {
                    r.explicit_unauth.insert(pair);
                }
            }
        }
    }
}

fn str_field<'a>(val: &'a JsonValue, key: &str) -> Option<&'a str> {
    val.get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn norm_field(val: &JsonValue, key: &str) -> Option<String> {
    str_field(val, key).map(norm_repo).filter(|s| !s.is_empty())
}

fn norm_repo(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix("bytechainx/")
        .or_else(|| t.strip_prefix("xhyperium/"))
        .unwrap_or(t)
        .trim()
        .to_string()
}

fn norm_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('_', "-")
}

fn rel(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use super::{
        detect_cycles, evaluate_edge, load_edge_roster, parse_cargo_deps, parse_lock_repos,
    };
    use crate::cargo_toml::{validate_rel_segments, RelPathKind};
    use crate::error::ToolError;
    use crate::json::parse_json;

    #[test]
    fn parse_cargo_deps_handles_multiline_quoted_workspace_and_aliases() {
        let toml = concat!(
            "[package]\nname = \"alpha\"\ndescription = \"\"\"\n[dependencies]\nfake = \"1\"\n\"\"\"\n",
            "[dependencies]\n# comment = \"1\"\nbeta = { path = \"../b\" }\n",
            "a = { \"package\" = \"\"\"gamma\"\"\", path = \"../package = 'fake'\" }\n",
            "decimalx = { package = \"serde\", version = \"1\" }\n",
            "[ workspace . dependencies ]\n\"clickhousex\" = '''0.2'''\n",
            "[ target . 'cfg(unix)' . dependencies ]\ndelta = \"0.1\"\n"
        );
        assert_eq!(
            parse_cargo_deps(toml),
            vec!["beta", "clickhousex", "delta", "gamma", "serde"],
            "应提取真实包名并替换本地别名"
        );
    }

    #[test]
    fn detect_cycles_and_lock_path_guard_work() {
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (u, v) in [
            ("gamma", "alpha"),
            ("alpha", "beta"),
            ("beta", "gamma"),
            ("solo", "solo"),
        ] {
            adj.entry(u.into()).or_default().insert(v.into());
        }
        assert_eq!(
            detect_cycles(&adj).len(),
            2,
            "应检出 1 条三节点环与 1 条自环"
        );
        for raw in ["../../../etc", "/etc/passwd"] {
            assert!(
                validate_rel_segments("a", raw, RelPathKind::LockRepo).is_err(),
                "应拒绝非法 lock 路径 {raw}"
            );
        }
    }

    #[test]
    fn lock_parse_and_roster_fail_closed_and_preserve_custom_reason() -> Result<(), String> {
        for raw in [
            r#"{"repos":[{"name":"ok"},{"path":"no_name"}]}"#,
            r#"{"repos":[123]}"#,
        ] {
            let doc = parse_json(raw)?;
            if !matches!(
                parse_lock_repos(&doc, Path::new("crates.lock.json")),
                Err(ToolError::Parse { .. })
            ) {
                return Err(String::from("非法 lock 条目必须返回 ToolError::Parse"));
            }
        }
        let roster_doc = parse_json(concat!(
            r#"{"type_crates":["decimalx"],"forbidden_pairs":[{"from":"a","to":"b","reason":"CUSTOM-99"}],"#,
            r#""allowed_edges":[{"from":"ok","to":"decimalx","authorized":true},{"from":"omit","to":"decimalx"}],"#,
            r#""edges":[{"from_repo":"bad","to_repo":"decimalx","admission_status":"REJECTED"}]}"#,
        ))?;
        let roster = load_edge_roster(&roster_doc, "edge-roster.json");
        let nodes: BTreeSet<String> = ["a", "b", "decimalx", "omit", "bad"]
            .into_iter()
            .map(String::from)
            .collect();
        let mut findings = Vec::new();
        for (f, t) in [("a", "b"), ("omit", "decimalx"), ("bad", "decimalx")] {
            evaluate_edge(f, t, "src", &nodes, &roster, &mut findings);
        }
        if !findings.iter().any(|f| {
            f.code == "GUDS.DEPENDENCY.FORBIDDEN"
                && f.message.contains("CUSTOM-99")
                && !f.message.contains("FL-01")
        }) {
            return Err(String::from(
                "自定义 forbidden_pairs 必须保留 reason 且不硬编码 FL-01",
            ));
        }
        let unauth = findings
            .iter()
            .filter(|f| f.code == "GUDS.DEPENDENCY.UNAUTHORIZED")
            .count();
        if unauth != 2 {
            return Err(format!(
                "省略 authorized 与未知 admission_status 均须 fail-closed 拦截，实际={unauth}"
            ));
        }
        Ok(())
    }
}
