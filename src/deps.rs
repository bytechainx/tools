// [INPUT]: 依赖 crate::cargo_toml、crate::error、crate::json、crate::read_json_file 与 crate::read_contained_utf8_no_symlink，解析 crates.lock.json、edge-roster.json（含 forbidden_layers）与子仓根/工作区成员 Cargo.toml
// [OUTPUT]: 导出 parse_cargo_deps_strict、parse_cargo_deps、detect_cycles 与 check_dependencies，校验节点引用、禁止层/边、白名单越权边、跨仓包名冲突并检测全部简单依赖环
// [POS]: guds-validator 的依赖图合规与循环依赖阻断核心引擎
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 跨仓依赖图、FL-01/自定义禁止层、白名单越权边与显式 DFS 判环引擎。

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

/// 严格扫描 `Cargo.toml` 文本，提取全部去重后的真实依赖包名（`package = "..."` 替换本地别名）。
///
/// # Errors
///
/// 当 `Cargo.toml` 含非法语法、重复键、重开标准表头、内联表非法扩展、多行键名、
/// 非法转义或嵌套深度超限时返回 [`ToolError::Parse`]。
pub fn parse_cargo_deps_strict(toml_text: &str) -> Result<Vec<String>, ToolError> {
    let manifest = parse_cargo_manifest(toml_text)?;
    let set: BTreeSet<String> = manifest.deps.into_iter().map(|d| d.pkg).collect();
    Ok(set.into_iter().collect())
}

/// 轻量扫描 `Cargo.toml` 文本，提取全部真实依赖包名（`package = "..."` 替换本地别名）。
pub fn parse_cargo_deps(toml_text: &str) -> Vec<String> {
    parse_cargo_deps_strict(toml_text).unwrap_or_default()
}

/// 基于显式栈 DFS（Johnson 阻塞剪枝）检测有向邻接表中的全部简单循环。
pub fn detect_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut name_set = BTreeSet::new();
    for (u, ts) in adj {
        name_set.insert(u.as_str());
        name_set.extend(ts.iter().map(String::as_str));
    }
    let names: Vec<&str> = name_set.into_iter().collect();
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

/// 校验受管仓依赖图：检查路径安全、缺失节点引用、FL-01/自定义禁止层与边、白名单越权边与跨仓循环依赖。
///
/// # Errors
///
/// 当 `crates.lock.json` 结构非法或缺失 `name`，或受扫 `Cargo.toml` 存在语法错误、非法转义、
/// 未闭合字符串、嵌套超限或成员展开扇出超限时返回 `ToolError::Parse`；
/// 当 `crates.lock.json` 的 `path` 或 `[workspace].members`/`exclude` 越界或为绝对路径时返回 `ToolError::InvalidArg`；
/// 当 `lock_file`、`edge_roster` 或子仓/成员 `Cargo.toml` 为符号链接或无法读取时返回 `ToolError::Io`。
pub fn check_dependencies(
    root: &Path,
    lock_file: &Path,
    edge_roster: Option<&Path>,
    scan_cargo: bool,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let lock_doc = crate::read_json_file(lock_file)?;
    let (nodes, entries) = parse_lock_repos(&lock_doc, lock_file)?;
    let roster = match edge_roster {
        Some(rp) => load_edge_roster(&crate::read_json_file(rp)?, &rel(root, rp), &entries),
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
        let msg = "已启用 --scan-cargo 但本地未扫描到任何子仓 Cargo.toml，按 fail-closed 拒止";
        findings.push(Finding::new(
            "GUDS.DEPENDENCY.ZERO_SCANNED_CARGO",
            rel(root, lock_file),
            "$.scan_cargo",
            msg,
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
    let cycs = cycles
        .iter()
        .map(|c| JsonValue::Str(c.join(" -> ")))
        .collect();
    let to_i = |v: usize| JsonValue::Int(i64::try_from(v).unwrap_or(i64::MAX));
    let trunc = JsonValue::Bool(cycles.len() >= MAX_RECORDED_CYCLES);
    let summary = BTreeMap::from([
        ("node_count".into(), to_i(nodes.len())),
        ("edge_count".into(), to_i(edges.len())),
        ("cycle_count".into(), to_i(cycles.len())),
        ("cargo_manifests_scanned".into(), to_i(scanned)),
        ("finding_count".into(), to_i(findings.len())),
        ("cycles".into(), JsonValue::Array(cycs)),
        ("cycles_truncated".into(), trunc),
        ("scan_cargo".into(), JsonValue::Bool(scan_cargo)),
    ]);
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
    Member,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthFlag {
    True,
    False,
    Unset,
}

type LockEntries = (BTreeSet<String>, Vec<(String, String)>);
type ScannedManifest = (String, String, ManifestOrigin, CargoManifest);

fn parse_err(path: &str, detail: impl Into<String>) -> ToolError {
    ToolError::Parse {
        path: path.to_string(),
        detail: detail.into(),
    }
}

fn read_cargo_manifest(root: &Path, cargo_rel: &str) -> Result<CargoManifest, ToolError> {
    let raw = crate::read_contained_utf8_no_symlink(root, cargo_rel)?;
    parse_cargo_manifest(&raw).map_err(|err| match err {
        ToolError::Parse { detail, .. } => parse_err(cargo_rel, detail),
        other => other,
    })
}

fn parse_lock_repos(lock_doc: &JsonValue, lock_path: &Path) -> Result<LockEntries, ToolError> {
    let p_str = lock_path.display().to_string();
    let arr = lock_doc
        .get("repos")
        .or_else(|| lock_doc.get("crates"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| parse_err(&p_str, "crates.lock.json 缺少有效的 repos/crates 数组"))?;
    let (mut nodes, mut entries) = (BTreeSet::new(), Vec::new());
    for (i, item) in arr.iter().enumerate() {
        let name = item
            .as_object()
            .and_then(|_| norm_field(item, "name"))
            .ok_or_else(|| parse_err(&p_str, format!("第 {i} 条目非法或缺少有效 name")))?;
        let path = match item.get("path") {
            None | Some(JsonValue::Null) => String::new(),
            Some(JsonValue::Str(raw_p)) => {
                validate_rel_segments(&name, raw_p, RelPathKind::LockRepo)?.join("/")
            }
            Some(_) => return Err(parse_err(&p_str, format!("仓库 {name} path 非字符串"))),
        };
        nodes.insert(name.clone());
        entries.push((name, path));
    }
    Ok((nodes, entries))
}

#[derive(Default)]
struct ScanAcc {
    aliases: BTreeMap<String, String>,
    pkg_owners: BTreeMap<String, String>,
    m_pkgs: BTreeMap<String, BTreeSet<String>>,
    manifests: Vec<ScannedManifest>,
}

impl ScanAcc {
    fn register_pkg(&mut self, key: &str, repo: &str, path: &str) -> Result<(), ToolError> {
        if let Some(prev) = self.pkg_owners.get(key) {
            if prev != repo {
                let msg =
                    format!("跨仓包名冲突：包 {key} 已由仓库 {prev} 注册，与仓库 {repo} 冲突");
                return Err(parse_err(path, msg));
            }
        } else {
            self.pkg_owners.insert(key.into(), repo.into());
        }
        self.aliases
            .entry(key.into())
            .or_insert_with(|| repo.into());
        Ok(())
    }
}

fn scan_local_cargo_edges(
    root: &Path,
    entries: &[(String, String)],
    roster: &EdgeRoster,
    edges: &mut BTreeMap<(String, String), String>,
) -> Result<usize, ToolError> {
    let mut acc = ScanAcc::default();
    for (name, _) in entries {
        acc.aliases.insert(norm_key(name), name.clone());
        if let Some(stem) = name.strip_suffix(".rs").filter(|s| !s.is_empty()) {
            acc.aliases
                .entry(norm_key(stem))
                .or_insert_with(|| name.clone());
        }
    }
    let known = roster
        .forbidden
        .keys()
        .chain(&roster.explicit_unauth)
        .chain(&roster.type_allowed);
    for (f, t) in known {
        acc.aliases.entry(norm_key(f)).or_insert_with(|| f.clone());
        acc.aliases.entry(norm_key(t)).or_insert_with(|| t.clone());
    }
    for (name, rel_path) in entries {
        if !rel_path.is_empty() {
            scan_repo_manifests(root, name, rel_path, &mut acc)?;
        }
    }
    let scanned = acc.manifests.len();
    for (repo, src, origin, manifest) in acc.manifests {
        for dep in manifest.deps {
            let dk = norm_key(&dep.pkg);
            let Some(target) = acc.aliases.get(&dk) else {
                continue;
            };
            if *target == repo {
                let is_m = acc.m_pkgs.get(&repo).is_some_and(|ps| ps.contains(&dk));
                if origin == ManifestOrigin::Member || is_m || (dep.is_dev && dep.is_dot_path()) {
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
    acc: &mut ScanAcc,
) -> Result<(), ToolError> {
    let Some(cargo_rel) = resolve_cargo_rel_no_symlink(root, rel_path)? else {
        return Ok(());
    };
    let parsed = read_cargo_manifest(root, &cargo_rel)?;
    let root_key = parsed.pkg_name.as_deref().map(norm_key);
    if let Some(ref k) = root_key {
        acc.register_pkg(k, name, &cargo_rel)?;
    }
    let dirs = expand_workspace_members(
        root,
        name,
        rel_path,
        &parsed.workspace_members,
        &parsed.workspace_exclude,
    )?;
    acc.manifests
        .push((name.to_string(), cargo_rel, ManifestOrigin::Root, parsed));
    for m_rel in dirs {
        let Some(m_cargo) = resolve_cargo_rel_no_symlink(root, &m_rel)? else {
            continue;
        };
        let m_parsed = read_cargo_manifest(root, &m_cargo)?;
        if let Some(pkg) = m_parsed.pkg_name.as_deref() {
            let pk = norm_key(pkg);
            acc.register_pkg(&pk, name, &m_cargo)?;
            if root_key.as_deref() != Some(pk.as_str()) && pk != norm_key(name) {
                acc.m_pkgs.entry(name.to_string()).or_default().insert(pk);
            }
        }
        acc.manifests
            .push((name.into(), m_cargo, ManifestOrigin::Member, m_parsed));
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
    const UNAUTH: &str = "GUDS.DEPENDENCY.UNAUTHORIZED";
    let (key, pair) = (format!("{from}->{to}"), (from.to_string(), to.to_string()));
    let (hf, ht) = (nodes.contains(from), nodes.contains(to));
    if !hf || !ht {
        let d = match (hf, ht) {
            (false, false) => "源节点与目标节点均未登记",
            (false, true) => "源节点未登记",
            _ => "目标节点未登记",
        };
        let msg = format!("依赖边 {from} -> {to} 缺失 crates.lock.json 引用：{d}");
        findings.push(Finding::new("GUDS.DEPENDENCY.MISSING_REF", src, &key, msg));
    }
    let v = if let Some(why) = roster.forbidden.get(&pair) {
        Some((
            "GUDS.DEPENDENCY.FORBIDDEN",
            format!("命中禁止依赖边：{from} -> {to}（{why}）"),
        ))
    } else if roster.explicit_unauth.contains(&pair) {
        Some((
            UNAUTH,
            format!("未授权跨仓依赖边：{from} -> {to} 被标记禁用"),
        ))
    } else if roster
        .strict_allowed
        .as_ref()
        .is_some_and(|s| !s.contains(&pair))
    {
        Some((
            UNAUTH,
            format!("未授权跨仓依赖边：{from} -> {to} 不在白名单中"),
        ))
    } else if roster.strict_allowed.is_none()
        && (roster.is_type_unification || !roster.type_crates.is_empty())
        && roster.type_crates.contains(to)
        && !roster.type_allowed.contains(&pair)
    {
        Some((
            UNAUTH,
            format!("未授权指向 type/* 边：{from} -> {to} 未登记"),
        ))
    } else {
        None
    };
    if let Some((code, msg)) = v {
        findings.push(Finding::new(code, src, &key, msg));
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

fn str_list(val: Option<&JsonValue>) -> Option<Vec<String>> {
    val.and_then(JsonValue::as_array).map(|items| {
        items
            .iter()
            .filter_map(JsonValue::as_str)
            .map(norm_repo)
            .filter(|s| !s.is_empty())
            .collect()
    })
}

fn add_forbidden_pairs(
    dst: &mut BTreeMap<(String, String), String>,
    fs: &[String],
    ts: &[String],
    reason: &str,
) {
    for f in fs {
        for t in ts {
            dst.entry((f.clone(), t.clone()))
                .or_insert_with(|| reason.to_string());
        }
    }
}

fn load_forbidden_layers(
    doc: &JsonValue,
    entries: &[(String, String)],
    dst: &mut BTreeMap<(String, String), String>,
) {
    let Some(items) = doc.get("forbidden_layers").and_then(JsonValue::as_array) else {
        return;
    };
    let mut by_path: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (name, rp) in entries {
        if let Some(layer) = rp.split('/').next().filter(|s| !s.is_empty()) {
            by_path.entry(layer).or_default().push(name.clone());
        }
    }
    let resolve = |l: &str| {
        str_list(doc.get(&format!("{l}_crates")))
            .or_else(|| str_list(doc.get("layers").and_then(|m| m.get(l))))
            .or_else(|| by_path.get(l).cloned())
    };
    for item in items {
        let reason = match (
            str_field(item, "id"),
            str_field(item, "reason").or_else(|| str_field(item, "code")),
        ) {
            (Some(id), Some(txt)) if !txt.contains(id) => format!("{id} {txt}"),
            (_, Some(txt)) | (Some(txt), None) => txt.to_string(),
            (None, None) => String::from("FORBIDDEN_LAYER"),
        };
        let fs = str_list(item.get("from_crates"))
            .or_else(|| str_field(item, "from_layer").and_then(resolve));
        let ts = str_list(item.get("to_crates"))
            .or_else(|| str_field(item, "to_layer").and_then(resolve));
        if let (Some(froms), Some(tos)) = (fs.as_deref(), ts.as_deref()) {
            add_forbidden_pairs(dst, froms, tos, &reason);
        }
    }
}

fn json_arr<'a>(v: &'a JsonValue, k: &str) -> &'a [JsonValue] {
    v.get(k).and_then(JsonValue::as_array).unwrap_or(&[])
}

fn load_edge_roster(doc: &JsonValue, roster_rel: &str, entries: &[(String, String)]) -> EdgeRoster {
    let mut r = EdgeRoster::default();
    let type_list = str_list(doc.get("type_crates")).unwrap_or_default();
    r.type_crates.extend(type_list.iter().cloned());
    r.is_type_unification = str_field(doc, "policy_version") == Some("type-unification-edges/v1")
        && !r.type_crates.is_empty();
    if r.is_type_unification || !r.type_crates.is_empty() {
        r.type_allowed
            .extend(F008_BASELINE.iter().map(|&(f, t)| (f.into(), t.into())));
    }
    load_forbidden_layers(doc, entries, &mut r.forbidden);
    let infra_list = str_list(doc.get("infra_crates")).unwrap_or_default();
    add_forbidden_pairs(&mut r.forbidden, &infra_list, &type_list, FL01_REASON);
    for p in json_arr(doc, "forbidden_pairs") {
        if let (Some(f), Some(t)) = (norm_field(p, "from"), norm_field(p, "to")) {
            let why = str_field(p, "reason")
                .or_else(|| str_field(p, "rule"))
                .unwrap_or("FORBIDDEN");
            r.forbidden.insert((f, t), why.to_string());
        }
    }
    let has_allowed = doc
        .get("allowed_edges")
        .and_then(JsonValue::as_array)
        .is_some();
    if has_allowed && !r.is_type_unification {
        r.strict_allowed = Some(BTreeSet::new());
    }
    for e in json_arr(doc, "allowed_edges") {
        let (Some(f), Some(t)) = (norm_field(e, "from"), norm_field(e, "to")) else {
            continue;
        };
        if read_auth_flag(e) == AuthFlag::True {
            if let Some(s) = r.strict_allowed.as_mut() {
                s.insert((f.clone(), t.clone()));
            }
            r.type_allowed.insert((f.clone(), t.clone()));
            r.roster_edges.push((f, t, roster_rel.to_string()));
        } else {
            r.explicit_unauth.insert((f, t));
        }
    }
    load_roster_edges(json_arr(doc, "edges"), roster_rel, !has_allowed, &mut r);
    r
}

fn load_roster_edges(items: &[JsonValue], roster_rel: &str, edges_only: bool, r: &mut EdgeRoster) {
    let split = |s: &str| -> Vec<String> {
        s.split(',')
            .map(norm_repo)
            .filter(|v| !v.is_empty())
            .collect()
    };
    for e in items {
        let st = str_field(e, "admission_status").unwrap_or("");
        let pick = |a, b| str_field(e, a).or_else(|| str_field(e, b)).unwrap_or("");
        let (fr, tr) = (pick("from_repo", "from"), pick("to_repo", "to"));
        if fr.is_empty() || tr.is_empty() || fr.contains('*') || tr.contains('*') {
            continue;
        }
        let (fs, ts) = (split(fr), split(tr));
        if st == "FORBIDDEN" {
            let why = pick("reason", "authorization_basis");
            let why = if why.is_empty() { "FORBIDDEN" } else { why };
            add_forbidden_pairs(&mut r.forbidden, &fs, &ts, why);
            continue;
        }
        let auth = read_auth_flag(e);
        let admitted = is_admitted_edge(st, auth);
        let direct = edges_only || (str_field(e, "from").is_some() && str_field(e, "to").is_some());
        for f in &fs {
            for t in &ts {
                let pair = (f.clone(), t.clone());
                if admitted && direct {
                    r.type_allowed.insert(pair.clone());
                    r.roster_edges
                        .push((pair.0, pair.1, roster_rel.to_string()));
                } else if !admitted && (auth == AuthFlag::False || !r.type_allowed.contains(&pair))
                {
                    r.explicit_unauth.insert(pair);
                }
            }
        }
    }
}

fn str_field<'a>(v: &'a JsonValue, k: &str) -> Option<&'a str> {
    v.get(k)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn norm_field(v: &JsonValue, k: &str) -> Option<String> {
    str_field(v, k).map(norm_repo).filter(|s| !s.is_empty())
}

fn norm_repo(raw: &str) -> String {
    let t = raw.trim();
    let s = t
        .strip_prefix("bytechainx/")
        .or_else(|| t.strip_prefix("xhyperium/"));
    s.unwrap_or(t).trim().to_string()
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
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        check_dependencies, detect_cycles, evaluate_edge, load_edge_roster, parse_cargo_deps,
        parse_lock_repos,
    };
    use crate::cargo_toml::{parse_cargo_manifest, validate_rel_segments, RelPathKind};
    use crate::error::ToolError;
    use crate::json::parse_json;

    static SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn deps_cycles_and_forbidden_layers_work() -> Result<(), String> {
        let toml = "[dependencies]\nb={path=\"../b\"}\nx={\"package\"=\"\"\"g\"\"\"}\n\
            [workspace.dependencies]\n\"ch\"='''0.2'''\n[target.'cfg(unix)'.dependencies]\nd=\"0.1\"\n";
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (u, v) in [("g", "a"), ("a", "b"), ("b", "g"), ("s", "s")] {
            adj.entry(u.into()).or_default().insert(v.into());
        }
        let bad_lock = parse_json(r#"{"repos":[{"path":"no_name"}]}"#)?;
        if parse_cargo_deps(toml) != vec!["b", "ch", "d", "g"]
            || detect_cycles(&adj).len() != 2
            || validate_rel_segments("a", "../x", RelPathKind::LockRepo).is_ok()
            || !matches!(
                parse_lock_repos(&bad_lock, Path::new("l.json")),
                Err(ToolError::Parse { .. })
            )
        {
            return Err(String::from("基础依赖解析、判环、路径或 lock 校验异常"));
        }
        let doc = parse_json(concat!(
            r#"{"infra_crates":["ch"],"type_crates":["dec"],"adapter_crates":["adp"],"#,
            r#""forbidden_layers":[{"id":"FL-01","from_layer":"infra","to_layer":"type","reason":"宪法禁止"},"#,
            r#"{"id":"FL-02","from_layer":"adapter","to_layer":"infra","reason":"禁止回连"}],"#,
            r#""forbidden_pairs":[{"from":"a","to":"b","reason":"CUSTOM-99"}],"#,
            r#""allowed_edges":[{"from":"ok","to":"dec","authorized":true},{"from":"omit","to":"dec"}],"#,
            r#""edges":[{"from_repo":"bad","to_repo":"dec","admission_status":"REJECTED"}]}"#,
        ))?;
        let roster = load_edge_roster(&doc, "r.json", &[]);
        let nodes: BTreeSet<String> = ["a", "b", "adp", "ch", "dec", "omit", "bad"]
            .map(String::from)
            .into();
        let mut out = Vec::new();
        for pair in ["a:b", "ch:dec", "adp:ch", "omit:dec", "bad:dec"] {
            if let Some((f, t)) = pair.split_once(':') {
                evaluate_edge(f, t, "s", &nodes, &roster, &mut out);
            }
        }
        let fl01 = out.iter().filter(|f| f.path == "ch->dec").count();
        let unauth = out
            .iter()
            .filter(|f| f.code.ends_with("UNAUTHORIZED"))
            .count();
        let ok = ["CUSTOM-99", "FL-01 宪法禁止", "FL-02 禁止回连"]
            .iter()
            .all(|s| out.iter().any(|f| f.message.contains(s)));
        if fl01 != 1 || unauth != 2 || !ok {
            return Err(format!("禁止层去重或白名单拒止异常：{out:?}"));
        }
        Ok(())
    }

    #[test]
    fn toml_dos_escapes_workspace_exclude_and_member_fl01() -> Result<(), String> {
        let deep = format!("a = {}{}", "[".repeat(100), "]".repeat(100));
        let bad_tomls = [
            deep.as_str(),
            "[package]\nname=\"\\中\"\n",
            "[package]\nd=\"\"\"\nx\n",
        ];
        if bad_tomls
            .iter()
            .any(|s| !matches!(parse_cargo_manifest(s), Err(ToolError::Parse { .. })))
        {
            return Err(String::from("非法 TOML 必须返回 Err(ToolError::Parse)"));
        }
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("guds-deps-{}-{seq}", std::process::id()));
        let wf = |rp: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rp);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&p, body).map_err(|e| e.to_string())
        };
        let lock_s =
            r#"{"repos":[{"name":"ch","path":"infra/ch"},{"name":"dec","path":"type/dec"}]}"#;
        let ros_s = r#"{"infra_crates":["ch"],"type_crates":["dec"],"forbidden_layers":[{"id":"FL-01","from_layer":"infra","to_layer":"type","reason":"禁连"}]}"#;
        let wire_s = "[package]\nname=\"dec-wire\"\n";
        let excl_s = "[package]\nname=\"dec-bad\"\n[dependencies]\nch=\"0.1\"\n";
        for (rp, body) in [
            ("crates.lock.json", lock_s),
            ("edge-roster.json", ros_s),
            (
                "type/dec/Cargo.toml",
                "[workspace]\nmembers=[\"crates/*\"]\nexclude=[\"crates/excl\"]\n",
            ),
            ("type/dec/crates/wire/Cargo.toml", wire_s),
            ("type/dec/crates/excl/Cargo.toml", excl_s),
            (
                "infra/ch/Cargo.toml",
                "[package]\nname=\"ch\"\n[dependencies]\ndec-wire=\"0.1\"\n",
            ),
        ] {
            wf(rp, body)?;
        }
        let (lock, ros) = (dir.join("crates.lock.json"), dir.join("edge-roster.json"));
        let (out, _) =
            check_dependencies(&dir, &lock, Some(&ros), true).map_err(|e| e.to_string())?;
        let has_fl01 = out
            .iter()
            .any(|f| f.code == "GUDS.DEPENDENCY.FORBIDDEN" && f.path == "ch->dec");
        let has_cyc = out.iter().any(|f| f.code == "GUDS.DEPENDENCY.CYCLE");
        if !has_fl01 || has_cyc {
            let _ = fs::remove_dir_all(&dir);
            return Err(format!("member 应触发 FL-01 且 exclude 不得被扫：{out:?}"));
        }
        wf("infra/ch/Cargo.toml", "[package]\nname=\"dec_wire\"\n")?;
        let clash = check_dependencies(&dir, &lock, Some(&ros), true);
        let _ = fs::remove_dir_all(&dir);
        if !matches!(clash, Err(ToolError::Parse { ref detail, .. }) if detail.contains("跨仓包名冲突"))
        {
            return Err(format!("跨仓同名包必须返回 Parse 冲突错误：{clash:?}"));
        }
        Ok(())
    }
}
