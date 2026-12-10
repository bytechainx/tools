//! GUDS 跨仓依赖图、FL-01 禁止边、白名单越权边与显式 DFS 判环引擎。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::read_json_file` 与 `crate::read_utf8_no_symlink`，解析 `crates.lock.json`、`edge-roster.json` 与子仓 `Cargo.toml`。
//! [OUTPUT]: 导出 `parse_cargo_deps`、`detect_cycles` 与 `check_dependencies`，校验节点引用、禁止边、白名单越权边并检测全部简单依赖环。
//! [POS]: `guds-validator` 的依赖图合规与循环依赖阻断核心引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::cargo_toml::parse_cargo_manifest;
use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// 防止极端稠密图组合爆炸的最大记录环数量上限。
const MAX_RECORDED_CYCLES: usize = 1024;

/// Feature 008 规定的基础类型层内合法基线边（允许于 `type-unification-edges/v1` 名册中）。
const F008_BASELINE: &[(&str, &str)] = &[("decimalx", "kernel"), ("domainx", "decimalx")];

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

/// 校验受管仓依赖图：检查路径安全、缺失节点引用、FL-01 禁止边、白名单越权边与跨仓循环依赖。
///
/// # Errors
///
/// 当 `crates.lock.json` 中包含越界或绝对 `path` 时返回 `ToolError::InvalidArg`；
/// 当 `lock_file`、指定的 `edge_roster` 或子仓 `Cargo.toml` 为符号链接、无法读取或解析失败时返回 `ToolError`。
pub fn check_dependencies(
    root: &Path,
    lock_file: &Path,
    edge_roster: Option<&Path>,
    scan_cargo: bool,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let (nodes, entries) = parse_lock_repos(&crate::read_json_file(lock_file)?)?;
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
        let n = i64::try_from(v).unwrap_or(i64::MAX);
        summary.insert(k.into(), JsonValue::Int(n));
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
    forbidden: BTreeSet<(String, String)>,
    explicit_unauth: BTreeSet<(String, String)>,
    strict_allowed: Option<BTreeSet<(String, String)>>,
    type_allowed: BTreeSet<(String, String)>,
    roster_edges: Vec<(String, String, String)>,
}

type LockEntries = (BTreeSet<String>, Vec<(String, String)>);

fn parse_lock_repos(lock_doc: &JsonValue) -> Result<LockEntries, ToolError> {
    let (mut nodes, mut entries) = (BTreeSet::new(), Vec::new());
    let repos = lock_doc.get("repos").or_else(|| lock_doc.get("crates"));
    for item in repos.and_then(JsonValue::as_array).into_iter().flatten() {
        let Some(name) = str_field(item, "name")
            .map(norm_repo)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let path = match item.get("path").and_then(JsonValue::as_str) {
            Some(raw_p) => validate_lock_rel_path(&name, raw_p)?,
            None => String::new(),
        };
        nodes.insert(name.clone());
        entries.push((name, path));
    }
    Ok((nodes, entries))
}

fn validate_lock_rel_path(repo: &str, raw: &str) -> Result<String, ToolError> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(String::new());
    }
    let b = t.as_bytes();
    let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    if t.contains('\0') || t.starts_with('/') || t.starts_with('\\') || drive {
        return Err(ToolError::InvalidArg(format!(
            "crates.lock.json 仓库 {repo} 的 path 不允许为绝对路径或含非法字节：{raw}"
        )));
    }
    let posix = t.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in posix.split('/') {
        if seg == ".." {
            return Err(ToolError::InvalidArg(format!(
                "crates.lock.json 仓库 {repo} 的 path 包含非法越界父目录 '..'：{raw}"
            )));
        }
        if !seg.is_empty() && seg != "." {
            parts.push(seg);
        }
    }
    let bad = Path::new(&posix).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    });
    if bad {
        return Err(ToolError::InvalidArg(format!(
            "crates.lock.json 仓库 {repo} 的 path 越界：{raw}"
        )));
    }
    Ok(parts.join("/"))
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
        .iter()
        .chain(&roster.explicit_unauth)
        .chain(&roster.type_allowed)
    {
        aliases.entry(norm_key(f)).or_insert_with(|| f.clone());
        aliases.entry(norm_key(t)).or_insert_with(|| t.clone());
    }
    let mut manifests = Vec::new();
    for (name, rel_path) in entries {
        if rel_path.is_empty() {
            continue;
        }
        let Some(cargo) = resolve_cargo_no_symlink(root, rel_path)? else {
            continue;
        };
        let parsed = parse_cargo_manifest(&crate::read_utf8_no_symlink(&cargo)?);
        if let Some(pkg) = parsed.pkg_name.as_deref() {
            aliases.insert(norm_key(pkg), name.clone());
        }
        manifests.push((name.clone(), rel(root, &cargo), parsed));
    }
    let scanned = manifests.len();
    for (repo, src, manifest) in manifests {
        for dep in manifest.deps {
            let Some(target) = aliases.get(&norm_key(&dep.pkg)) else {
                continue;
            };
            // Cargo 集成测试仅在 [dev-dependencies] 显式 path = "." 且自引用时豁免
            if dep.is_dev && *target == repo && dep.is_dot_path() {
                continue;
            }
            let key = (repo.clone(), target.clone());
            edges.entry(key).or_insert_with(|| src.clone());
        }
    }
    Ok(scanned)
}

fn resolve_cargo_no_symlink(root: &Path, rel_path: &str) -> Result<Option<PathBuf>, ToolError> {
    let mut cur = root.to_path_buf();
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(ToolError::Io {
                    path: cur.display().to_string(),
                    detail: String::from("安全策略拒绝穿越符号链接子仓目录"),
                });
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ToolError::Io {
                    path: cur.display().to_string(),
                    detail: e.to_string(),
                });
            }
        }
    }
    cur.push("Cargo.toml");
    match fs::symlink_metadata(&cur) {
        Ok(_) => Ok(Some(cur)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ToolError::Io {
            path: cur.display().to_string(),
            detail: e.to_string(),
        }),
    }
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
    if roster.forbidden.contains(&pair) {
        let m = format!("命中禁止依赖边：{from} -> {to}（FL-01 infra 层严禁依赖 type 层）");
        findings.push(Finding::new("GUDS.DEPENDENCY.FORBIDDEN", src, &key, m));
    } else if roster.explicit_unauth.contains(&pair) {
        let m = format!("未授权跨仓依赖边：{from} -> {to} 在白名单中被标记为禁用或未授权");
        findings.push(Finding::new("GUDS.DEPENDENCY.UNAUTHORIZED", src, &key, m));
    } else if let Some(strict) = roster.strict_allowed.as_ref() {
        if !strict.contains(&pair) {
            let m = format!("未授权跨仓依赖边：{from} -> {to} 不在 allowed_edges 白名单中");
            findings.push(Finding::new("GUDS.DEPENDENCY.UNAUTHORIZED", src, &key, m));
        }
    } else if (roster.is_type_unification || !roster.type_crates.is_empty())
        && roster.type_crates.contains(to)
        && !roster.type_allowed.contains(&pair)
    {
        let m = format!("未授权指向 type/* 的跨仓依赖边：{from} -> {to} 未登记于白名单或基线");
        findings.push(Finding::new("GUDS.DEPENDENCY.UNAUTHORIZED", src, &key, m));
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
        for &(f, t) in F008_BASELINE {
            r.type_allowed.insert((f.to_string(), t.to_string()));
        }
    }
    for infra in list("infra_crates") {
        r.forbidden
            .extend(r.type_crates.iter().map(|t| (infra.clone(), t.clone())));
    }
    for p in arr("forbidden_pairs") {
        if let (Some(f), Some(t)) = (str_field(p, "from"), str_field(p, "to")) {
            r.forbidden.insert((norm_repo(f), norm_repo(t)));
        }
    }
    let has_allowed = doc
        .get("allowed_edges")
        .and_then(JsonValue::as_array)
        .is_some();
    if has_allowed && !r.is_type_unification {
        r.strict_allowed = Some(BTreeSet::new());
    }
    for e in arr("allowed_edges") {
        let (Some(f), Some(t)) = (
            str_field(e, "from")
                .map(norm_repo)
                .filter(|s| !s.is_empty()),
            str_field(e, "to").map(norm_repo).filter(|s| !s.is_empty()),
        ) else {
            continue;
        };
        if e.get("authorized").and_then(JsonValue::as_bool) == Some(false) {
            r.explicit_unauth.insert((f, t));
        } else {
            if let Some(strict) = r.strict_allowed.as_mut() {
                strict.insert((f.clone(), t.clone()));
            }
            r.type_allowed.insert((f.clone(), t.clone()));
            r.roster_edges.push((f, t, roster_rel.to_string()));
        }
    }
    for e in arr("edges") {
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
            r.forbidden.extend(pairs);
        } else if st.starts_with("PENDING")
            || st.starts_with("WAIVED")
            || st.starts_with("DEFERRED")
            || e.get("authorized").and_then(JsonValue::as_bool) == Some(false)
        {
            r.explicit_unauth.extend(pairs);
        } else if !has_allowed || (str_field(e, "from").is_some() && str_field(e, "to").is_some()) {
            for (f, t) in pairs {
                r.type_allowed.insert((f.clone(), t.clone()));
                r.roster_edges.push((f, t, roster_rel.to_string()));
            }
        }
    }
    r
}

fn str_field<'a>(val: &'a JsonValue, key: &str) -> Option<&'a str> {
    val.get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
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
    use super::*;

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
            "应提取真实包名并替换本地别名，且忽略多行字符串中的伪段头"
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
        let got = detect_cycles(&adj);
        assert_eq!(got.len(), 2, "应检出 1 条三节点环与 1 条自环");
        assert!(
            validate_lock_rel_path("a", "../../../etc").is_err(),
            "应拒绝越界父目录"
        );
        assert!(
            validate_lock_rel_path("a", "/etc/passwd").is_err(),
            "应拒绝绝对路径"
        );
    }
}
