//! GUDS 跨仓依赖图、FL-01 禁止边与显式 DFS 判环引擎。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::read_json_file` 与 `crate::read_utf8_no_symlink`，解析 `crates.lock.json`、`edge-roster.json` 与子仓 `Cargo.toml`。
//! [OUTPUT]: 导出 `parse_cargo_deps`、`detect_cycles` 与 `check_dependencies`，校验节点引用、FL-01 禁止边并检测全部简单依赖环。
//! [POS]: `guds-validator` 的依赖图合规与循环依赖阻断核心引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// 防止极端稠密图组合爆炸的最大记录环数量上限。
const MAX_RECORDED_CYCLES: usize = 1024;

/// 轻量扫描 `Cargo.toml` 文本，提取直接依赖键名与 `package = "..."` 真实包名。
///
/// 覆盖 `[dependencies]`、`[dev-dependencies]`、`[build-dependencies]`、
/// `[target.*.dependencies]` 及子表写法，忽略注释行与多行内联表内部属性键。
pub fn parse_cargo_deps(toml_text: &str) -> Vec<String> {
    parse_cargo_dep_entries(toml_text)
        .into_iter()
        .map(|(name, _)| name)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// 扫描 `Cargo.toml` 依赖并区分是否来自 `dev-dependencies` 段。
fn parse_cargo_dep_entries(toml_text: &str) -> Vec<(String, bool)> {
    let mut deps = BTreeSet::new();
    let (mut mode, mut is_dev, mut depth) = (0u8, false, 0i32); // 0=非依赖段, 1=依赖表, 2=依赖子表

    for raw in toml_text.lines() {
        let line = find_unquoted(raw, b'#').map_or(raw, |i| &raw[..i]).trim();
        if line.is_empty() {
            continue;
        }
        if depth == 0 && line.starts_with('[') && line.ends_with(']') {
            let (m, d) = classify_header(line, &mut deps);
            mode = m;
            is_dev = d;
            continue;
        }
        if mode == 1 && depth > 0 {
            if let Some(p) = inline_package(line) {
                deps.insert((p, is_dev));
            }
            depth = (depth + brace_delta(line)).max(0);
        } else if let Some(eq) = find_unquoted(line, b'=') {
            let (lhs, rhs) = (line[..eq].trim(), &line[eq + 1..]);
            if mode == 1 {
                let (k_raw, sub) =
                    find_unquoted(lhs, b'.').map_or((lhs, ""), |d| (&lhs[..d], &lhs[d + 1..]));
                let key = unquote(k_raw);
                if !key.is_empty() {
                    deps.insert((key.to_string(), is_dev));
                }
                if unquote(sub) == "package" {
                    if let Some(p) = first_quoted(rhs) {
                        deps.insert((p, is_dev));
                    }
                }
                if let Some(p) = inline_package(rhs) {
                    deps.insert((p, is_dev));
                }
                depth = brace_delta(rhs).max(0);
            } else if mode == 2 && unquote(lhs) == "package" {
                if let Some(p) = first_quoted(rhs) {
                    deps.insert((p, is_dev));
                }
            }
        }
    }
    deps.into_iter().collect()
}

/// 基于显式栈 DFS（Johnson 阻塞剪枝）检测有向邻接表中的全部简单循环。
///
/// 支持自环与多节点环；每条环均规范化为从字典序最小节点起首并首尾闭合，
/// 最终按 `" -> "` 拼接路径去重排序。
pub fn detect_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let all: BTreeSet<&str> = adj
        .iter()
        .flat_map(|(u, ts)| std::iter::once(u.as_str()).chain(ts.iter().map(String::as_str)))
        .collect();
    let names: Vec<&str> = all.into_iter().collect();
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

/// 校验受管仓依赖图：检查缺失节点引用、FL-01 禁止边与跨仓循环依赖。
///
/// # Errors
///
/// 当 `lock_file`、指定的 `edge_roster` 或存在的子仓 `Cargo.toml` 为符号链接、无法读取或解析失败时返回 `ToolError`。
pub fn check_dependencies(
    root: &Path,
    lock_file: &Path,
    edge_roster: Option<&Path>,
    scan_cargo: bool,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let lock_doc = crate::read_json_file(lock_file)?;
    let (mut nodes, mut entries) = (BTreeSet::new(), Vec::new());
    let repos = lock_doc.get("repos").or_else(|| lock_doc.get("crates"));
    for item in repos.and_then(JsonValue::as_array).into_iter().flatten() {
        if let Some(raw) = str_field(item, "name") {
            let name = norm_repo(raw);
            let path = str_field(item, "path").unwrap_or("").to_string();
            let kind = str_field(item, "kind").unwrap_or("crate").to_string();
            nodes.insert(name.clone());
            entries.push((name, path, kind));
        }
    }

    let (mut forbidden, mut edges) = (BTreeSet::new(), BTreeSet::new());
    if let Some(rp) = edge_roster {
        let doc = crate::read_json_file(rp)?;
        load_edge_roster(&doc, &rel(root, rp), &mut forbidden, &mut edges);
    }
    if scan_cargo {
        for (repo, path, kind) in &entries {
            if kind != "crate" || path.is_empty() {
                continue;
            }
            let cargo = root.join(path).join("Cargo.toml");
            if matches!(fs::symlink_metadata(&cargo), Err(ref e) if e.kind() == ErrorKind::NotFound)
            {
                continue;
            }
            let text = crate::read_utf8_no_symlink(&cargo)?;
            let src = rel(root, &cargo);
            for (dep, is_dev) in parse_cargo_dep_entries(&text) {
                let cands = [dep.clone(), dep.replace('_', "-"), dep.replace('-', "_")];
                if let Some(t) = cands.into_iter().find(|c| nodes.contains(c)) {
                    // Cargo 集成测试允许 [dev-dependencies] 以 path="." 自引用启用测试特性（如 infra/evidence）
                    if is_dev && t == *repo {
                        continue;
                    }
                    edges.insert((repo.clone(), t, src.clone()));
                }
            }
        }
    }

    let mut findings = Vec::new();
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (from, to, src) in &edges {
        adj.entry(from.clone()).or_default().insert(to.clone());
        let key = format!("{from}->{to}");
        if !nodes.contains(from) {
            let m = format!("依赖边起点仓 {from} 未在 crates.lock.json 中登记");
            findings.push(Finding::new("GUDS.DEPENDENCY.MISSING_REF", src, &key, m));
        }
        if !nodes.contains(to) {
            let m = format!("依赖边目标仓 {to} 未在 crates.lock.json 中登记");
            findings.push(Finding::new("GUDS.DEPENDENCY.MISSING_REF", src, &key, m));
        }
        if forbidden.contains(&(from.clone(), to.clone())) {
            let m = format!("命中 FL-01 禁止依赖边：{from} -> {to}（infra 层严禁依赖 type 层）");
            findings.push(Finding::new("GUDS.DEPENDENCY.FORBIDDEN", src, &key, m));
        }
    }

    let cycles = detect_cycles(&adj);
    for c in &cycles {
        let p = c.join(" -> ");
        let m = format!("检测到跨仓循环依赖：{p}");
        findings.push(Finding::new(
            "GUDS.DEPENDENCY.CYCLE",
            "dependency-graph",
            p,
            m,
        ));
    }

    let mut summary = BTreeMap::new();
    let counts = [
        ("node_count", nodes.len()),
        ("edge_count", edges.len()),
        ("cycle_count", cycles.len()),
        ("finding_count", findings.len()),
    ];
    for (k, v) in counts {
        summary.insert(
            k.into(),
            JsonValue::Int(i64::try_from(v).unwrap_or(i64::MAX)),
        );
    }
    let cyc_vals = cycles
        .iter()
        .map(|c| JsonValue::Str(c.join(" -> ")))
        .collect();
    summary.insert("cycles".into(), JsonValue::Array(cyc_vals));
    summary.insert("scan_cargo".into(), JsonValue::Bool(scan_cargo));
    Ok((findings, JsonValue::Object(summary)))
}

fn load_edge_roster(
    doc: &JsonValue,
    roster_rel: &str,
    forbidden: &mut BTreeSet<(String, String)>,
    edges: &mut BTreeSet<(String, String, String)>,
) {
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
    let types = list("type_crates");
    for f in list("infra_crates") {
        forbidden.extend(types.iter().map(|t| (f.clone(), t.clone())));
    }
    for p in arr("forbidden_pairs") {
        if let (Some(f), Some(t)) = (str_field(p, "from"), str_field(p, "to")) {
            forbidden.insert((norm_repo(f), norm_repo(t)));
        }
    }
    let has_allowed_edges = doc
        .get("allowed_edges")
        .and_then(JsonValue::as_array)
        .is_some();
    for e in arr("allowed_edges") {
        let Some(f) = str_field(e, "from")
            .map(norm_repo)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(t) = str_field(e, "to").map(norm_repo).filter(|s| !s.is_empty()) else {
            continue;
        };
        if e.get("authorized").and_then(JsonValue::as_bool) == Some(false) {
            forbidden.insert((f, t));
        } else {
            edges.insert((f, t, roster_rel.to_string()));
        }
    }
    if !has_allowed_edges {
        for e in arr("edges") {
            let st = str_field(e, "admission_status").unwrap_or("");
            let fr = str_field(e, "from_repo")
                .or_else(|| str_field(e, "from"))
                .unwrap_or("");
            let tr = str_field(e, "to_repo")
                .or_else(|| str_field(e, "to"))
                .unwrap_or("");
            let blocked_status = st == "FORBIDDEN"
                || st.starts_with("PENDING")
                || st.starts_with("WAIVED")
                || st.starts_with("DEFERRED")
                || e.get("authorized").and_then(JsonValue::as_bool) == Some(false);
            if fr.is_empty()
                || tr.is_empty()
                || blocked_status
                || fr.contains('*')
                || tr.contains('*')
            {
                continue;
            }
            for f in fr.split(',').map(norm_repo).filter(|s| !s.is_empty()) {
                for t in tr.split(',').map(norm_repo).filter(|s| !s.is_empty()) {
                    edges.insert((f.clone(), t, roster_rel.to_string()));
                }
            }
        }
    }
}

fn classify_header(line: &str, deps: &mut BTreeSet<(String, bool)>) -> (u8, bool) {
    if line.starts_with("[[") {
        return (0, false);
    }
    let h = line[1..line.len() - 1].trim();
    for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let is_dev = sec == "dev-dependencies";
        if h == sec || (h.starts_with("target.") && h.ends_with(&format!(".{sec}"))) {
            return (1, is_dev);
        }
        let m = format!(".{sec}.");
        let sub = h.strip_prefix(&format!("{sec}.")).or_else(|| {
            h.starts_with("target.")
                .then(|| h.rfind(&m).map(|p| &h[p + m.len()..]))
                .flatten()
        });
        if let Some(rest) = sub {
            let k = rest.split('.').next().map(unquote).unwrap_or("");
            if !k.is_empty() {
                deps.insert((k.to_string(), is_dev));
            }
            return (2, is_dev);
        }
    }
    (0, false)
}

fn scan_unquoted(s: &str, mut f: impl FnMut(usize, u8) -> bool) {
    let (mut dbl, mut sgl, mut esc) = (false, false, false);
    for (i, &b) in s.as_bytes().iter().enumerate() {
        match (dbl, sgl, esc, b) {
            (true, _, true, _) => esc = false,
            (true, _, false, b'\\') => esc = true,
            (true, _, false, b'"') => dbl = false,
            (true, _, _, _) | (false, true, _, _) if !sgl || b != b'\'' => {}
            (false, true, _, b'\'') => sgl = false,
            (false, false, _, b'"') => dbl = true,
            (false, false, _, b'\'') => sgl = true,
            _ if f(i, b) => break,
            _ => {}
        }
    }
}

fn find_unquoted(s: &str, target: u8) -> Option<usize> {
    let mut hit = None;
    scan_unquoted(s, |i, b| {
        if b == target {
            hit = Some(i);
        }
        b == target
    });
    hit
}

fn brace_delta(s: &str) -> i32 {
    let mut d = 0;
    scan_unquoted(s, |_, b| {
        d += i32::from(b == b'{') - i32::from(b == b'}');
        false
    });
    d
}

fn inline_package(s: &str) -> Option<String> {
    let (bytes, mut cur) = (s.as_bytes(), 0);
    while let Some(off) = s[cur..].find("package") {
        let (st, end) = (cur + off, cur + off + 7);
        if st == 0 || matches!(bytes[st - 1], b'{' | b',' | b' ' | b'\t') {
            if let Some(rhs) = s[end..].trim_start().strip_prefix('=') {
                return first_quoted(rhs);
            }
        }
        cur = end;
    }
    None
}

fn first_quoted(s: &str) -> Option<String> {
    let t = s.trim_start();
    let q = *t.as_bytes().first().filter(|&&b| b == b'"' || b == b'\'')?;
    let v = t[1..1 + t[1..].find(char::from(q))?].trim();
    (!v.is_empty()).then(|| v.to_string())
}

fn unquote(raw: &str) -> &str {
    let t = raw.trim();
    for q in ['"', '\''] {
        if let Some(inner) = t.strip_prefix(q).and_then(|s| s.strip_suffix(q)) {
            return inner.trim();
        }
    }
    t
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
        .unwrap_or(t)
        .trim()
        .to_string()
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
    fn parse_cargo_deps_and_detect_cycles() {
        let toml = "[dependencies]\n# x = \"1\"\nbeta = { path = \"../b\" }\na = { package = \"gamma\", path = \"../g\" }\n[target.'cfg(unix)'.dependencies]\ndelta = \"0.1\"\n";
        assert_eq!(parse_cargo_deps(toml), vec!["a", "beta", "delta", "gamma"]);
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
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], vec!["alpha", "beta", "gamma", "alpha"]);
        assert_eq!(got[1], vec!["solo", "solo"]);
    }
}
