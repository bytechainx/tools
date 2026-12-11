// [INPUT]: 依赖 `crate::cargo_toml`、`crate::cargo_workspace::expand_workspace_members`、`crate::error::ToolError`、`crate::json::JsonValue` 与 `crate::read_contained_utf8_no_symlink`，解析 `crates.lock.json` 仓库条目与子仓根/工作区成员 `Cargo.toml`。
// [OUTPUT]: 导出 `EdgeRoster`、`LockEntries`、`parse_lock_repos`、`scan_local_cargo_edges`、`str_field`、`norm_field` 与 `norm_repo`，提供受管仓锁条目校验、仓库名归一化、跨仓包名冲突拦截与本地 `Cargo.toml` 依赖边提取能力。
// [POS]: `guds-validator` 的锁文件仓库解析、名册数据模型与本地 Cargo 清单扫描子模块，单向依赖 `crate::cargo_toml` 与 `crate::cargo_workspace`，仅由 `crate::deps` 消费。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! `crates.lock.json` 仓库条目解析与本地 `Cargo.toml` 依赖边扫描子模块。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::cargo_toml::{
    parse_cargo_manifest, resolve_cargo_rel_no_symlink, validate_rel_segments, CargoManifest,
    RelPathKind,
};
use crate::cargo_workspace::expand_workspace_members;
use crate::error::ToolError;
use crate::json::JsonValue;

#[derive(Default)]
pub(crate) struct EdgeRoster {
    pub(crate) is_type_unification: bool,
    pub(crate) type_crates: BTreeSet<String>,
    pub(crate) forbidden: BTreeMap<(String, String), String>,
    pub(crate) explicit_unauth: BTreeSet<(String, String)>,
    pub(crate) strict_allowed: Option<BTreeSet<(String, String)>>,
    pub(crate) type_allowed: BTreeSet<(String, String)>,
    pub(crate) roster_edges: Vec<(String, String, String)>,
}

pub(crate) fn str_field<'a>(v: &'a JsonValue, k: &str) -> Option<&'a str> {
    v.get(k)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) fn norm_field(v: &JsonValue, k: &str) -> Option<String> {
    str_field(v, k).map(norm_repo).filter(|s| !s.is_empty())
}

pub(crate) fn norm_repo(raw: &str) -> String {
    let t = raw.trim();
    let s = t
        .strip_prefix("bytechainx/")
        .or_else(|| t.strip_prefix("xhyperium/"));
    s.unwrap_or(t).trim().to_string()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ManifestOrigin {
    Root,
    Member,
}

pub(crate) type LockEntries = (BTreeSet<String>, Vec<(String, String)>);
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

pub(crate) fn parse_lock_repos(
    lock_doc: &JsonValue,
    lock_path: &Path,
) -> Result<LockEntries, ToolError> {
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

pub(crate) fn scan_local_cargo_edges(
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

fn norm_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('_', "-")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{norm_field, parse_lock_repos, scan_local_cargo_edges, EdgeRoster};
    use crate::error::ToolError;
    use crate::json::parse_json;

    static SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn parse_lock_and_scan_local_cargo_edges_with_member_exclude_and_clash() -> Result<(), String> {
        let lock_doc = parse_json(
            r#"{"repos":[{"name":"bytechainx/ch","path":"infra/ch"},{"name":"xhyperium/dec","path":"type/dec"}]}"#,
        )?;
        let (nodes, entries) = parse_lock_repos(&lock_doc, Path::new("crates.lock.json"))
            .map_err(|e| e.to_string())?;
        if !nodes.contains("ch")
            || !nodes.contains("dec")
            || norm_field(&lock_doc, "missing").is_some()
        {
            return Err(format!("lock 节点归一化异常：{nodes:?}"));
        }
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("guds-deps-cargo-{}-{seq}", std::process::id()));
        let wf = |rp: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rp);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&p, body).map_err(|e| e.to_string())
        };
        for (rp, body) in [
            (
                "type/dec/Cargo.toml",
                "[workspace]\nmembers=[\"crates/*\"]\nexclude=[\"crates/excl\"]\n",
            ),
            (
                "type/dec/crates/wire/Cargo.toml",
                "[package]\nname=\"dec-wire\"\n",
            ),
            (
                "type/dec/crates/excl/Cargo.toml",
                "[package]\nname=\"dec-bad\"\n[dependencies]\nch=\"0.1\"\n",
            ),
            (
                "infra/ch/Cargo.toml",
                "[package]\nname=\"ch\"\n[dependencies]\ndec-wire=\"0.1\"\n",
            ),
        ] {
            wf(rp, body)?;
        }
        let roster = EdgeRoster::default();
        let mut edges = BTreeMap::new();
        let scanned = scan_local_cargo_edges(&dir, &entries, &roster, &mut edges)
            .map_err(|e| e.to_string())?;
        let has_edge = edges.contains_key(&(String::from("ch"), String::from("dec")));
        let has_excl_edge = edges.contains_key(&(String::from("dec"), String::from("ch")));
        if scanned != 3 || !has_edge || has_excl_edge {
            let _ = fs::remove_dir_all(&dir);
            return Err(format!(
                "本地 Cargo 扫描边异常：scanned={scanned}, edges={edges:?}"
            ));
        }
        wf("infra/ch/Cargo.toml", "[package]\nname=\"dec_wire\"\n")?;
        let mut clash_edges = BTreeMap::new();
        let clash = scan_local_cargo_edges(&dir, &entries, &roster, &mut clash_edges);
        let _ = fs::remove_dir_all(&dir);
        if !matches!(clash, Err(ToolError::Parse { ref detail, .. }) if detail.contains("跨仓包名冲突"))
        {
            return Err(format!("跨仓同名包必须返回 Parse 冲突错误：{clash:?}"));
        }
        Ok(())
    }
}
