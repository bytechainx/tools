// [INPUT]: 接收 Cargo.toml UTF-8 原文与工作区路径，依赖 crate::error::ToolError 与 crate::toml_cursor
// [OUTPUT]: 导出 CargoManifest（含 workspace_exclude）、CargoDep、RelPathKind、parse_cargo_manifest、validate_rel_segments、resolve_cargo_rel_no_symlink 与带排除及扇出上限的 expand_workspace_members
// [POS]: guds-validator 的 TOML 依赖解析与工作区成员防越界/防软链/防通配符 DoS 展开子模块，仅由 crate::deps 消费
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! `Cargo.toml` 依赖清单解析与工作区成员安全展开模块（纯 std 零外部依赖）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path};

use crate::error::ToolError;
use crate::toml_cursor::{toml_parse_err, Cursor};

/// 单个工作区通配展开允许的最大成员目录数量（防通配符扇出 DoS）。
const MAX_WORKSPACE_MEMBERS: usize = 256;

pub(crate) struct CargoManifest {
    pub(crate) pkg_name: Option<String>,
    pub(crate) workspace_members: Vec<String>,
    pub(crate) workspace_exclude: Vec<String>,
    pub(crate) deps: Vec<CargoDep>,
}

pub(crate) struct CargoDep {
    pub(crate) pkg: String,
    pub(crate) path: Option<String>,
    pub(crate) is_dev: bool,
}

impl CargoDep {
    pub(crate) fn is_dot_path(&self) -> bool {
        self.path.as_deref().is_some_and(|raw| {
            let norm = raw.trim().replace('\\', "/");
            let stripped = norm.trim_end_matches('/');
            stripped == "." || stripped == "./."
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelPathKind {
    LockRepo,
    WorkspaceMember,
}

#[derive(Default)]
struct RawDep {
    pkg_override: Option<String>,
    path: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DepKind {
    Normal,
    Dev,
}

#[derive(Clone, Copy)]
enum Sec {
    Root,
    Other,
    Pkg,
    Workspace,
    TargetRoot,
    Target,
    Deps(DepKind),
    Sub(DepKind),
}

pub(crate) enum TVal {
    Str(String),
    Arr(Vec<TVal>),
    Tbl(BTreeMap<String, TVal>),
    Other,
}

#[derive(Default)]
struct ParseState {
    pkg_name: Option<String>,
    workspace_members: Vec<String>,
    workspace_exclude: Vec<String>,
    recs: BTreeMap<(DepKind, usize, String, String), RawDep>,
}

impl ParseState {
    fn set_pkg_name(&mut self, val: &TVal) {
        if let TVal::Str(raw) = val {
            if !raw.trim().is_empty() {
                self.pkg_name = Some(raw.trim().to_string());
            }
        }
    }

    fn apply_dep_entry(
        &mut self,
        kind: DepKind,
        seq: usize,
        scope: &str,
        keys: &[String],
        val: TVal,
    ) {
        visit_tbl_or_key(keys, val, |alias, rest, v| {
            let t = alias.trim();
            if !t.is_empty() {
                let k = (kind, seq, scope.to_string(), t.to_string());
                apply_dep_val(self.recs.entry(k).or_default(), rest, v);
            }
        });
    }

    fn apply_workspace_kv(&mut self, seq: usize, keys: &[String], val: TVal) {
        visit_tbl_or_key(keys, val, |k, rest, v| match k {
            "members" if rest.is_empty() => extend_str_array(&mut self.workspace_members, v),
            "exclude" if rest.is_empty() => extend_str_array(&mut self.workspace_exclude, v),
            "dependencies" => self.apply_dep_entry(DepKind::Normal, seq, "ws", rest, v),
            _ => {}
        });
    }

    fn apply_target_kv(&mut self, seq: usize, cfg: &str, keys: &[String], val: TVal) {
        visit_tbl_or_key(keys, val, |k, rest, v| {
            if let Some((kind, tag)) = dep_bucket_tag(k) {
                self.apply_dep_entry(kind, seq, &format!("t:{cfg}:{tag}"), rest, v);
            }
        });
    }

    fn apply_target_root_kv(&mut self, seq: usize, keys: &[String], val: TVal) {
        visit_tbl_or_key(keys, val, |cfg, rest, v| {
            self.apply_target_kv(seq, cfg, rest, v);
        });
    }

    fn apply_root_kv(&mut self, seq: usize, keys: &[String], val: TVal) {
        visit_tbl_or_key(keys, val, |head, rest, v| match head {
            "package" => visit_tbl_or_key(rest, v, |k, r, pv| {
                if k == "name" && r.is_empty() {
                    self.set_pkg_name(&pv);
                }
            }),
            "workspace" => self.apply_workspace_kv(seq, rest, v),
            "target" => self.apply_target_root_kv(seq, rest, v),
            other => {
                if let Some((kind, tag)) = dep_bucket_tag(other) {
                    self.apply_dep_entry(kind, seq, tag, rest, v);
                }
            }
        });
    }

    fn into_manifest(self) -> CargoManifest {
        let deps = self
            .recs
            .into_iter()
            .filter_map(|((kind, _, _, alias), rec)| {
                let real = rec
                    .pkg_override
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(alias.as_str())
                    .to_string();
                (!real.is_empty()).then_some(CargoDep {
                    pkg: real,
                    path: rec.path,
                    is_dev: kind == DepKind::Dev,
                })
            })
            .collect();
        CargoManifest {
            pkg_name: self.pkg_name,
            workspace_members: self.workspace_members,
            workspace_exclude: self.workspace_exclude,
            deps,
        }
    }
}

fn extend_str_array(dst: &mut Vec<String>, val: TVal) {
    if let TVal::Arr(items) = val {
        for item in items {
            if let TVal::Str(s) = item {
                dst.push(s);
            }
        }
    }
}

fn visit_tbl_or_key(keys: &[String], val: TVal, mut f: impl FnMut(&str, &[String], TVal)) {
    match (keys.split_first(), val) {
        (Some((head, rest)), v) => f(head, rest, v),
        (None, TVal::Tbl(tbl)) => {
            for (k, v) in tbl {
                f(&k, &[], v);
            }
        }
        (None, _) => {}
    }
}

pub(crate) fn parse_cargo_manifest(raw_src: &str) -> Result<CargoManifest, ToolError> {
    let src = raw_src.strip_prefix('\u{FEFF}').unwrap_or(raw_src);
    let mut c = Cursor {
        src,
        b: src.as_bytes(),
        p: 0,
    };
    let (mut sec, mut sub_dep, mut seq) = (Sec::Root, None, 0usize);
    let mut state = ParseState::default();
    while c.p < c.b.len() {
        c.skip_ws();
        if c.p >= c.b.len() {
            break;
        }
        if c.peek() == Some(b'[') {
            seq += 1;
            (sec, sub_dep) = parse_header(&mut c)?;
            if let (Sec::Sub(kind), Some(alias)) = (
                sec,
                sub_dep.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            ) {
                state
                    .recs
                    .entry((kind, seq, String::new(), alias.to_string()))
                    .or_default();
            }
            continue;
        }
        let keys = c.read_keys()?;
        c.skip_hws();
        if keys.is_empty() || !c.eat(b'=') {
            return Err(toml_parse_err("Cargo.toml 存在非法语句，缺少键名或 '='"));
        }
        c.skip_hws();
        let val = c.read_val()?;
        c.expect_line_end()?;
        match sec {
            Sec::Root => state.apply_root_kv(seq, &keys, val),
            Sec::Pkg if keys.len() == 1 && keys[0] == "name" => state.set_pkg_name(&val),
            Sec::Workspace => state.apply_workspace_kv(seq, &keys, val),
            Sec::TargetRoot => state.apply_target_root_kv(seq, &keys, val),
            Sec::Target => state.apply_target_kv(seq, "", &keys, val),
            Sec::Deps(kind) => state.apply_dep_entry(kind, seq, "", &keys, val),
            Sec::Sub(kind) => {
                if let Some(alias) = sub_dep.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let k = (kind, seq, String::new(), alias.to_string());
                    apply_dep_val(state.recs.entry(k).or_default(), &keys, val);
                }
            }
            Sec::Pkg | Sec::Other => {}
        }
    }
    Ok(state.into_manifest())
}

fn apply_dep_val(rec: &mut RawDep, sub: &[String], val: TVal) {
    match (sub, val) {
        ([], TVal::Tbl(tbl)) => {
            if let Some(TVal::Str(pkg)) = tbl.get("package") {
                rec.pkg_override = Some(pkg.clone());
            }
            if let Some(TVal::Str(path)) = tbl.get("path") {
                rec.path = Some(path.clone());
            }
        }
        ([k], TVal::Str(s)) if k == "package" => rec.pkg_override = Some(s),
        ([k], TVal::Str(s)) if k == "path" => rec.path = Some(s),
        _ => {}
    }
}

pub(crate) fn insert_dotted(
    mut map: &mut BTreeMap<String, TVal>,
    keys: &[String],
    val: TVal,
) -> Result<(), ToolError> {
    let Some((last, prefix)) = keys.split_last() else {
        return Ok(());
    };
    for seg in prefix {
        let entry = map
            .entry(seg.clone())
            .or_insert_with(|| TVal::Tbl(BTreeMap::new()));
        let TVal::Tbl(next) = entry else {
            return Err(toml_parse_err(format!(
                "Cargo.toml 存在重复键或标量与子表冲突：{}",
                keys.join(".")
            )));
        };
        map = next;
    }
    if map.contains_key(last) {
        return Err(toml_parse_err(format!(
            "Cargo.toml 存在重复键：{}",
            keys.join(".")
        )));
    }
    map.insert(last.clone(), val);
    Ok(())
}

fn parse_header(c: &mut Cursor<'_>) -> Result<(Sec, Option<String>), ToolError> {
    let arr = c.starts("[[");
    c.p = c.p.saturating_add(if arr { 2 } else { 1 }).min(c.b.len());
    let keys = c.read_keys()?;
    c.skip_hws();
    let closed = if arr {
        c.eat(b']') && c.eat(b']')
    } else {
        c.eat(b']')
    };
    if !closed {
        return Err(toml_parse_err("Cargo.toml 表头未闭合，缺少 ']'"));
    }
    c.expect_line_end()?;
    if keys.is_empty() {
        return Err(toml_parse_err("Cargo.toml 表头不能为空"));
    }
    if arr {
        return Ok((Sec::Other, None));
    }
    Ok(classify_header(&keys))
}

fn classify_header(keys: &[String]) -> (Sec, Option<String>) {
    if keys.len() == 1 {
        return match keys[0].as_str() {
            "package" => (Sec::Pkg, None),
            "workspace" => (Sec::Workspace, None),
            "target" => (Sec::TargetRoot, None),
            other => dep_bucket(other).map_or((Sec::Other, None), |kind| (Sec::Deps(kind), None)),
        };
    }
    if keys[0] == "workspace" && keys[1] == "dependencies" {
        return match keys.len() {
            2 => (Sec::Deps(DepKind::Normal), None),
            3 => (Sec::Sub(DepKind::Normal), Some(keys[2].clone())),
            _ => (Sec::Other, None),
        };
    }
    if keys[0] == "target" {
        if keys.len() == 2 {
            return (Sec::Target, None);
        }
        return match dep_bucket(&keys[2]) {
            Some(kind) if keys.len() == 3 => (Sec::Deps(kind), None),
            Some(kind) if keys.len() == 4 => (Sec::Sub(kind), Some(keys[3].clone())),
            _ => (Sec::Other, None),
        };
    }
    match dep_bucket(&keys[0]) {
        Some(kind) if keys.len() == 2 => (Sec::Sub(kind), Some(keys[1].clone())),
        _ => (Sec::Other, None),
    }
}

fn dep_bucket(name: &str) -> Option<DepKind> {
    dep_bucket_tag(name).map(|(kind, _)| kind)
}

fn dep_bucket_tag(name: &str) -> Option<(DepKind, &'static str)> {
    match name {
        "dependencies" => Some((DepKind::Normal, "dep")),
        "build-dependencies" => Some((DepKind::Normal, "build")),
        "dev-dependencies" => Some((DepKind::Dev, "dev")),
        _ => None,
    }
}

pub(crate) fn validate_rel_segments(
    repo: &str,
    raw: &str,
    kind: RelPathKind,
) -> Result<Vec<String>, ToolError> {
    let t = raw.trim();
    if t.is_empty() {
        return match kind {
            RelPathKind::LockRepo => Ok(Vec::new()),
            RelPathKind::WorkspaceMember => Err(ToolError::InvalidArg(format!(
                "仓库 {repo} 的 [workspace] 路径列表包含空路径"
            ))),
        };
    }
    let b = t.as_bytes();
    let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    let bad_bs = kind == RelPathKind::WorkspaceMember && t.contains('\\');
    if t.contains('\0') || t.starts_with('/') || t.starts_with('\\') || drive || bad_bs {
        return Err(ToolError::InvalidArg(format!(
            "仓库 {repo} 的相对路径非法或为绝对路径：{raw}"
        )));
    }
    let posix = if kind == RelPathKind::LockRepo {
        t.replace('\\', "/")
    } else {
        t.to_string()
    };
    let bad_comp = Path::new(&posix).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    });
    if bad_comp {
        return Err(ToolError::InvalidArg(format!(
            "仓库 {repo} 的相对路径越界：{raw}"
        )));
    }
    let mut segs = Vec::new();
    for seg in posix.split('/') {
        if seg == ".." || (kind == RelPathKind::WorkspaceMember && seg == "**") {
            return Err(ToolError::InvalidArg(format!(
                "仓库 {repo} 的路径禁止包含 '{seg}'：{raw}"
            )));
        }
        if !seg.is_empty() && seg != "." {
            segs.push(seg.to_string());
        }
    }
    Ok(segs)
}

fn io_err(path: &Path, detail: impl Into<String>) -> ToolError {
    ToolError::Io {
        path: path.display().to_string(),
        detail: detail.into(),
    }
}

fn fanout_err(repo: &str, repo_rel: &str) -> ToolError {
    ToolError::Parse {
        path: format!("{repo_rel}/Cargo.toml"),
        detail: format!(
            "仓库 {repo} 的 [workspace].members 通配展开数量超过安全上限 {MAX_WORKSPACE_MEMBERS}"
        ),
    }
}

fn check_dir_no_symlink(path: &Path, symlink_msg: &str) -> Result<bool, ToolError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(io_err(path, symlink_msg)),
        Ok(m) => Ok(m.file_type().is_dir()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(path, e.to_string())),
    }
}

pub(crate) fn resolve_cargo_rel_no_symlink(
    root: &Path,
    rel_path: &str,
) -> Result<Option<String>, ToolError> {
    let mut cur = root.to_path_buf();
    let mut clean = Vec::new();
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        clean.push(seg);
        cur.push(seg);
        if !check_dir_no_symlink(&cur, "安全策略拒绝穿越符号链接子仓目录")? {
            return Ok(None);
        }
    }
    cur.push("Cargo.toml");
    match fs::symlink_metadata(&cur) {
        Ok(m) if m.file_type().is_symlink() => {
            Err(io_err(&cur, "安全策略拒绝读取符号链接 Cargo.toml"))
        }
        Ok(_) => {
            clean.push("Cargo.toml");
            Ok(Some(clean.join("/")))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(&cur, e.to_string())),
    }
}

pub(crate) fn expand_workspace_members(
    root: &Path,
    repo: &str,
    repo_rel: &str,
    members: &[String],
    exclude: &[String],
) -> Result<Vec<String>, ToolError> {
    let mut exclude_patterns = Vec::new();
    for raw_ex in exclude {
        let segs = validate_rel_segments(repo, raw_ex, RelPathKind::WorkspaceMember)?;
        if !segs.is_empty() {
            exclude_patterns.push(segs);
        }
    }
    let mut expanded = BTreeSet::new();
    for raw in members {
        let segs = validate_rel_segments(repo, raw, RelPathKind::WorkspaceMember)?;
        if segs.iter().any(|s| s.contains(['?', '[', ']'])) {
            return Err(ToolError::InvalidArg(format!(
                "仓库 {repo} 的 [workspace].members 包含不支持的通配元字符：{raw}"
            )));
        }
        if segs.is_empty() {
            continue;
        }
        let last_idx = segs.len().saturating_sub(1);
        let mut current = vec![repo_rel.to_string()];
        for (idx, seg) in segs.iter().enumerate() {
            current = step_member_segment(
                root,
                (repo, repo_rel),
                &current,
                seg,
                &exclude_patterns,
                idx == last_idx,
            )?;
            if current.is_empty() {
                break;
            }
        }
        for dir in current {
            if dir != repo_rel && !is_excluded_member(repo_rel, &dir, &exclude_patterns, true) {
                expanded.insert(dir);
                if expanded.len() > MAX_WORKSPACE_MEMBERS {
                    return Err(fanout_err(repo, repo_rel));
                }
            }
        }
    }
    Ok(expanded.into_iter().collect())
}

fn has_glob_meta(pat: &[String]) -> bool {
    pat.iter().any(|s| s.contains(['*', '?', '[', ']']))
}

fn is_excluded_member(
    repo_rel: &str,
    cand_rel: &str,
    patterns: &[Vec<String>],
    include_glob: bool,
) -> bool {
    let sub = cand_rel
        .strip_prefix(repo_rel)
        .and_then(|s| s.strip_prefix('/'))
        .unwrap_or(cand_rel);
    let segs: Vec<&str> = sub.split('/').filter(|s| !s.is_empty()).collect();
    patterns.iter().any(|pat| {
        if pat.is_empty() {
            return false;
        }
        if has_glob_meta(pat) {
            include_glob
                && segs.len() == pat.len()
                && pat.iter().zip(&segs).all(|(p, s)| wildcard_match(p, s))
        } else {
            segs.len() >= pat.len() && pat.iter().zip(&segs).all(|(p, s)| p == s)
        }
    })
}

fn step_member_segment(
    root: &Path,
    (repo, repo_rel): (&str, &str),
    dirs: &[String],
    seg: &str,
    exclude_patterns: &[Vec<String>],
    is_final: bool,
) -> Result<Vec<String>, ToolError> {
    let is_glob = seg.contains('*');
    let mut next = BTreeSet::new();
    let mut push_cand = |cand: String, path: &Path| -> Result<(), ToolError> {
        if is_excluded_member(repo_rel, &cand, exclude_patterns, is_final) {
            return Ok(());
        }
        if check_dir_no_symlink(path, "安全策略拒绝穿越符号链接 workspace 成员目录")?
        {
            next.insert(cand);
            if next.len() > MAX_WORKSPACE_MEMBERS {
                return Err(fanout_err(repo, repo_rel));
            }
        }
        Ok(())
    };
    for dir_rel in dirs {
        if !is_glob {
            let cand = format!("{dir_rel}/{seg}");
            let path = root.join(&cand);
            push_cand(cand, &path)?;
            continue;
        }
        let dir_path = root.join(dir_rel);
        let rd = match fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err(&dir_path, e.to_string())),
        };
        for entry_res in rd {
            let entry = entry_res.map_err(|e| io_err(&dir_path, e.to_string()))?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else { continue };
            if wildcard_match(seg, name) {
                push_cand(format!("{dir_rel}/{name}"), &entry.path())?;
            }
        }
    }
    Ok(next.into_iter().collect())
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star_pi, mut star_ti) = (0usize, 0usize, None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        expand_workspace_members, insert_dotted, parse_cargo_manifest, validate_rel_segments,
        wildcard_match, RelPathKind, TVal,
    };
    use crate::error::ToolError;

    static CT_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn parses_root_target_workspace_dotted_keys_members_and_exclude() -> Result<(), String> {
        let toml = concat!(
            "dependencies.decimalx = { path = \"../../type/decimalx\" }\n",
            "dev-dependencies.temporal = \"0.1\"\n",
            "build-dependencies.kernel.path = \"../../type/kernel\"\n",
            "target.'cfg(all())'.dependencies.domainx = { path = \"../../type/domainx\" }\n",
            "workspace.dependencies.ws_alias = { package = \"redisx\", version = \"0.2\" }\n",
            "workspace.members = [\n  \"crates/sub-\\u0061\",\n  # 注释\n  'crates/*',\n]\n",
            "workspace.exclude = [\"crates/ignored\"]\n",
            "[package]\nname = \"demo\"\n",
            "[target.'cfg(unix)']\ndependencies.clickhousex = \"0.2\"\n",
            "dev-dependencies.kafkax = { path = \"../kafkax\" }\nbuild-dependencies.natsx = \"0.2\"\n",
            "[workspace]\nmembers = [\"extra/mod\"]\nexclude = [\"crates/bench-*\"]\n",
            "dependencies.postgresx = { path = \"../../infra/postgresx\" }\n",
        );
        let m = parse_cargo_manifest(toml).map_err(|e| e.to_string())?;
        if m.pkg_name.as_deref() != Some("demo") {
            return Err(format!("应解析 [package].name，实际={:?}", m.pkg_name));
        }
        if m.workspace_members != vec!["crates/sub-a", "crates/*", "extra/mod"] {
            return Err(format!("members 不符：{:?}", m.workspace_members));
        }
        if m.workspace_exclude != vec!["crates/ignored", "crates/bench-*"] {
            return Err(format!("exclude 不符：{:?}", m.workspace_exclude));
        }
        let pkgs: BTreeSet<&str> = m.deps.iter().map(|d| d.pkg.as_str()).collect();
        let expected = [
            "decimalx",
            "temporal",
            "kernel",
            "domainx",
            "redisx",
            "clickhousex",
            "kafkax",
            "natsx",
            "postgresx",
        ];
        if let Some(miss) = expected.iter().find(|&&e| !pkgs.contains(e)) {
            return Err(format!("应提取依赖 {miss}，实际={pkgs:?}"));
        }
        if validate_rel_segments("a", "../escape", RelPathKind::WorkspaceMember).is_ok()
            || validate_rel_segments("a", "/etc", RelPathKind::WorkspaceMember).is_ok()
        {
            return Err(String::from("应拒绝 '..' 与绝对路径"));
        }
        if !wildcard_match("crates-*", "crates-core") || wildcard_match("crates-*", "other") {
            return Err(String::from("通配匹配应生效"));
        }
        Ok(())
    }

    #[test]
    fn rejects_deep_nesting_bad_utf8_escape_and_unclosed_multiline() -> Result<(), String> {
        let deep = format!("a = {}{}", "[".repeat(100), "]".repeat(100));
        let cases = [
            ("100层嵌套数组", deep.as_str()),
            ("非法多字节UTF-8转义", "[package]\nname = \"\\中abc\"\n"),
            ("未闭合多行基本串", "[package]\ndesc = \"\"\"\n未闭合内容\n"),
            ("未闭合多行字面量串", "[package]\ndesc = '''\n未闭合内容\n"),
            ("未闭合单行串", "[package]\nname = \"abc\n"),
        ];
        for (label, src) in cases {
            if !matches!(parse_cargo_manifest(src), Err(ToolError::Parse { .. })) {
                return Err(format!("{label} 必须返回 Err(ToolError::Parse)"));
            }
        }
        Ok(())
    }

    #[test]
    fn workspace_exclude_glob_exact_depth_and_dotted_dup_keys() -> Result<(), String> {
        let seq = CT_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("guds-ct-{}-{seq}", std::process::id()));
        for sub in ["repo/crates/sub", "repo/crates/foo", "repo/top"] {
            fs::create_dir_all(root.join(sub)).map_err(|e| e.to_string())?;
        }
        let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let run = |ms: &[&str], ex: &[&str]| {
            expand_workspace_members(&root, "repo", "repo", &sv(ms), &sv(ex))
        };
        let (kept, foo_hit, lit_ex) = (
            run(&["crates/sub", "*"], &["*"]).map_err(|e| e.to_string())?,
            run(&["crates/foo*"], &[]).map_err(|e| e.to_string())?,
            run(&["crates/sub"], &["crates"]).map_err(|e| e.to_string())?,
        );
        let (bad_q, bad_br) = (run(&["crates/foo?"], &[]), run(&["crates/[a]"], &[]));
        let _ = fs::remove_dir_all(&root);
        if kept != vec!["repo/crates/sub"]
            || foo_hit != vec!["repo/crates/foo"]
            || !lit_ex.is_empty()
            || !matches!(bad_q, Err(ToolError::InvalidArg(_)))
            || !matches!(bad_br, Err(ToolError::InvalidArg(_)))
        {
            return Err(format!(
                "成员展开或排除异常：{kept:?} / {foo_hit:?} / {lit_ex:?}"
            ));
        }
        let mut tbl = BTreeMap::new();
        let put = |m: &mut BTreeMap<String, TVal>, ks: &[&str], v: &str| {
            insert_dotted(m, &sv(ks), TVal::Str(v.into()))
        };
        put(&mut tbl, &["foo", "path"], "../a").map_err(|e| e.to_string())?;
        put(&mut tbl, &["foo", "version"], "0.1").map_err(|e| e.to_string())?;
        for dup in [
            put(&mut tbl, &["foo", "path"], "../b"),
            put(&mut tbl, &["foo"], "1"),
            put(&mut tbl, &["foo", "path", "x"], "1"),
        ] {
            if !matches!(dup, Err(ToolError::Parse { .. })) {
                return Err(String::from("insert_dotted 必须拒绝重复键与标量/子表冲突"));
            }
        }
        Ok(())
    }
}
