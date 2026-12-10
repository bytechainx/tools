// [INPUT]: 接收 Cargo.toml UTF-8 原文与工作区路径，依赖 crate::error::ToolError 与 crate::toml_cursor（含 HeaderKind/TomlSchema）
// [OUTPUT]: 导出 CargoManifest（含 workspace_exclude）、CargoDep、RelPathKind、TVal（含迭代 Drop 与内联表封口标记）、parse_cargo_manifest、validate_rel_segments、resolve_cargo_rel_no_symlink 与带排除及扇出上限的 expand_workspace_members
// [POS]: guds-validator 的 TOML 依赖解析与工作区成员防越界/防软链/防通配符 DoS 展开子模块，仅由 crate::deps 消费
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! `Cargo.toml` 依赖清单解析与工作区成员安全展开模块（纯 std 零外部依赖）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path};

use crate::error::ToolError;
use crate::toml_cursor::{toml_parse_err, Cursor, HeaderKind, TomlSchema};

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
            let mut segs = norm.split('/').filter(|s| !s.is_empty()).peekable();
            segs.peek().is_some() && segs.all(|s| s == ".")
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

pub(crate) enum TVal {
    Str(String),
    Arr(Vec<TVal>),
    Tbl {
        map: BTreeMap<String, TVal>,
        inline_sealed: bool,
    },
    Other,
}

impl Drop for TVal {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        let drain = |val: &mut TVal, work: &mut Vec<TVal>| match val {
            Self::Arr(items) => work.append(items),
            Self::Tbl { map, .. } => work.extend(std::mem::take(map).into_values()),
            Self::Str(_) | Self::Other => {}
        };
        drain(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain(&mut node, &mut stack);
        }
    }
}

#[derive(Default)]
struct ParseState {
    pkg_name: Option<String>,
    workspace_members: Vec<String>,
    workspace_exclude: Vec<String>,
    recs: BTreeMap<(DepKind, &'static str, String, String), RawDep>,
}

impl ParseState {
    fn set_pkg_name(&mut self, val: &TVal) {
        if let TVal::Str(raw) = val {
            let t = raw.trim();
            if !t.is_empty() {
                self.pkg_name = Some(t.to_string());
            }
        }
    }

    fn record_dep_header(&mut self, section_path: &[String]) {
        if let Some((kind, tag, target_scope, rest)) = match_dep_path(section_path) {
            if let Some(alias) = rest
                .first()
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.recs
                    .entry((kind, tag, target_scope.to_string(), alias.to_string()))
                    .or_default();
            }
        }
    }

    fn apply_full_path(&mut self, base_path: Vec<String>, val: TVal) {
        let mut work = vec![(base_path, val)];
        while let Some((full_path, mut cur)) = work.pop() {
            let Some(head) = full_path.first().map(String::as_str) else {
                continue;
            };
            if !matches!(
                head,
                "package"
                    | "workspace"
                    | "target"
                    | "dependencies"
                    | "dev-dependencies"
                    | "build-dependencies"
            ) {
                continue;
            }
            if head == "package" && full_path.len() >= 2 {
                if full_path.len() == 2 && full_path[1] == "name" {
                    self.set_pkg_name(&cur);
                }
                continue;
            }
            if head == "workspace" && full_path.len() == 2 {
                if full_path[1] == "members" {
                    extend_str_array(&mut self.workspace_members, &mut cur);
                    continue;
                }
                if full_path[1] == "exclude" {
                    extend_str_array(&mut self.workspace_exclude, &mut cur);
                    continue;
                }
            }
            if let Some((kind, tag, target_scope, rest)) = match_dep_path(&full_path) {
                if let Some(alias) = rest
                    .first()
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let rec = self
                        .recs
                        .entry((kind, tag, target_scope.to_string(), alias.to_string()))
                        .or_default();
                    if rest.len() == 2 {
                        if let TVal::Str(ref s) = cur {
                            if rest[1] == "package" && !s.trim().is_empty() {
                                rec.pkg_override = Some(s.trim().to_string());
                            } else if rest[1] == "path" {
                                rec.path = Some(s.clone());
                            }
                        }
                    }
                }
            }
            if let TVal::Tbl { ref mut map, .. } = cur {
                for (k, v) in std::mem::take(map) {
                    let mut child = full_path.clone();
                    child.push(k);
                    work.push((child, v));
                }
            }
        }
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

fn extend_str_array(dst: &mut Vec<String>, val: &mut TVal) {
    if let TVal::Arr(items) = val {
        for mut item in std::mem::take(items) {
            if let TVal::Str(ref mut s) = item {
                dst.push(std::mem::take(s));
            }
        }
    }
}

fn match_dep_path(full_path: &[String]) -> Option<(DepKind, &'static str, &str, &[String])> {
    let (first, rest) = full_path.split_first()?;
    if let Some((kind, tag)) = dep_bucket_tag(first) {
        return Some((kind, tag, "", rest));
    }
    if first == "workspace" && rest.first().map(String::as_str) == Some("dependencies") {
        return Some((DepKind::Normal, "ws", "", &rest[1..]));
    }
    if first == "target" && rest.len() >= 2 {
        if let Some((kind, tag)) = dep_bucket_tag(&rest[1]) {
            return Some((kind, tag, rest[0].as_str(), &rest[2..]));
        }
    }
    None
}

pub(crate) fn parse_cargo_manifest(raw_src: &str) -> Result<CargoManifest, ToolError> {
    let src = raw_src.strip_prefix('\u{FEFF}').unwrap_or(raw_src);
    let mut c = Cursor {
        src,
        b: src.as_bytes(),
        p: 0,
    };
    let (mut section_path, mut in_array_table) = (Vec::<String>::new(), false);
    let (mut state, mut schema) = (ParseState::default(), TomlSchema::new());
    while c.p < c.b.len() {
        c.skip_ws();
        if c.p >= c.b.len() {
            break;
        }
        if c.peek() == Some(b'[') {
            let (keys, kind) = parse_header(&mut c)?;
            in_array_table = schema.open_table(&keys, kind)?;
            section_path = keys;
            if !in_array_table {
                state.record_dep_header(&section_path);
            }
            continue;
        }
        let keys = c.read_keys()?;
        c.skip_hws();
        if keys.is_empty() || !c.eat(b'=') {
            return Err(toml_parse_err("Cargo.toml 存在非法语句，缺少键名或 '='"));
        }
        schema.insert_key(&keys)?;
        c.skip_hws();
        let val = c.read_val()?;
        c.expect_line_end()?;
        if !in_array_table {
            let mut full_path = Vec::with_capacity(section_path.len() + keys.len());
            full_path.extend(section_path.iter().cloned());
            full_path.extend(keys);
            state.apply_full_path(full_path, val);
        }
    }
    Ok(state.into_manifest())
}

fn parse_header(c: &mut Cursor<'_>) -> Result<(Vec<String>, HeaderKind), ToolError> {
    let kind = if c.starts("[[") {
        HeaderKind::Array
    } else {
        HeaderKind::Table
    };
    let step = if kind == HeaderKind::Array { 2 } else { 1 };
    c.p = c.p.saturating_add(step).min(c.b.len());
    let keys = c.read_keys()?;
    c.skip_hws();
    let closed = if kind == HeaderKind::Array {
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
    Ok((keys, kind))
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

/// 校验 `[workspace].members` 与 `[workspace].exclude` 的相对路径模式（与 JS 语义对齐）。
/// 禁止空路径、控制字符、前导 `./`、尾 `/`、空段/`.`/`..`、`?`/`[`/`]`、`**` 及非末段 `*`（仅 `members` 允许跳过精确 `"."`）。
fn validate_workspace_pattern(
    repo: &str,
    raw: &str,
    allow_dot: bool,
) -> Result<Vec<String>, ToolError> {
    let t = raw.trim();
    if allow_dot && t == "." {
        return Ok(Vec::new());
    }
    if t.is_empty()
        || t.starts_with("./")
        || t.ends_with('/')
        || t.contains("**")
        || t.contains(['?', '[', ']'])
        || t.as_bytes().iter().any(u8::is_ascii_control)
        || t.split('/').any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(ToolError::InvalidArg(format!(
            "仓库 {repo} 的 [workspace] 路径非法或含不支持的通配元字符：{raw}"
        )));
    }
    let segs = validate_rel_segments(repo, t, RelPathKind::WorkspaceMember)?;
    if segs
        .split_last()
        .is_some_and(|(_, prefix)| prefix.iter().any(|s| s.contains('*')))
    {
        return Err(ToolError::InvalidArg(format!(
            "仓库 {repo} 的 [workspace] 路径仅允许末段包含 '*' 通配：{raw}"
        )));
    }
    Ok(segs)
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
        exclude_patterns.push(validate_workspace_pattern(repo, raw_ex, false)?);
    }
    let (mut counted, mut expanded) = (BTreeSet::new(), BTreeSet::new());
    for raw in members {
        let segs = validate_workspace_pattern(repo, raw, true)?;
        if segs.is_empty() {
            continue;
        }
        if !segs.last().is_some_and(|s| s.contains('*')) {
            let cand = format!("{repo_rel}/{}", segs.join("/"));
            if is_excluded_member(repo_rel, &cand, &exclude_patterns, true) {
                continue;
            }
            counted.insert(cand);
            if counted.len() > MAX_WORKSPACE_MEMBERS {
                return Err(fanout_err(repo, repo_rel));
            }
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
                counted.insert(dir.clone());
                if counted.len() > MAX_WORKSPACE_MEMBERS {
                    return Err(fanout_err(repo, repo_rel));
                }
                expanded.insert(dir);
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
    use std::collections::BTreeSet;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        expand_workspace_members, parse_cargo_manifest, validate_rel_segments, wildcard_match,
        RelPathKind,
    };
    use crate::error::ToolError;

    static CT_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn parses_root_target_workspace_dotted_keys_members_and_exclude() -> Result<(), String> {
        let root_toml = concat!(
            "dependencies.decimalx = { path = \"../../type/decimalx\" }\n",
            "dev-dependencies.temporal = \"0.1\"\n",
            "build-dependencies.kernel.path = \"../../type/kernel\"\n",
            "target.'cfg(all())'.dependencies.domainx = { path = \"../../type/domainx\" }\n",
            "workspace.dependencies.ws_alias = { package = \"redisx\", version = \"0.2\" }\n",
            "workspace.members = [\n  \"crates/sub-\\u0061\",\n  # 注释\n  'crates/*',\n]\n",
            "workspace.exclude = [\"crates/ignored\"]\n[package]\nname = \"demo\"\n",
        );
        let tbl_toml = concat!(
            "[dependencies.temporal]\npath = \"../temporal\"\n",
            "[dependencies]\nclickhousex = \"0.2\"\n",
            "[target.'cfg(unix)']\ndev-dependencies.kafkax = { path = \"../kafkax\" }\n",
            "build-dependencies.natsx = \"0.2\"\n",
            "[workspace]\nmembers = [\"extra/mod\"]\nexclude = [\"crates/bench-*\"]\n",
            "dependencies.postgresx = { path = \"../../infra/postgresx\" }\n",
            "[[bin]]\nname = \"a\"\n[[bin]]\nname = \"b\"\n",
        );
        let m1 = parse_cargo_manifest(root_toml).map_err(|e| e.to_string())?;
        let m2 = parse_cargo_manifest(tbl_toml).map_err(|e| e.to_string())?;
        if m1.pkg_name.as_deref() != Some("demo")
            || m1.workspace_members != vec!["crates/sub-a", "crates/*"]
            || m1.workspace_exclude != vec!["crates/ignored"]
            || m2.workspace_members != vec!["extra/mod"]
            || m2.workspace_exclude != vec!["crates/bench-*"]
        {
            return Err(String::from("基础包名或 workspace 列表解析不符"));
        }
        let pkgs: BTreeSet<&str> = m1
            .deps
            .iter()
            .chain(&m2.deps)
            .map(|d| d.pkg.as_str())
            .collect();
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
            || !wildcard_match("crates-*", "crates-core")
            || wildcard_match("crates-*", "other")
        {
            return Err(String::from("路径校验或通配匹配异常"));
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_toml_and_duplicate_table_keys_or_headers() -> Result<(), String> {
        let deep = format!("a = {}{}", "[".repeat(100), "]".repeat(100));
        let amp = format!("a = {}\"1\"{}", "{ k.k.k.k = ".repeat(20), " }".repeat(20));
        let cases = [
            ("100层嵌套数组", deep.as_str()),
            ("内联表点号深度放大", amp.as_str()),
            ("非法多字节转义", "[package]\nname = \"\\中abc\"\n"),
            ("未闭合多行基本串", "[package]\ndesc = \"\"\"\n未闭合\n"),
            ("未闭合多行字面量", "[package]\ndesc = '''\n未闭合\n"),
            ("未闭合单行串", "[package]\nname = \"abc\n"),
            (
                "同表重复覆盖",
                "[dependencies]\nx = { path = \"../a\" }\nx = \"1\"\n",
            ),
            ("同表点号重复", "[dependencies]\na.b = \"1\"\na.b = \"2\"\n"),
            ("标量点号冲突", "[dependencies]\na = \"1\"\na.b = \"2\"\n"),
            (
                "重复标准表头",
                "[dependencies]\nx = \"1\"\n[dependencies]\ny = \"2\"\n",
            ),
            (
                "内联表重复键",
                "[dependencies]\nx = { path = \"a\", path = \"b\" }\n",
            ),
            ("内联表不可变", "x = { a = { b = \"1\" }, a.c = \"2\" }\n"),
            ("多行基本串作键", "\"\"\"a\"\"\" = \"1\"\n"),
            ("多行字面量作键", "'''a''' = \"1\"\n"),
            ("标量粘连赋值", "foo = 1 bar = \"decimalx\"\n"),
            ("六连双引号", "desc = \"\"\"hello\"\"\"\"\"\"\n"),
            ("六连单引号", "desc = '''hello''''''\n"),
        ];
        for (label, src) in cases {
            if !matches!(parse_cargo_manifest(src), Err(ToolError::Parse { .. })) {
                return Err(format!("{label} 必须返回 Err(ToolError::Parse)"));
            }
        }
        let arr_iso = concat!(
            "[[dependencies]]\nname = \"a\"\n[dependencies.decimalx]\npath = \"../decimalx\"\n",
            "[[target]]\nname = \"t\"\n[target.x.dependencies]\nkernel = \"0.1\"\n",
        );
        if !parse_cargo_manifest(arr_iso)
            .map_err(|e| e.to_string())?
            .deps
            .is_empty()
        {
            return Err(String::from("表数组子表不应误提为依赖"));
        }
        let sub3 = parse_cargo_manifest("[dependencies.decimalx.extra]\npath = \"../bad\"\n")
            .map_err(|e| e.to_string())?;
        if sub3.deps.len() != 1 || sub3.deps[0].pkg != "decimalx" || sub3.deps[0].path.is_some() {
            return Err(String::from("3段依赖子表须提取包名且不覆盖 path"));
        }
        let dot_m = parse_cargo_manifest(
            "[dependencies]\na = { path = \"././.\" }\nb = { path = \".//.\" }\n",
        )
        .map_err(|e| e.to_string())?;
        if !dot_m.deps.iter().all(super::CargoDep::is_dot_path) {
            return Err(String::from("is_dot_path 须识别 ././. 与 .//."));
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
        let bad_ok = [
            "crates/foo?",
            "crates/[a]",
            "./crates/sub",
            "crates/sub/",
            "crates/*/sub",
        ]
        .iter()
        .all(|&p| {
            matches!(run(&[p], &[]), Err(ToolError::InvalidArg(_)))
                && matches!(run(&["crates/sub"], &[p]), Err(ToolError::InvalidArg(_)))
        });
        let _ = fs::remove_dir_all(&root);
        if kept != vec!["repo/crates/sub"]
            || foo_hit != vec!["repo/crates/foo"]
            || !lit_ex.is_empty()
            || !bad_ok
        {
            return Err(format!(
                "成员展开或排除异常：{kept:?} / {foo_hit:?} / {lit_ex:?}"
            ));
        }
        Ok(())
    }
}
