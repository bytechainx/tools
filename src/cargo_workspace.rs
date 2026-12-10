// [INPUT]: 依赖 `crate::cargo_toml::{check_dir_no_symlink, io_err, validate_rel_segments, RelPathKind}`、`crate::error::ToolError` 与 `std::fs`/`std::path`，接收工作区根路径与 `[workspace].members`/`exclude` 模式列表。
// [OUTPUT]: 导出 `pub(crate) fn expand_workspace_members`，执行工作区模式合法性校验、末段通配展开、排除规则过滤、符号链接拦截与 256 成员扇出上限防 DoS 保护。
// [POS]: `guds-validator` 的 `[workspace]` 成员与排除模式校验及安全展开模块，单向依赖 `crate::cargo_toml` 路径安全原语并直接被 `crate::deps_cargo` 消费。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! `[workspace]` 成员与排除模式校验及安全通配展开子模块（纯 std 零外部依赖）。

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::cargo_toml::{check_dir_no_symlink, io_err, validate_rel_segments, RelPathKind};
use crate::error::ToolError;

/// 单个工作区通配展开允许的最大成员目录数量（防通配符扇出 DoS）。
const MAX_WORKSPACE_MEMBERS: usize = 256;

fn fanout_err(repo: &str, repo_rel: &str) -> ToolError {
    ToolError::Parse {
        path: format!("{repo_rel}/Cargo.toml"),
        detail: format!(
            "仓库 {repo} 的 [workspace].members 通配展开数量超过安全上限 {MAX_WORKSPACE_MEMBERS}"
        ),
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
    patterns.iter().filter(|p| !p.is_empty()).any(|pat| {
        if pat.iter().any(|s| s.contains(['*', '?', '[', ']'])) {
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
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{expand_workspace_members, wildcard_match};
    use crate::error::ToolError;

    static WS_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn workspace_exclude_glob_exact_depth_and_wildcard_match() -> Result<(), String> {
        let seq = WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("guds-ws-{}-{seq}", std::process::id()));
        for sub in ["repo/crates/sub", "repo/crates/foo", "repo/top"] {
            fs::create_dir_all(root.join(sub)).map_err(|e| e.to_string())?;
        }
        let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let run = |ms: &[&str], ex: &[&str]| {
            expand_workspace_members(&root, "repo", "repo", &sv(ms), &sv(ex))
        };
        let kept = run(&["crates/sub", "*"], &["*"]).map_err(|e| e.to_string())?;
        let foo_hit = run(&["crates/foo*"], &[]).map_err(|e| e.to_string())?;
        let lit_ex = run(&["crates/sub"], &["crates"]).map_err(|e| e.to_string())?;
        let bad_ok = "crates/foo?,crates/[a],./crates/sub,crates/sub/,crates/*/sub"
            .split(',')
            .all(|p| {
                matches!(run(&[p], &[]), Err(ToolError::InvalidArg(_)))
                    && matches!(run(&["crates/sub"], &[p]), Err(ToolError::InvalidArg(_)))
            });
        let _ = fs::remove_dir_all(&root);
        if kept != vec!["repo/crates/sub"]
            || foo_hit != vec!["repo/crates/foo"]
            || !lit_ex.is_empty()
            || !bad_ok
            || !wildcard_match("crates-*", "crates-core")
            || wildcard_match("crates-*", "other")
        {
            return Err(format!(
                "成员展开或排除异常：{kept:?} / {foo_hit:?} / {lit_ex:?}"
            ));
        }
        Ok(())
    }
}
