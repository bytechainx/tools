// [INPUT]: 依赖 `std::collections::BTreeMap`、`crate::error::Finding` 与 `crate::json::JsonValue`，接收类型所有权注册表、`crates.lock.json` 与任意 JSON 文档节点。
// [OUTPUT]: 导出 `scan_ac17_hygiene`、`pick_field`、`read_strict_trimmed`、`extract_lock_repo_paths`、`normalize_repo_name` 与 `normalize_rel_path`，提供 AC-17 卫生扫描与仓库/路径/字段严格归一化规则。
// [POS]: `guds-validator` 的类型所有权规则与 AC-17 卫生扫描子模块，仅单向依赖 `crate::error` 与 `crate::json`，供 `crate::ownership` 消费并通过其重导出给 `crate::release`。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! 类型所有权字段归一化、锁仓库提取与共享 AC-17 卫生扫描规则。

use std::collections::BTreeMap;

use crate::error::Finding;
use crate::json::JsonValue;

/// 递归执行 AC-17 卫生检查：拦截 GitHub Issue/PR 编号或链接引用及 `.local` 忽略路径外链。
pub(crate) fn scan_ac17_hygiene(doc: &JsonValue, file: &str, findings: &mut Vec<Finding>) {
    scan_ac17_hygiene_at(doc, file, "$", findings);
}

fn scan_ac17_hygiene_at(val: &JsonValue, file_rel: &str, path: &str, findings: &mut Vec<Finding>) {
    match val {
        JsonValue::Str(s) => check_hygiene_text(s, file_rel, path, findings),
        JsonValue::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                scan_ac17_hygiene_at(item, file_rel, &format!("{path}[{idx}]"), findings);
            }
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                let next = format!("{path}.{k}");
                check_hygiene_text(k, file_rel, &next, findings);
                scan_ac17_hygiene_at(v, file_rel, &next, findings);
            }
        }
        _ => {}
    }
}

fn check_hygiene_text(text: &str, file_rel: &str, path: &str, findings: &mut Vec<Finding>) {
    if let Some(issue_ref) = find_issue_ref(text) {
        findings.push(Finding::new(
            "GUDS.HYGIENE.ISSUE_REF",
            file_rel,
            path,
            format!("违反 AC-17 卫生规范：禁止在正式契约中引用 GitHub Issue 号（{issue_ref}）"),
        ));
    }
    if contains_local_ignored_path(text) {
        findings.push(Finding::new(
            "GUDS.HYGIENE.IGNORED_PATH",
            file_rel,
            path,
            "违反 AC-17 卫生规范：禁止在正式契约中引用 .local/ 忽略路径",
        ));
    }
}

/// 检测文本中的外部 GitHub Issue/PR 引用：`https://github.com/<owner>/<repo>/(issues|pull)/<n>`、
/// `<owner>/<repo>#<n>`、`workspace#<n>` 及裸 `#<n>`（豁免 `PR #n`/`MR #n` 等非 Issue 前缀）。
fn find_issue_ref(text: &str) -> Option<&str> {
    if let Some(url) = find_github_url_ref(text) {
        return Some(url);
    }
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let is_slug_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/');
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start && (end == bytes.len() || !is_word(bytes[end])) {
                let mut seg_start = i;
                while seg_start > 0 && is_slug_char(bytes[seg_start - 1]) {
                    seg_start -= 1;
                }
                let prefix = &text[seg_start..i];
                if let Some((owner, repo)) = prefix.split_once('/') {
                    if !owner.is_empty() && !repo.is_empty() && !repo.contains('/') {
                        return text.get(seg_start..end);
                    }
                } else if prefix == "workspace" {
                    return text.get(seg_start..end);
                } else if (i == 0 || !is_slug_char(bytes[i - 1]))
                    && !has_bare_skip_prefix(&text[..i])
                {
                    return text.get(i..end);
                }
            }
        }
        i += 1;
    }
    None
}

fn find_github_url_ref(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let is_seg = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut cur = 0;
    while let Some(off) = text[cur..].find("github.com/") {
        let host_pos = cur + off;
        let url_start = if text[..host_pos].ends_with("https://") {
            host_pos - 8
        } else if text[..host_pos].ends_with("http://") {
            host_pos - 7
        } else {
            cur = host_pos + 11;
            continue;
        };
        let mut p = host_pos + 11;
        let owner_start = p;
        while p < bytes.len() && is_seg(bytes[p]) {
            p += 1;
        }
        if p == owner_start || bytes.get(p) != Some(&b'/') {
            cur = host_pos + 11;
            continue;
        }
        p += 1;
        let repo_start = p;
        while p < bytes.len() && is_seg(bytes[p]) {
            p += 1;
        }
        if p == repo_start {
            cur = host_pos + 11;
            continue;
        }
        let rest = &text[p..];
        let kind_len = if rest.starts_with("/issues/") {
            8
        } else if rest.starts_with("/pull/") {
            6
        } else {
            cur = host_pos + 11;
            continue;
        };
        let digits_start = p + kind_len;
        let mut digits_end = digits_start;
        while digits_end < bytes.len() && bytes[digits_end].is_ascii_digit() {
            digits_end += 1;
        }
        if digits_end > digits_start && (digits_end == bytes.len() || !is_word(bytes[digits_end])) {
            return text.get(url_start..digits_end);
        }
        cur = host_pos + 11;
    }
    None
}

fn has_bare_skip_prefix(before: &str) -> bool {
    const SKIP: &[&str] = &[
        "pr",
        "mr",
        "pull",
        "merge request",
        "pipeline",
        "job",
        "jobs",
        "run",
        "stage",
    ];
    let trimmed = before.trim_end_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.len() == before.len() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    SKIP.iter().any(|kw| {
        lower.strip_suffix(kw).is_some_and(|rest| {
            !rest
                .as_bytes()
                .last()
                .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        })
    })
}

/// 检测文本是否包含 `.local/`、`.local\` 或串尾 `.local` 本地忽略目录路径引用。
fn contains_local_ignored_path(text: &str) -> bool {
    let norm = text.replace('\\', "/");
    let bytes = norm.as_bytes();
    let mut cur = 0;
    while let Some(off) = norm[cur..].find(".local") {
        let pos = cur + off;
        let end = pos + 6;
        let left_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || bytes[end] == b'/';
        if left_ok && right_ok {
            return true;
        }
        cur = end;
    }
    false
}

pub(crate) fn pick_field<'a>(
    entry: &'a JsonValue,
    primary: &'static str,
    fallback: &'static str,
) -> (&'static str, Option<&'a JsonValue>) {
    if let Some(v) = entry.get(primary) {
        (primary, Some(v))
    } else if let Some(v) = entry.get(fallback) {
        (fallback, Some(v))
    } else {
        (primary, None)
    }
}

/// 严格读取字符串字段：拒绝非字符串、空串或纯空白，含首尾空白时上报 `GUDS.OWNERSHIP.SCHEMA_INVALID`。
pub(crate) fn read_strict_trimmed<'a>(
    val: Option<&'a JsonValue>,
    file_rel: &str,
    path: &str,
    field: &str,
    findings: &mut Vec<Finding>,
) -> Option<&'a str> {
    let v = val?;
    let Some(raw) = v.as_str() else {
        if !matches!(v, JsonValue::Null) {
            findings.push(Finding::new(
                "GUDS.OWNERSHIP.SCHEMA_INVALID",
                file_rel,
                path,
                format!("字段 {field} 必须为字符串类型"),
            ));
        }
        return None;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        findings.push(Finding::new(
            "GUDS.OWNERSHIP.SCHEMA_INVALID",
            file_rel,
            path,
            format!("字段 {field} 不允许为空串或纯空白"),
        ));
        return None;
    }
    if raw != trimmed {
        findings.push(Finding::new(
            "GUDS.OWNERSHIP.SCHEMA_INVALID",
            file_rel,
            path,
            format!("字段 {field} 不允许包含首尾空白字符"),
        ));
    }
    Some(trimmed)
}

/// 从 `crates.lock.json` 提取已登记的 `name -> Option<path>` 映射表。
pub(crate) fn extract_lock_repo_paths(lock_doc: &JsonValue) -> BTreeMap<String, Option<String>> {
    let mut map = BTreeMap::new();
    let repos = lock_doc
        .get("repos")
        .or_else(|| lock_doc.get("crates"))
        .and_then(JsonValue::as_array);

    if let Some(arr) = repos {
        for item in arr {
            if let Some(name) = item
                .get("name")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let norm_name = normalize_repo_name(name);
                let path = item
                    .get("path")
                    .and_then(JsonValue::as_str)
                    .map(normalize_rel_path)
                    .filter(|s| !s.is_empty());
                map.insert(norm_name, path);
            }
        }
    }
    map
}

/// 去除仓库名前导组织前缀 `"bytechainx/"` 或 `"xhyperium/"` 并规范化空白。
pub(crate) fn normalize_repo_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("bytechainx/")
        .or_else(|| trimmed.strip_prefix("xhyperium/"))
        .unwrap_or(trimmed);
    stripped.trim().to_string()
}

/// 将相对路径规范化为不含前导 `./` 与尾部 `/` 的 POSIX 形式。
pub(crate) fn normalize_rel_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    while s.ends_with('/') {
        s.pop();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::{
        contains_local_ignored_path, find_issue_ref, normalize_rel_path, normalize_repo_name,
    };

    #[test]
    fn normalize_repo_and_path_helpers() {
        assert_eq!(
            normalize_repo_name("bytechainx/decimalx"),
            "decimalx",
            "应剥离 bytechainx/ 前缀"
        );
        assert_eq!(
            normalize_repo_name("xhyperium/kernel"),
            "kernel",
            "应剥离 xhyperium/ 前缀"
        );
        assert_eq!(
            normalize_rel_path("./type/decimalx/"),
            "type/decimalx",
            "应规范化相对路径"
        );
    }

    #[test]
    fn ac17_hygiene_detects_issue_refs_and_local_paths() {
        assert_eq!(
            find_issue_ref("see #1865 for details"),
            Some("#1865"),
            "应检出独立 GitHub Issue 引用"
        );
        assert_eq!(
            find_issue_ref("tracked in ZoneCNH/workspace#1234."),
            Some("ZoneCNH/workspace#1234"),
            "应检出 owner/repo#123 格式引用"
        );
        assert_eq!(
            find_issue_ref("https://github.com/ZoneCNH/workspace/issues/567"),
            Some("https://github.com/ZoneCNH/workspace/issues/567"),
            "应检出 GitHub issues URL"
        );
        assert_eq!(
            find_issue_ref("see https://github.com/ZoneCNH/workspace/pull/89 for context"),
            Some("https://github.com/ZoneCNH/workspace/pull/89"),
            "应检出 GitHub pull URL"
        );
        assert_eq!(
            find_issue_ref("fixed in PR #123"),
            None,
            "PR #123 不应被误报为 Issue 引用"
        );
        assert_eq!(
            find_issue_ref("docs/decisions/DDR-057.md"),
            None,
            "正常 DDR 路径不应误报 Issue 引用"
        );
        assert!(
            contains_local_ignored_path(".local/agent-team/report.md"),
            "应检出前导 .local/ 路径"
        );
        assert!(
            contains_local_ignored_path("see workspace/.local/notes.md"),
            "应检出嵌套 .local/ 路径"
        );
        assert!(
            contains_local_ignored_path("workspace/.local"),
            "应检出串尾 .local 路径"
        );
        assert!(
            !contains_local_ignored_path("docs/decisions/DDR-057.md"),
            "正常文档路径不应误报 .local/"
        );
    }
}
