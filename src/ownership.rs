// [INPUT]: 依赖 `crate::error`、`crate::json` 与 `crate::read_json_file`，读取类型所有权注册表与 `crates.lock.json`。
// [OUTPUT]: 导出 `check_type_ownership` 与 `pub(crate) scan_ac17_hygiene`，校验类型名与所有者声明完备性、零重复所有者、受管仓库与路径一致性及共享 AC-17 卫生约束。
// [POS]: `guds-validator` 的类型所有权唯一性与共享 AC-17 卫生扫描引擎。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 类型唯一所有权校验引擎。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// 校验类型所有权注册表中的所有权唯一性、`crates.lock.json` 引用一致性及 AC-17 卫生约束。
///
/// 兼容对象包裹格式 `{ "entries": [...] }` 与裸数组格式 `[{ "type": ..., "repository": ... }]`，
/// 拒绝空条目数组、非字符串属性与首尾/纯空白字段，对仓库名支持自动去除 `"bytechainx/"` 与 `"xhyperium/"` 前缀后进行归一化比对，
/// 并拦截 GitHub Issue/PR 引用（`#\d+`、`owner/repo#\d+`、`https://github.com/.../(issues|pull)/\d+`）与 `.local` 外链路径。
///
/// # Errors
///
/// 当 `ownership_file` 或 `lock_file` 缺失、为符号链接或 JSON 解析失败时返回 `ToolError`。
pub fn check_type_ownership(
    root: &Path,
    ownership_file: &Path,
    lock_file: &Path,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let lock_doc = crate::read_json_file(lock_file)?;
    let repo_paths = extract_lock_repo_paths(&lock_doc);

    let ownership_doc = crate::read_json_file(ownership_file)?;
    let file_rel = rel_display(root, ownership_file);
    let mut findings = Vec::new();

    if repo_paths.is_empty() {
        findings.push(Finding::new(
            "GUDS.OWNERSHIP.SCHEMA_INVALID",
            rel_display(root, lock_file),
            "$.repos",
            "crates.lock.json 缺少有效的非空 repos/crates 仓库列表",
        ));
    }

    scan_ac17_hygiene(&ownership_doc, &file_rel, &mut findings);

    let (entries, prefix) = match &ownership_doc {
        JsonValue::Array(arr) => (arr.as_slice(), "$"),
        JsonValue::Object(_) => {
            if let Some(arr) = ownership_doc.get("entries").and_then(JsonValue::as_array) {
                (arr, "$.entries")
            } else {
                findings.push(Finding::new(
                    "GUDS.OWNERSHIP.SCHEMA_INVALID",
                    &file_rel,
                    "$.entries",
                    "类型所有权注册表对象缺少合法的 entries 数组",
                ));
                let count = findings.len();
                return Ok((findings, build_summary(0, 0, BTreeSet::new(), count)));
            }
        }
        _ => {
            findings.push(Finding::new(
                "GUDS.OWNERSHIP.SCHEMA_INVALID",
                &file_rel,
                "$",
                "类型所有权注册表根节点必须为数组或包含 entries 的对象",
            ));
            let count = findings.len();
            return Ok((findings, build_summary(0, 0, BTreeSet::new(), count)));
        }
    };

    if entries.is_empty() {
        findings.push(Finding::new(
            "GUDS.OWNERSHIP.SCHEMA_INVALID",
            &file_rel,
            prefix,
            "类型所有权注册表条目数组不能为空",
        ));
        let count = findings.len();
        return Ok((findings, build_summary(0, 0, BTreeSet::new(), count)));
    }

    let mut state = OwnershipState {
        file_rel: &file_rel,
        repo_paths: &repo_paths,
        occurrences: BTreeMap::new(),
        owner_crates: BTreeSet::new(),
        findings,
    };

    for (idx, entry) in entries.iter().enumerate() {
        let item_path = format!("{prefix}[{idx}]");
        validate_entry(&mut state, idx, entry, &item_path);
    }

    emit_duplicate_findings(&state.occurrences, &file_rel, &mut state.findings);

    let summary = build_summary(
        entries.len(),
        state.occurrences.len(),
        state.owner_crates,
        state.findings.len(),
    );
    Ok((state.findings, summary))
}

struct TypeOccurrence {
    index: usize,
    owner: String,
    path: String,
}

struct OwnershipState<'a> {
    file_rel: &'a str,
    repo_paths: &'a BTreeMap<String, Option<String>>,
    occurrences: BTreeMap<String, Vec<TypeOccurrence>>,
    owner_crates: BTreeSet<String>,
    findings: Vec<Finding>,
}

fn validate_entry(state: &mut OwnershipState<'_>, idx: usize, entry: &JsonValue, item_path: &str) {
    let file_rel = state.file_rel;
    if entry.as_object().is_none() {
        state.findings.push(Finding::new(
            "GUDS.OWNERSHIP.MISSING_TYPE",
            file_rel,
            item_path,
            "类型所有权条目必须为 JSON 对象",
        ));
        return;
    }

    let (type_field, raw_type) = pick_field(entry, "type_name", "type");
    let type_name = read_strict_trimmed(
        raw_type,
        file_rel,
        &format!("{item_path}.{type_field}"),
        type_field,
        &mut state.findings,
    );
    if type_name.is_none() {
        state.findings.push(Finding::new(
            "GUDS.OWNERSHIP.MISSING_TYPE",
            file_rel,
            format!("{item_path}.{type_field}"),
            "类型所有权条目缺失必需的非空类型名（type_name / type）",
        ));
    }

    let (owner_field, raw_owner) = pick_field(entry, "owner_crate", "repository");
    let owner_str = read_strict_trimmed(
        raw_owner,
        file_rel,
        &format!("{item_path}.{owner_field}"),
        owner_field,
        &mut state.findings,
    );

    let norm_owner = owner_str.map(normalize_repo_name).filter(|s| !s.is_empty());

    if let Some(t_name) = type_name {
        state
            .occurrences
            .entry(t_name.to_string())
            .or_default()
            .push(TypeOccurrence {
                index: idx,
                owner: norm_owner
                    .clone()
                    .unwrap_or_else(|| String::from("<missing>")),
                path: format!("{item_path}.{type_field}"),
            });
    }

    let Some(owner_name) = norm_owner else {
        let msg = match type_name {
            Some(t) => format!("类型 {t} 缺失所有者仓名（owner_crate / repository）"),
            None => "类型所有权条目缺失所有者仓名（owner_crate / repository）".to_string(),
        };
        state.findings.push(Finding::new(
            "GUDS.OWNERSHIP.MISSING_OWNER",
            file_rel,
            format!("{item_path}.{owner_field}"),
            msg,
        ));
        return;
    };

    state.owner_crates.insert(owner_name.clone());
    validate_entry_repo_path(state, entry, item_path, owner_field, &owner_name);
}

fn validate_entry_repo_path(
    state: &mut OwnershipState<'_>,
    entry: &JsonValue,
    item_path: &str,
    owner_field: &str,
    owner_name: &str,
) {
    let file_rel = state.file_rel;
    let declared_path = match entry.get("owner_path") {
        Some(JsonValue::Null) | None => None,
        Some(raw) => read_strict_trimmed(
            Some(raw),
            file_rel,
            &format!("{item_path}.owner_path"),
            "owner_path",
            &mut state.findings,
        )
        .map(normalize_rel_path)
        .filter(|s| !s.is_empty()),
    };

    if let Some(raw_auth) = entry.get("authority_ref") {
        if !matches!(raw_auth, JsonValue::Null) {
            let _ = read_strict_trimmed(
                Some(raw_auth),
                file_rel,
                &format!("{item_path}.authority_ref"),
                "authority_ref",
                &mut state.findings,
            );
        }
    }

    match state.repo_paths.get(owner_name) {
        None => {
            state.findings.push(Finding::new(
                "GUDS.OWNERSHIP.MISSING_REPO_REF",
                file_rel,
                format!("{item_path}.{owner_field}"),
                format!("所有者仓 {owner_name} 未在 crates.lock.json 中登记"),
            ));
        }
        Some(expected_opt) => {
            if let (Some(actual), Some(expected)) =
                (declared_path.as_deref(), expected_opt.as_deref())
            {
                if actual != expected {
                    state.findings.push(Finding::new(
                        "GUDS.OWNERSHIP.MISSING_REPO_REF",
                        file_rel,
                        format!("{item_path}.owner_path"),
                        format!(
                            "所有者仓 {owner_name} 的 owner_path（{actual}）与 crates.lock.json 登记路径（{expected}）不符"
                        ),
                    ));
                }
            }
        }
    }
}

fn emit_duplicate_findings(
    occurrences: &BTreeMap<String, Vec<TypeOccurrence>>,
    file_rel: &str,
    findings: &mut Vec<Finding>,
) {
    for (type_name, occs) in occurrences {
        if occs.len() <= 1 {
            continue;
        }
        let unique_owners: Vec<&str> = occs
            .iter()
            .map(|o| o.owner.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let indices: Vec<String> = occs.iter().map(|o| o.index.to_string()).collect();
        let msg = if unique_owners.len() > 1 {
            format!(
                "类型 {type_name} 存在跨仓重复所有者冲突：{}（条目索引：{}）",
                unique_owners.join(", "),
                indices.join(", ")
            )
        } else {
            format!(
                "类型 {type_name} 在仓 {} 内重复声明 {} 次（条目索引：{}）",
                unique_owners.first().copied().unwrap_or("<missing>"),
                occs.len(),
                indices.join(", ")
            )
        };
        let loc = occs
            .get(1)
            .map_or_else(|| String::from("$"), |o| o.path.clone());
        findings.push(Finding::new(
            "GUDS.OWNERSHIP.DUPLICATE_OWNER",
            file_rel,
            loc,
            msg,
        ));
    }
}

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

fn pick_field<'a>(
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
fn read_strict_trimmed<'a>(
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
fn extract_lock_repo_paths(lock_doc: &JsonValue) -> BTreeMap<String, Option<String>> {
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
fn normalize_repo_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("bytechainx/")
        .or_else(|| trimmed.strip_prefix("xhyperium/"))
        .unwrap_or(trimmed);
    stripped.trim().to_string()
}

/// 将相对路径规范化为不含前导 `./` 与尾部 `/` 的 POSIX 形式。
fn normalize_rel_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    while s.ends_with('/') {
        s.pop();
    }
    s
}

/// 将路径规范化为相对工作区根的 POSIX 展示字符串。
fn rel_display(root: &Path, target: &Path) -> String {
    let shown = target.strip_prefix(root).unwrap_or(target);
    shown.to_string_lossy().replace('\\', "/")
}

/// 构建类型所有权校验的汇总 JSON 对象。
fn build_summary(
    entry_count: usize,
    type_count: usize,
    owner_crates: BTreeSet<String>,
    finding_count: usize,
) -> JsonValue {
    let to_i64 = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let mut map = BTreeMap::new();
    map.insert(
        "entry_count".to_string(),
        JsonValue::Int(to_i64(entry_count)),
    );
    map.insert("type_count".to_string(), JsonValue::Int(to_i64(type_count)));
    map.insert(
        "owner_crates".to_string(),
        JsonValue::Array(owner_crates.into_iter().map(JsonValue::Str).collect()),
    );
    map.insert(
        "finding_count".to_string(),
        JsonValue::Int(to_i64(finding_count)),
    );
    JsonValue::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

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
