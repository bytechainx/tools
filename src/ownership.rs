//! GUDS 类型唯一所有权校验引擎。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json` 与 `crate::read_json_file`，读取类型所有权注册表与 `crates.lock.json`。
//! [OUTPUT]: 导出 `check_type_ownership`，校验类型名与所有者声明完备性、零重复所有者及受管仓库与路径一致性。
//! [POS]: `guds-validator` 的类型所有权唯一性校验引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// 校验类型所有权注册表中的所有权唯一性与 `crates.lock.json` 引用一致性。
///
/// 兼容对象包裹格式 `{ "entries": [...] }` 与裸数组格式 `[{ "type": ..., "repository": ... }]`，
/// 对仓库名支持自动去除 `"bytechainx/"` 前缀后进行归一化比对。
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

    let (entries, prefix) = match &ownership_doc {
        JsonValue::Array(arr) => (arr.as_slice(), ""),
        JsonValue::Object(_) => match ownership_doc.get("entries").and_then(JsonValue::as_array) {
            Some(arr) => (arr, "entries"),
            None => {
                findings.push(Finding::new(
                    "GUDS.OWNERSHIP.SCHEMA_INVALID",
                    &file_rel,
                    "entries",
                    "类型所有权注册表对象缺少合法的 entries 数组",
                ));
                return Ok((findings, build_summary(0, 0, BTreeSet::new(), 1)));
            }
        },
        _ => {
            findings.push(Finding::new(
                "GUDS.OWNERSHIP.SCHEMA_INVALID",
                &file_rel,
                "$",
                "类型所有权注册表根节点必须为数组或包含 entries 的对象",
            ));
            return Ok((findings, build_summary(0, 0, BTreeSet::new(), 1)));
        }
    };

    let mut seen_owners: BTreeMap<String, String> = BTreeMap::new();
    let mut owner_crates = BTreeSet::new();

    for (idx, entry) in entries.iter().enumerate() {
        let item_path = if prefix.is_empty() {
            format!("[{idx}]")
        } else {
            format!("{prefix}[{idx}]")
        };

        if entry.as_object().is_none() {
            findings.push(Finding::new(
                "GUDS.OWNERSHIP.MISSING_TYPE",
                &file_rel,
                &item_path,
                "类型所有权条目必须为 JSON 对象",
            ));
            continue;
        }

        let type_name = entry
            .get("type_name")
            .or_else(|| entry.get("type"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if type_name.is_none() {
            findings.push(Finding::new(
                "GUDS.OWNERSHIP.MISSING_TYPE",
                &file_rel,
                format!("{item_path}.type_name"),
                "类型所有权条目缺失必需的类型名（type_name / type）",
            ));
        }

        let raw_owner = entry
            .get("owner_crate")
            .or_else(|| entry.get("repository"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let Some(owner_str) = raw_owner else {
            let msg = match type_name {
                Some(t) => format!("类型 {t} 缺失所有者仓名（owner_crate / repository）"),
                None => "类型所有权条目缺失所有者仓名（owner_crate / repository）".to_string(),
            };
            findings.push(Finding::new(
                "GUDS.OWNERSHIP.MISSING_OWNER",
                &file_rel,
                format!("{item_path}.owner_crate"),
                msg,
            ));
            continue;
        };

        let norm_owner = normalize_repo_name(owner_str);
        owner_crates.insert(norm_owner.clone());

        if let Some(t_name) = type_name {
            if let Some(prev_owner) = seen_owners.get(t_name) {
                findings.push(Finding::new(
                    "GUDS.OWNERSHIP.DUPLICATE_OWNER",
                    &file_rel,
                    format!("{item_path}.type_name"),
                    format!(
                        "类型 {t_name} 存在重复所有者声明：先前所有者为 {prev_owner}，冲突所有者为 {norm_owner}"
                    ),
                ));
            } else {
                seen_owners.insert(t_name.to_string(), norm_owner.clone());
            }
        }

        let declared_path = entry
            .get("owner_path")
            .and_then(JsonValue::as_str)
            .map(normalize_rel_path)
            .filter(|s| !s.is_empty());

        match repo_paths.get(&norm_owner) {
            None => {
                findings.push(Finding::new(
                    "GUDS.OWNERSHIP.MISSING_REPO_REF",
                    &file_rel,
                    format!("{item_path}.owner_crate"),
                    format!("所有者仓 {norm_owner} 未在 crates.lock.json 中登记"),
                ));
            }
            Some(expected_opt) => {
                if let (Some(actual), Some(expected)) =
                    (declared_path.as_deref(), expected_opt.as_deref())
                {
                    if actual != expected {
                        findings.push(Finding::new(
                            "GUDS.OWNERSHIP.MISSING_REPO_REF",
                            &file_rel,
                            format!("{item_path}.owner_path"),
                            format!(
                                "所有者仓 {norm_owner} 的 owner_path（{actual}）与 crates.lock.json 登记路径（{expected}）不符"
                            ),
                        ));
                    }
                }
            }
        }
    }

    let summary = build_summary(
        entries.len(),
        seen_owners.len(),
        owner_crates,
        findings.len(),
    );
    Ok((findings, summary))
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

/// 去除仓库名前导组织前缀 `"bytechainx/"` 并规范化空白。
fn normalize_repo_name(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("bytechainx/")
        .unwrap_or(trimmed)
        .trim()
        .to_string()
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
        assert_eq!(normalize_repo_name("bytechainx/decimalx"), "decimalx");
        assert_eq!(normalize_repo_name("kernel"), "kernel");
        assert_eq!(normalize_rel_path("./type/decimalx/"), "type/decimalx");
    }
}
