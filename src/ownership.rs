// [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::ownership_rules` 与 `crate::read_json_file`，读取类型所有权注册表与 `crates.lock.json`。
// [OUTPUT]: 导出 `check_type_ownership` 并重导出 `pub(crate) scan_ac17_hygiene`，编排类型名与所有者声明完备性、零重复所有者、受管仓库与路径一致性校验。
// [POS]: `guds-validator` 的类型所有权唯一性校验门面，单向委托 `crate::ownership_rules` 执行字段归一化与共享 AC-17 卫生扫描。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 类型唯一所有权校验引擎。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;
use crate::ownership_rules::{
    extract_lock_repo_paths, normalize_rel_path, normalize_repo_name, pick_field,
    read_strict_trimmed,
};

pub(crate) use crate::ownership_rules::scan_ac17_hygiene;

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
