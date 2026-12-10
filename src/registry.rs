//! GUDS 契约注册表校验引擎与发布预检兼容门面。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::probe_optional_path`、`crate::read_json_file` 与 `crate::release`，读取 GUDS 契约目录中的注册表、错误码表与验收矩阵 JSON。
//! [OUTPUT]: 导出 `check_registry_and_contracts`，重导出 `check_release_readiness`，并向 `crate::release` 提供验收矩阵结构校验与通用辅助函数。
//! [POS]: `guds-validator` 的契约完整性与跨文件引用一致性核心引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

pub use crate::release::check_release_readiness;

/// 必需存在的 GUDS 核心契约文件名清单。
const REQUIRED_CONTRACT_FILES: &[&str] = &[
    "acceptance-matrix.json",
    "dataset-registry.json",
    "alias-registry.json",
    "operation-registry.json",
    "lifecycle-lineage-quality-error.json",
    "projection-manifest.json",
];

/// 若存在则一并扫描未登记错误码引用的扩展契约文件名清单。
const OPTIONAL_SCAN_FILES: &[&str] = &[
    "guds-fixtures-v1.json",
    "envelope-and-visibility-examples.json",
    "guds-evidence-fixtures-v1.json",
];

/// 校验契约目录中的核心契约文件、验收矩阵条目、错误码引用与别名数据集引用。
///
/// # Errors
///
/// 当现有契约文件为符号链接、无法读取或包含非法 JSON 时返回 `ToolError`。
pub fn check_registry_and_contracts(
    root: &Path,
    contracts_dir: &Path,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let mut findings = Vec::new();
    let mut parsed: BTreeMap<&str, JsonValue> = BTreeMap::new();
    let mut missing_files = 0usize;

    for &name in REQUIRED_CONTRACT_FILES {
        let full = contracts_dir.join(name);
        if crate::probe_optional_path(&full)? {
            parsed.insert(name, crate::read_json_file(&full)?);
        } else {
            missing_files += 1;
            findings.push(Finding::new(
                "GUDS.REGISTRY.MISSING_FILE",
                rel(root, &full),
                name,
                format!("缺失必需契约文件：{name}"),
            ));
        }
    }

    let matrix_items = parsed.get("acceptance-matrix.json").map_or(0, |doc| {
        let r = rel(root, &contracts_dir.join("acceptance-matrix.json"));
        validate_acceptance_matrix(doc, &r, &mut findings).total_items
    });

    validate_core_table_shapes(root, contracts_dir, &parsed, &mut findings);

    let mut reg_codes = BTreeSet::new();
    if let Some(err_doc) = parsed.get("lifecycle-lineage-quality-error.json") {
        let err_rel = rel(
            root,
            &contracts_dir.join("lifecycle-lineage-quality-error.json"),
        );
        reg_codes = extract_registered_error_codes(err_doc);
        if reg_codes.is_empty() {
            findings.push(Finding::new(
                "GUDS.REGISTRY.EMPTY_TABLE",
                err_rel,
                "$.error_codes",
                "错误码注册表未定义任何合法 GUDS 错误码",
            ));
        }
        scan_all_error_refs(root, contracts_dir, &parsed, &reg_codes, &mut findings)?;
    }

    let reg_datasets = parsed
        .get("dataset-registry.json")
        .map(extract_registered_datasets)
        .unwrap_or_default();
    if parsed.contains_key("dataset-registry.json") && reg_datasets.is_empty() {
        findings.push(Finding::new(
            "GUDS.REGISTRY.EMPTY_TABLE",
            rel(root, &contracts_dir.join("dataset-registry.json")),
            "$.datasets",
            "数据集注册表未定义任何合法 dataset_id",
        ));
    }
    if let (true, Some(alias_doc)) = (
        parsed.contains_key("dataset-registry.json"),
        parsed.get("alias-registry.json"),
    ) {
        let r = rel(root, &contracts_dir.join("alias-registry.json"));
        validate_alias_dataset_refs(alias_doc, &r, &reg_datasets, &mut findings);
    }

    let mut summary = BTreeMap::new();
    let pairs = [
        ("checked_files", parsed.len()),
        ("missing_files", missing_files),
        ("matrix_item_count", matrix_items),
        ("registered_error_codes", reg_codes.len()),
        ("registered_datasets", reg_datasets.len()),
        ("finding_count", findings.len()),
    ];
    put_counts(&mut summary, &pairs);
    Ok((findings, JsonValue::Object(summary)))
}

pub(crate) struct MatrixValidationStats {
    pub(crate) total_items: usize,
    pub(crate) missing_required: usize,
    pub(crate) duplicate_ids: usize,
    pub(crate) unknown_ids: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MatrixGroup {
    Any,
    Ac,
    Gate,
}

fn validate_core_table_shapes(
    root: &Path,
    contracts_dir: &Path,
    parsed: &BTreeMap<&str, JsonValue>,
    findings: &mut Vec<Finding>,
) {
    if let Some(op_doc) = parsed.get("operation-registry.json") {
        if !op_doc
            .get("operations")
            .and_then(JsonValue::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            findings.push(Finding::new(
                "GUDS.REGISTRY.EMPTY_TABLE",
                rel(root, &contracts_dir.join("operation-registry.json")),
                "$.operations",
                "操作注册表缺少非空 operations 数组",
            ));
        }
    }
    if let Some(proj_doc) = parsed.get("projection-manifest.json") {
        if proj_doc
            .get("projections")
            .and_then(JsonValue::as_array)
            .is_none()
        {
            findings.push(Finding::new(
                "GUDS.REGISTRY.SCHEMA_INVALID",
                rel(root, &contracts_dir.join("projection-manifest.json")),
                "$.projections",
                "投影清单缺少合法的 projections 数组",
            ));
        }
    }
}

fn scan_all_error_refs(
    root: &Path,
    contracts_dir: &Path,
    parsed: &BTreeMap<&str, JsonValue>,
    reg_codes: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) -> Result<(), ToolError> {
    for (&name, doc) in parsed {
        if name != "lifecycle-lineage-quality-error.json" {
            scan_error_code_refs(
                doc,
                &rel(root, &contracts_dir.join(name)),
                "$",
                reg_codes,
                findings,
            );
        }
    }
    for &opt_name in OPTIONAL_SCAN_FILES {
        let opt = contracts_dir.join(opt_name);
        if crate::probe_optional_path(&opt)? {
            let doc = crate::read_json_file(&opt)?;
            scan_error_code_refs(&doc, &rel(root, &opt), "$", reg_codes, findings);
        }
    }
    Ok(())
}

pub(crate) fn collect_matrix_items(doc: &JsonValue) -> Vec<(MatrixGroup, &JsonValue)> {
    if let Some(arr) = doc.as_array() {
        return arr.iter().map(|it| (MatrixGroup::Any, it)).collect();
    }
    [
        ("items", MatrixGroup::Any),
        ("entries", MatrixGroup::Any),
        ("acceptance_criteria", MatrixGroup::Ac),
        ("gates", MatrixGroup::Gate),
    ]
    .into_iter()
    .filter_map(|(k, g)| {
        doc.get(k)
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().map(move |it| (g, it)))
    })
    .flatten()
    .collect()
}

fn is_required_ac_id(id: &str) -> bool {
    id.strip_prefix("AC-").is_some_and(|r| {
        r.len() == 3
            && r.bytes().all(|b| b.is_ascii_digit())
            && matches!(r.parse::<u32>(), Ok(1..=20))
    })
}

fn is_required_gate_id(id: &str) -> bool {
    id.strip_prefix("GATE-L")
        .is_some_and(|r| r.len() == 1 && r.bytes().all(|b| b.is_ascii_digit()))
}

fn is_required_matrix_id(id: &str) -> bool {
    is_required_ac_id(id) || is_required_gate_id(id)
}

pub(crate) fn validate_acceptance_matrix(
    doc: &JsonValue,
    file: &str,
    findings: &mut Vec<Finding>,
) -> MatrixValidationStats {
    let items = collect_matrix_items(doc);
    let (mut seen, mut duplicate_ids, mut unknown_ids) = (BTreeSet::new(), 0usize, 0usize);
    for (idx, &(group, item)) in items.iter().enumerate() {
        let Some(id) = str_field(item, "id").or_else(|| str_field(item, "item_id")) else {
            findings.push(Finding::new(
                "GUDS.MATRIX.MISSING_ID",
                file,
                format!("$.items[{idx}].id"),
                format!("验收矩阵条目 [{idx}] 缺失非空字符串 id"),
            ));
            continue;
        };
        if is_required_matrix_id(id) {
            if (group == MatrixGroup::Ac && !is_required_ac_id(id))
                || (group == MatrixGroup::Gate && !is_required_gate_id(id))
            {
                unknown_ids += 1;
                findings.push(Finding::new(
                    "GUDS.MATRIX.UNKNOWN_ID",
                    file,
                    format!("$.items.{id}"),
                    format!("验收矩阵条目 ID 归属分组错位：{id}"),
                ));
            }
        } else {
            unknown_ids += 1;
            findings.push(Finding::new(
                "GUDS.MATRIX.UNKNOWN_ID",
                file,
                format!("$.items.{id}"),
                format!(
                    "验收矩阵包含未知条目 ID：{id}（仅允许 AC-001..AC-020 与 GATE-L0..GATE-L9）"
                ),
            ));
        }
        if !seen.insert(id.to_string()) {
            duplicate_ids += 1;
            findings.push(Finding::new(
                "GUDS.MATRIX.DUPLICATE_ID",
                file,
                format!("$.items.{id}"),
                format!("验收矩阵存在重复条目 ID：{id}"),
            ));
        }
    }
    let mut missing_required = 0usize;
    for req in (1..=20)
        .map(|i| format!("AC-{i:03}"))
        .chain((0..=9).map(|i| format!("GATE-L{i}")))
    {
        if !seen.contains(&req) {
            missing_required += 1;
            findings.push(Finding::new(
                "GUDS.MATRIX.MISSING_ID",
                file,
                format!("$.items.{req}"),
                format!("验收矩阵缺失必需条目 ID：{req}"),
            ));
        }
    }
    MatrixValidationStats {
        total_items: items.len(),
        missing_required,
        duplicate_ids,
        unknown_ids,
    }
}

fn extract_registered_error_codes(doc: &JsonValue) -> BTreeSet<String> {
    let mut codes = BTreeSet::new();
    let sources = [
        doc.get("error_codes"),
        doc.get("errors"),
        doc.get("error_catalog"),
        doc.get("error_taxonomy").and_then(|v| v.get("codes")),
        doc.get("error_registry").and_then(|v| v.get("codes")),
    ];
    for val in sources.into_iter().flatten() {
        let mut add = |s: &str| {
            if is_exact_guds_code(s) {
                codes.insert(s.to_string());
            }
        };
        if let Some(arr) = val.as_array() {
            for it in arr {
                if let Some(s) = it
                    .as_str()
                    .or_else(|| str_field(it, "code"))
                    .or_else(|| str_field(it, "id"))
                {
                    add(s);
                }
            }
        } else if let Some(map) = val.as_object() {
            for (k, v) in map {
                add(k);
                if let Some(s) = str_field(v, "code").or_else(|| str_field(v, "id")) {
                    add(s);
                }
            }
        }
    }
    codes
}

fn scan_error_code_refs(
    val: &JsonValue,
    file: &str,
    path: &str,
    registered: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    match val {
        JsonValue::Str(s) => check_text_codes(s, file, path, registered, findings),
        JsonValue::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                scan_error_code_refs(item, file, &format!("{path}[{idx}]"), registered, findings);
            }
        }
        JsonValue::Object(map) => {
            for (key, item) in map {
                let next = format!("{path}.{key}");
                check_text_codes(key, file, &next, registered, findings);
                scan_error_code_refs(item, file, &next, registered, findings);
            }
        }
        _ => {}
    }
}

fn check_text_codes(
    text: &str,
    file: &str,
    path: &str,
    registered: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    for code in extract_guds_codes(text) {
        if !registered.contains(&code) {
            findings.push(Finding::new(
                "GUDS.REGISTRY.MISSING_REF",
                file,
                path,
                format!("契约引用了未在错误码表登记的错误码：{code}"),
            ));
        }
    }
}

fn extract_registered_datasets(doc: &JsonValue) -> BTreeSet<String> {
    let extra = ["datasets", "items", "entries"]
        .into_iter()
        .filter_map(|k| doc.get(k).and_then(JsonValue::as_array));
    doc.as_array()
        .into_iter()
        .chain(extra)
        .flatten()
        .filter_map(|it| str_field(it, "dataset_id").or_else(|| str_field(it, "id")))
        .map(ToString::to_string)
        .collect()
}

fn validate_alias_dataset_refs(
    doc: &JsonValue,
    file: &str,
    datasets: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    let mut check = |group: &str, arr: &[JsonValue]| {
        for (idx, it) in arr.iter().enumerate() {
            if let Some(raw_ds) = it.get("dataset_id") {
                match raw_ds.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(id) if datasets.contains(id) => {}
                    Some(id) => findings.push(Finding::new(
                        "GUDS.REGISTRY.MISSING_REF",
                        file,
                        format!("$.{group}[{idx}].dataset_id"),
                        format!("别名注册表引用了未在数据集注册表登记的 dataset_id：{id}"),
                    )),
                    None => findings.push(Finding::new(
                        "GUDS.REGISTRY.MISSING_REF",
                        file,
                        format!("$.{group}[{idx}].dataset_id"),
                        "别名注册表条目的 dataset_id 必须为非空字符串",
                    )),
                }
            }
            if let Some(raw_sid) = it.get("stable_id") {
                if !raw_sid
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty() && s == s.trim())
                {
                    findings.push(Finding::new(
                        "GUDS.REGISTRY.MISSING_REF",
                        file,
                        format!("$.{group}[{idx}].stable_id"),
                        "别名注册表条目的 stable_id 必须为不含首尾空白的非空字符串",
                    ));
                }
            }
        }
    };
    if let Some(arr) = doc.as_array() {
        check("root", arr);
    }
    for key in ["mappings", "aliases", "entries", "items"] {
        if let Some(arr) = doc.get(key).and_then(JsonValue::as_array) {
            check(key, arr);
        }
    }
}

/// 从任意文本中提取 `GUDS.<DOMAIN>.<CODE>` 及多段伪错误码（如 `GUDS.A.B.C`），用于查表阻断未登记引用。
fn extract_guds_codes(s: &str) -> Vec<String> {
    let is_code = |c: u8| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_';
    let is_id = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let b = s.as_bytes();
    let (mut found, mut cur) = (BTreeSet::new(), 0);
    while let Some(off) = s[cur..].find("GUDS.") {
        let (start, s1) = (cur + off, cur + off + 5);
        let p1 = s1 + b[s1..].iter().take_while(|&&c| is_code(c)).count();
        if (start == 0 || !is_id(b[start - 1])) && p1 > s1 && b.get(p1) == Some(&b'.') {
            let s2 = p1 + 1;
            let mut end = s2 + b[s2..].iter().take_while(|&&c| is_code(c)).count();
            if end > s2 {
                while b.get(end) == Some(&b'.') && b.get(end + 1).is_some_and(|&c| is_code(c)) {
                    let seg_start = end + 1;
                    end = seg_start + b[seg_start..].iter().take_while(|&&c| is_code(c)).count();
                }
                if !b.get(end).is_some_and(|&c| is_id(c)) {
                    found.insert(s[start..end].to_string());
                    cur = end;
                    continue;
                }
            }
        }
        cur = s1;
    }
    found.into_iter().collect()
}

fn is_exact_guds_code(s: &str) -> bool {
    let ok = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
    };
    s.strip_prefix("GUDS.")
        .and_then(|r| r.split_once('.'))
        .is_some_and(|(d, c)| ok(d) && ok(c))
}

pub(crate) fn str_field<'a>(val: &'a JsonValue, key: &str) -> Option<&'a str> {
    val.get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) fn put_counts(map: &mut BTreeMap<String, JsonValue>, pairs: &[(&str, usize)]) {
    for &(k, v) in pairs {
        map.insert(
            k.to_string(),
            JsonValue::Int(i64::try_from(v).unwrap_or(i64::MAX)),
        );
    }
}

pub(crate) fn rel(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::{extract_guds_codes, is_exact_guds_code, validate_acceptance_matrix};
    use crate::json::parse_json;

    #[test]
    fn extract_guds_codes_handles_embedded_boundaries_and_extra_segments() {
        let codes = extract_guds_codes("rejected with GUDS.IDENTITY.CONFLICT. Also GUDS.TYPE.INVALID, GUDS.TYPE.INVALID.EXTRA and MYGUDS.NO.MATCH");
        assert_eq!(
            codes,
            vec![
                "GUDS.IDENTITY.CONFLICT",
                "GUDS.TYPE.INVALID",
                "GUDS.TYPE.INVALID.EXTRA"
            ],
            "应提取合法与多段伪码"
        );
        assert!(
            is_exact_guds_code("GUDS.TIME.PIT_VIOLATION")
                && !is_exact_guds_code("GUDS.TIME.PIT.EXTRA"),
            "精确错误码段数校验异常"
        );
    }

    #[test]
    fn validate_acceptance_matrix_detects_missing_and_unknown_ids() -> Result<(), String> {
        let val = parse_json(r#"{"schema_version":1,"items":[{"id":"FAKE-1","status":"PASS"}]}"#)?;
        let mut vf = Vec::new();
        let stats = validate_acceptance_matrix(&val, "acceptance-matrix.json", &mut vf);
        if (stats.missing_required, stats.unknown_ids, vf.len()) != (30, 1, 31) {
            return Err(format!(
                "截断矩阵统计异常：stats=({},{}), len={}",
                stats.missing_required,
                stats.unknown_ids,
                vf.len()
            ));
        }
        Ok(())
    }
}
