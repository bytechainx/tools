// [INPUT]: 依赖 `std::collections::{BTreeMap, BTreeSet}`、`std::path::Path`、`crate::error::Finding` 与 `crate::json::JsonValue`。
// [OUTPUT]: 导出 `MatrixValidationStats`、`MatrixGroup`、`collect_matrix_items`、`validate_acceptance_matrix`、`extract_registered_error_codes`、`scan_error_code_refs`、`extract_registered_datasets`、`validate_alias_dataset_refs`、`str_field`、`put_counts` 与 `rel`。
// [POS]: `guds-validator` 的契约矩阵、错误码表、数据集与别名引用解析校验底层，仅单向依赖 `crate::error` 与 `crate::json`，供 `crate::registry` 与 `crate::release` 消费。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 验收矩阵、错误码表、数据集与别名注册表解析校验子模块。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::Finding;
use crate::json::JsonValue;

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

pub(crate) fn extract_registered_error_codes(doc: &JsonValue) -> BTreeSet<String> {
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

pub(crate) fn scan_error_code_refs(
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

pub(crate) fn extract_registered_datasets(doc: &JsonValue) -> BTreeSet<String> {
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

pub(crate) fn validate_alias_dataset_refs(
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
