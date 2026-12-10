//! GUDS 契约注册表校验与发布就绪度预检引擎。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json` 与 `crate::read_json_file`，读取 GUDS 契约目录中的注册表、错误码表与验收矩阵 JSON。
//! [OUTPUT]: 导出 `check_registry_and_contracts` 与 `check_release_readiness`，输出结构化发现项列表与确定性汇总 JSON。
//! [POS]: `guds-validator` 的契约完整性、跨文件引用一致性与发布预检核心引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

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
        if matches!(fs::symlink_metadata(&full), Err(ref e) if e.kind() == ErrorKind::NotFound) {
            missing_files += 1;
            findings.push(Finding::new(
                "GUDS.REGISTRY.MISSING_FILE",
                rel(root, &full),
                name,
                format!("缺失必需契约文件：{name}"),
            ));
        } else {
            parsed.insert(name, crate::read_json_file(&full)?);
        }
    }

    let matrix_items = parsed.get("acceptance-matrix.json").map_or(0, |doc| {
        let r = rel(root, &contracts_dir.join("acceptance-matrix.json"));
        validate_acceptance_matrix(doc, &r, &mut findings)
    });

    let mut reg_codes = BTreeSet::new();
    if let Some(err_doc) = parsed.get("lifecycle-lineage-quality-error.json") {
        reg_codes = extract_registered_error_codes(err_doc);
        for (&name, doc) in &parsed {
            if name != "lifecycle-lineage-quality-error.json" {
                let r = rel(root, &contracts_dir.join(name));
                scan_error_code_refs(doc, &r, "", &reg_codes, &mut findings);
            }
        }
        for &opt_name in OPTIONAL_SCAN_FILES {
            let opt = contracts_dir.join(opt_name);
            if !matches!(fs::symlink_metadata(&opt), Err(ref e) if e.kind() == ErrorKind::NotFound)
            {
                let doc = crate::read_json_file(&opt)?;
                scan_error_code_refs(&doc, &rel(root, &opt), "", &reg_codes, &mut findings);
            }
        }
    }

    let reg_datasets = parsed
        .get("dataset-registry.json")
        .map(extract_registered_datasets)
        .unwrap_or_default();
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

/// 读取验收矩阵并评估 GUDS 发布就绪度。
///
/// 存在任意非 `PASS` 条目或矩阵为空时，`summary.readiness` 诚实标为 `"NOT_READY"`：
/// 非 `advisory` 模式返回 `status = "NOT_READY"` 并追加 `GUDS.RELEASE.NOT_READY`；
/// `advisory` 模式返回 `status = "PASS"` 供只读观测。
///
/// # Errors
///
/// 当 `acceptance-matrix.json` 缺失、为符号链接或 JSON 非法时返回 `ToolError`。
pub fn check_release_readiness(
    root: &Path,
    contracts_dir: &Path,
    advisory: bool,
) -> Result<(String, Vec<Finding>, JsonValue), ToolError> {
    let matrix_path = contracts_dir.join("acceptance-matrix.json");
    let matrix_doc = crate::read_json_file(&matrix_path)?;
    let items = collect_matrix_items(&matrix_doc);

    let (mut pass, mut not_run, mut fail, mut blocked) = (0usize, 0usize, 0usize, 0usize);
    for item in &items {
        match str_field(item, "status").unwrap_or("") {
            "PASS" => pass += 1,
            "NOT_RUN" => not_run += 1,
            "FAIL" => fail += 1,
            "BLOCKED" => blocked += 1,
            _ => not_run += 1,
        }
    }

    let total = items.len();
    let is_ready = total > 0 && pass == total;
    let readiness = if is_ready { "READY" } else { "NOT_READY" };
    let mut findings = Vec::new();
    let status = if is_ready || advisory {
        String::from("PASS")
    } else {
        let msg = format!(
            "发布预检未就绪：共 {total} 项，PASS={pass}，NOT_RUN={not_run}，FAIL={fail}，BLOCKED={blocked}"
        );
        findings.push(Finding::new(
            "GUDS.RELEASE.NOT_READY",
            rel(root, &matrix_path),
            "acceptance-matrix",
            msg,
        ));
        String::from("NOT_READY")
    };

    let mut summary = BTreeMap::new();
    summary.insert("readiness".into(), JsonValue::Str(readiness.to_string()));
    summary.insert("advisory".into(), JsonValue::Bool(advisory));
    let pairs = [
        ("total_count", total),
        ("pass_count", pass),
        ("not_run_count", not_run),
        ("fail_count", fail),
        ("blocked_count", blocked),
    ];
    put_counts(&mut summary, &pairs);
    Ok((status, findings, JsonValue::Object(summary)))
}

fn collect_matrix_items(doc: &JsonValue) -> Vec<&JsonValue> {
    if let Some(arr) = doc.as_array() {
        return arr.iter().collect();
    }
    ["items", "acceptance_criteria", "gates"]
        .into_iter()
        .filter_map(|k| doc.get(k).and_then(JsonValue::as_array))
        .flatten()
        .collect()
}

fn validate_acceptance_matrix(doc: &JsonValue, file: &str, findings: &mut Vec<Finding>) -> usize {
    let items = collect_matrix_items(doc);
    let mut seen = BTreeSet::new();
    for item in &items {
        if let Some(id) = str_field(item, "id") {
            if !seen.insert(id.to_string()) {
                let (p, m) = (
                    format!("items.{id}"),
                    format!("验收矩阵存在重复条目 ID：{id}"),
                );
                findings.push(Finding::new("GUDS.MATRIX.DUPLICATE_ID", file, p, m));
            }
        }
    }
    for req in (1..=20)
        .map(|i| format!("AC-{i:03}"))
        .chain((0..=9).map(|i| format!("GATE-L{i}")))
    {
        if !seen.contains(&req) {
            let (p, m) = (
                format!("items.{req}"),
                format!("验收矩阵缺失必需条目 ID：{req}"),
            );
            findings.push(Finding::new("GUDS.MATRIX.MISSING_ID", file, p, m));
        }
    }
    items.len()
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
                let c = it
                    .as_str()
                    .or_else(|| str_field(it, "code"))
                    .or_else(|| str_field(it, "id"));
                if let Some(s) = c {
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
        JsonValue::Str(s) => {
            let loc = if path.is_empty() { "$" } else { path };
            for code in extract_guds_codes(s) {
                if !registered.contains(&code) {
                    let m = format!("契约引用了未在错误码表登记的错误码：{code}");
                    findings.push(Finding::new("GUDS.REGISTRY.MISSING_REF", file, loc, m));
                }
            }
        }
        JsonValue::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                scan_error_code_refs(item, file, &format!("{path}[{idx}]"), registered, findings);
            }
        }
        JsonValue::Object(map) => {
            for (key, item) in map {
                let next = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                scan_error_code_refs(item, file, &next, registered, findings);
            }
        }
        _ => {}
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
        for (i, it) in arr.iter().enumerate() {
            if let Some(id) = str_field(it, "dataset_id").filter(|id| !datasets.contains(*id)) {
                let p = format!("{group}[{i}].dataset_id");
                let m = format!("别名注册表引用了未在数据集注册表登记的 dataset_id：{id}");
                findings.push(Finding::new("GUDS.REGISTRY.MISSING_REF", file, p, m));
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

fn extract_guds_codes(s: &str) -> Vec<String> {
    let is_code = |c: u8| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_';
    let is_id = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let b = s.as_bytes();
    let mut found = BTreeSet::new();
    let mut cur = 0;
    while let Some(off) = s[cur..].find("GUDS.") {
        let start = cur + off;
        let s1 = start + 5;
        let p1 = s1 + b[s1..].iter().take_while(|&&c| is_code(c)).count();
        if (start == 0 || !is_id(b[start - 1])) && p1 > s1 && b.get(p1) == Some(&b'.') {
            let s2 = p1 + 1;
            let p2 = s2 + b[s2..].iter().take_while(|&&c| is_code(c)).count();
            let extra = b.get(p2) == Some(&b'.') && b.get(p2 + 1).is_some_and(|&c| is_code(c));
            if p2 > s2 && !b.get(p2).is_some_and(|&c| is_id(c)) && !extra {
                found.insert(s[start..p2].to_string());
                cur = p2;
                continue;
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

fn str_field<'a>(val: &'a JsonValue, key: &str) -> Option<&'a str> {
    val.get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn put_counts(map: &mut BTreeMap<String, JsonValue>, pairs: &[(&str, usize)]) {
    for &(k, v) in pairs {
        map.insert(
            k.to_string(),
            JsonValue::Int(i64::try_from(v).unwrap_or(i64::MAX)),
        );
    }
}

fn rel(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_guds_codes_handles_embedded_and_boundaries() {
        let codes = extract_guds_codes(
            "rejected with GUDS.IDENTITY.CONFLICT. Also GUDS.TYPE.INVALID and MYGUDS.NO.MATCH",
        );
        assert_eq!(codes, vec!["GUDS.IDENTITY.CONFLICT", "GUDS.TYPE.INVALID"]);
        assert!(is_exact_guds_code("GUDS.TIME.PIT_VIOLATION"));
        assert!(!is_exact_guds_code("GUDS.TIME.PIT.EXTRA"));
    }
}
