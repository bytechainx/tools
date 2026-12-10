// [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::probe_optional_path`、`crate::read_json_file`、`crate::registry_parse` 与 `crate::release`，读取 GUDS 契约目录中的注册表、错误码表与验收矩阵 JSON。
// [OUTPUT]: 导出 `check_registry_and_contracts`，重导出 `check_release_readiness`，编排契约文件存在性、核心表形态与跨文件错误码/别名引用校验。
// [POS]: `guds-validator` 的契约完整性与跨文件引用一致性校验门面，单向委托 `crate::registry_parse` 执行解析规则并重导出 `crate::release`。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 契约注册表校验引擎与发布预检兼容门面。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;
use crate::registry_parse::{
    extract_registered_datasets, extract_registered_error_codes, put_counts, rel,
    scan_error_code_refs, validate_acceptance_matrix, validate_alias_dataset_refs,
};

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
