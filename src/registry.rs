//! GUDS 契约注册表校验与发布就绪度预检引擎。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::probe_optional_path` 与 `crate::read_json_file`，读取 GUDS 契约目录中的注册表、错误码表与验收矩阵 JSON。
//! [OUTPUT]: 导出 `check_registry_and_contracts` 与 `check_release_readiness`，输出结构化发现项列表与确定性汇总 JSON。
//! [POS]: `guds-validator` 的契约完整性、跨文件引用一致性与发布预检核心引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::{BTreeMap, BTreeSet};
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

/// 验收矩阵必需条目总数（`AC-001..AC-020` 共 20 项 + `GATE-L0..GATE-L9` 共 10 项）。
const REQUIRED_MATRIX_COUNT: usize = 30;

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

/// 读取验收矩阵并评估 GUDS 发布就绪度。
///
/// 强制核对 `schema_version == 1`、AC-17 卫生检查、顶层 `status`（允许 `READY`/`PASS`/`RELEASED` 或省略）、
/// 顶层 `real_consumer_slice` 非 `BLOCKED*`、全部 30 个必需条目无缺无重无未知且全 `PASS`，
/// 以及每个 `PASS` 条目均具备非空 `evidence_refs` 数组与非空字符串 `approval_ref`：
/// - 满足全部条件时返回 `status = "READY"`、`summary.readiness = "READY"` 与空 `findings`；
/// - 否则无论 `advisory` 取值如何，始终诚实返回 `status = "NOT_READY"`、`summary.readiness = "NOT_READY"` 并保留全部 `findings`（退出码 `0`/`1` 由上层依据 `advisory` 决定）。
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
    let matrix_rel = rel(root, &matrix_path);
    let matrix_doc = crate::read_json_file(&matrix_path)?;

    let mut findings = Vec::new();
    // 规则 1：schema_version != 1
    if matrix_doc.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        findings.push(Finding::new(
            "GUDS.RELEASE.NOT_READY",
            &matrix_rel,
            "$.schema_version",
            "验收矩阵 schema_version 必须为 1",
        ));
    }
    // 规则 2：顶层 status 存在且不在 ["READY", "PASS", "RELEASED"]
    check_top_level_status(&matrix_doc, &matrix_rel, &mut findings);
    // 规则 3：顶层 real_consumer_slice 为字符串且以 "BLOCKED" 开头
    if let Some(slice_state) = matrix_doc
        .get("real_consumer_slice")
        .and_then(JsonValue::as_str)
    {
        if slice_state.trim().starts_with("BLOCKED") {
            findings.push(Finding::new(
                "GUDS.RELEASE.NOT_READY",
                &matrix_rel,
                "$.real_consumer_slice",
                format!("验收矩阵顶层 real_consumer_slice 处于阻断状态：{slice_state}"),
            ));
        }
    }
    // AC-17 卫生检查
    scan_matrix_ac17_hygiene(&matrix_doc, &matrix_rel, "$", &mut findings);

    let stats = validate_acceptance_matrix(&matrix_doc, &matrix_rel, &mut findings);
    let items = collect_matrix_items(&matrix_doc);
    let counts = count_matrix_statuses(&items, &matrix_rel, &mut findings);
    let total = items.len();

    // 规则 4：任意必填条目未 PASS（或缺失/重复/未知/数量不符）-> 汇总 1 条 GUDS.RELEASE.NOT_READY ($.items)
    if total != REQUIRED_MATRIX_COUNT
        || counts.pass != REQUIRED_MATRIX_COUNT
        || counts.not_run > 0
        || counts.fail > 0
        || counts.blocked > 0
        || counts.other > 0
        || stats.missing_required > 0
        || stats.duplicate_ids > 0
        || stats.unknown_ids > 0
    {
        findings.push(Finding::new(
            "GUDS.RELEASE.NOT_READY",
            &matrix_rel,
            "$.items",
            format!(
                "发布预检存在未通过或异常必填条目：共 {total} 项（要求严格 {REQUIRED_MATRIX_COUNT} 项），PASS={}，NOT_RUN={}，FAIL={}，BLOCKED={}，OTHER={}，缺失必需项={}，重复ID={}，未知ID={}",
                counts.pass, counts.not_run, counts.fail, counts.blocked, counts.other,
                stats.missing_required, stats.duplicate_ids, stats.unknown_ids,
            ),
        ));
    }

    // 规则 5：任意 PASS 条目缺少非空 evidence_refs 或非空字符串 approval_ref -> $.items[<id>]
    check_pass_items_evidence(&items, &matrix_rel, &mut findings);

    let readiness = if findings.is_empty() {
        "READY"
    } else {
        "NOT_READY"
    };
    let summary = build_release_summary(readiness, advisory, total, &counts, &stats);
    Ok((String::from(readiness), findings, summary))
}

#[derive(Default)]
struct StatusCounts {
    pass: usize,
    not_run: usize,
    fail: usize,
    blocked: usize,
    other: usize,
}

struct MatrixValidationStats {
    total_items: usize,
    missing_required: usize,
    duplicate_ids: usize,
    unknown_ids: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatrixGroup {
    Any,
    Ac,
    Gate,
}

fn count_matrix_statuses(
    items: &[(MatrixGroup, &JsonValue)],
    matrix_rel: &str,
    findings: &mut Vec<Finding>,
) -> StatusCounts {
    let mut counts = StatusCounts::default();
    for (idx, (_, item)) in items.iter().enumerate() {
        let id = str_field(item, "id")
            .or_else(|| str_field(item, "item_id"))
            .unwrap_or("");
        let raw_status = item.get("status").and_then(JsonValue::as_str);
        match raw_status.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
            Some("PASS") => counts.pass += 1,
            Some("NOT_RUN") => counts.not_run += 1,
            Some("FAIL") => counts.fail += 1,
            Some("BLOCKED") => counts.blocked += 1,
            other => {
                counts.other += 1;
                let loc = if id.is_empty() {
                    format!("$.items[{idx}].status")
                } else {
                    format!("$.items.{id}.status")
                };
                let shown = other.unwrap_or("<缺失或非字符串>");
                findings.push(Finding::new(
                    "GUDS.MATRIX.INVALID_STATUS",
                    matrix_rel,
                    loc,
                    format!("验收矩阵条目状态非法：{shown}（仅允许 PASS/NOT_RUN/FAIL/BLOCKED）"),
                ));
            }
        }
    }
    counts
}

fn check_top_level_status(doc: &JsonValue, file: &str, findings: &mut Vec<Finding>) {
    let Some(raw) = doc.get("status") else {
        return;
    };
    if matches!(raw, JsonValue::Null) {
        return;
    }
    match raw
        .as_str()
        .map(|s| s.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("READY" | "PASS" | "RELEASED") => {}
        Some(other) if !other.is_empty() => findings.push(Finding::new(
            "GUDS.RELEASE.NOT_READY",
            file,
            "$.status",
            format!("验收矩阵顶层 status 未就绪：{other}（仅允许 READY / PASS / RELEASED 或省略）"),
        )),
        _ => findings.push(Finding::new(
            "GUDS.RELEASE.NOT_READY",
            file,
            "$.status",
            "验收矩阵顶层 status 必须为 READY / PASS / RELEASED 或省略",
        )),
    }
}

fn check_pass_items_evidence(
    items: &[(MatrixGroup, &JsonValue)],
    file: &str,
    findings: &mut Vec<Finding>,
) {
    for (idx, (_, item)) in items.iter().enumerate() {
        let is_pass = item
            .get("status")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("PASS"));
        if !is_pass {
            continue;
        }
        let id = str_field(item, "id")
            .or_else(|| str_field(item, "item_id"))
            .map_or_else(|| idx.to_string(), ToString::to_string);
        let has_ev = item
            .get("evidence_refs")
            .and_then(JsonValue::as_array)
            .is_some_and(|arr| {
                !arr.is_empty()
                    && arr
                        .iter()
                        .all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
            });
        let has_approval = str_field(item, "approval_ref").is_some();
        if !has_ev || !has_approval {
            let detail = match (has_ev, has_approval) {
                (false, false) => "缺少非空 evidence_refs 数组与非空字符串 approval_ref",
                (false, true) => "缺少非空 evidence_refs 数组",
                _ => "缺少非空字符串 approval_ref",
            };
            findings.push(Finding::new(
                "GUDS.RELEASE.NOT_READY",
                file,
                format!("$.items[{id}]"),
                format!("验收矩阵已通过条目 {id} {detail}，不得放行发布"),
            ));
        }
    }
}

fn scan_matrix_ac17_hygiene(val: &JsonValue, file: &str, path: &str, findings: &mut Vec<Finding>) {
    match val {
        JsonValue::Str(s) => check_ac17_text(s, file, path, findings),
        JsonValue::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                scan_matrix_ac17_hygiene(item, file, &format!("{path}[{idx}]"), findings);
            }
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                let next = format!("{path}.{k}");
                check_ac17_text(k, file, &next, findings);
                scan_matrix_ac17_hygiene(v, file, &next, findings);
            }
        }
        _ => {}
    }
}

fn check_ac17_text(text: &str, file: &str, path: &str, findings: &mut Vec<Finding>) {
    if let Some(issue) = find_matrix_issue_ref(text) {
        findings.push(Finding::new(
            "GUDS.HYGIENE.ISSUE_REF",
            file,
            path,
            format!("违反 AC-17 卫生规范：验收矩阵禁止引用外部 GitHub Issue/PR（{issue}）"),
        ));
    }
    if has_local_ignored_path(text) {
        findings.push(Finding::new(
            "GUDS.HYGIENE.IGNORED_PATH",
            file,
            path,
            "违反 AC-17 卫生规范：验收矩阵禁止引用 .local/ 忽略路径",
        ));
    }
}

fn find_matrix_issue_ref(text: &str) -> Option<&str> {
    let b = text.as_bytes();
    let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let is_slug = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'/');
    let mut cur = 0;
    while let Some(off) = text[cur..].find("github.com/") {
        let host = cur + off;
        let url_start = if text[..host].ends_with("https://") {
            Some(host - 8)
        } else if text[..host].ends_with("http://") {
            Some(host - 7)
        } else {
            None
        };
        if let Some(us) = url_start {
            let rest = &text[host + 11..];
            if let Some(pos) = rest.find("/issues/").or_else(|| rest.find("/pull/")) {
                let kind_len = if rest[pos..].starts_with("/issues/") {
                    8
                } else {
                    6
                };
                let slug = &rest[..pos];
                let slug_ok = slug.split_once('/').is_some_and(|(o, r)| {
                    !o.is_empty() && !r.is_empty() && !r.contains('/') && slug.bytes().all(is_slug)
                });
                let tail = &rest[pos + kind_len..];
                let d = tail.bytes().take_while(u8::is_ascii_digit).count();
                if slug_ok && d > 0 && !tail.as_bytes().get(d).is_some_and(|&c| is_word(c)) {
                    return text.get(us..host + 11 + pos + kind_len + d);
                }
            }
        }
        cur = host + 11;
    }
    for (i, &ch) in b.iter().enumerate() {
        if ch != b'#' {
            continue;
        }
        let d = b[i + 1..]
            .iter()
            .take_while(|&&c| c.is_ascii_digit())
            .count();
        let end = i + 1 + d;
        if d == 0 || b.get(end).is_some_and(|&c| is_word(c)) {
            continue;
        }
        let mut s = i;
        while s > 0 && is_slug(b[s - 1]) {
            s -= 1;
        }
        let prefix = &text[s..i];
        if prefix
            .split_once('/')
            .is_some_and(|(o, r)| !o.is_empty() && !r.is_empty() && !r.contains('/'))
            || prefix == "workspace"
        {
            return text.get(s..end);
        }
        if (i == 0 || !is_slug(b[i - 1])) && !has_skip_prefix(&text[..i]) {
            return text.get(i..end);
        }
    }
    None
}

fn has_skip_prefix(before: &str) -> bool {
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
        lower.strip_suffix(kw).is_some_and(|r| {
            !r.as_bytes()
                .last()
                .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
        })
    })
}

fn has_local_ignored_path(text: &str) -> bool {
    let norm = text.replace('\\', "/");
    let b = norm.as_bytes();
    let mut cur = 0;
    while let Some(off) = norm[cur..].find(".local") {
        let pos = cur + off;
        let end = pos + 6;
        if (pos == 0 || !b[pos - 1].is_ascii_alphanumeric()) && (end == b.len() || b[end] == b'/') {
            return true;
        }
        cur = end;
    }
    false
}

fn build_release_summary(
    readiness: &str,
    advisory: bool,
    total: usize,
    counts: &StatusCounts,
    stats: &MatrixValidationStats,
) -> JsonValue {
    let mut summary = BTreeMap::new();
    summary.insert("readiness".into(), JsonValue::Str(readiness.to_string()));
    summary.insert("advisory".into(), JsonValue::Bool(advisory));
    put_counts(
        &mut summary,
        &[
            ("total_count", total),
            ("pass_count", counts.pass),
            ("not_run_count", counts.not_run),
            ("fail_count", counts.fail),
            ("blocked_count", counts.blocked),
            ("other_count", counts.other),
            ("missing_required_count", stats.missing_required),
            ("duplicate_id_count", stats.duplicate_ids),
            ("unknown_id_count", stats.unknown_ids),
        ],
    );
    JsonValue::Object(summary)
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

fn collect_matrix_items(doc: &JsonValue) -> Vec<(MatrixGroup, &JsonValue)> {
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

fn validate_acceptance_matrix(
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
    fn release_readiness_enforces_five_not_ready_rules_and_ac17() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("guds-registry-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let matrix = dir.join("acceptance-matrix.json");
        let build = |extra_top: &str, ac1_ev: &str| {
            let ac = (1..=20).map(|n| {
                let tail = if n == 1 {
                    ac1_ev
                } else {
                    r#","evidence_refs":["ev:1"],"approval_ref":"DDR-057""#
                };
                format!("{{\"id\":\"AC-{n:03}\",\"status\":\"PASS\"{tail}}}")
            });
            let gates = (0..=9).map(|n| format!("{{\"id\":\"GATE-L{n}\",\"status\":\"PASS\",\"evidence_refs\":[\"ev:1\"],\"approval_ref\":\"DDR-057\"}}"));
            format!(
                "{{{extra_top}\"items\":[{}]}}",
                ac.chain(gates).collect::<Vec<_>>().join(",")
            )
        };
        std::fs::write(
            &matrix,
            build(
                r#""schema_version":1,"status":"RELEASED","#,
                r#","evidence_refs":["ev:1"],"approval_ref":"DDR-057""#,
            ),
        )
        .map_err(|e| e.to_string())?;
        let (st, f, _) = check_release_readiness(&dir, &dir, false).map_err(|e| e.to_string())?;
        if st != "READY" || !f.is_empty() {
            return Err(format!("完整矩阵应 READY，实际=({st}, {f:?})"));
        }
        std::fs::write(&matrix, build(r#""schema_version":2,"status":"IN_PROGRESS","real_consumer_slice":"BLOCKED_NO_CONSUMER","note":"see ZoneCNH/workspace#123 .local/x","#, "")).map_err(|e| e.to_string())?;
        let (st2, f2, _) = check_release_readiness(&dir, &dir, true).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(&dir);
        if st2 != "NOT_READY" {
            return Err(format!("违规矩阵在 advisory 下仍须 NOT_READY，实际={st2}"));
        }
        for p in [
            "$.schema_version",
            "$.status",
            "$.real_consumer_slice",
            "$.items[AC-001]",
        ] {
            if !f2
                .iter()
                .any(|x| x.code == "GUDS.RELEASE.NOT_READY" && x.path == p)
            {
                return Err(format!("缺少规则命中 {p}：{f2:?}"));
            }
        }
        if !f2.iter().any(|x| x.code == "GUDS.HYGIENE.ISSUE_REF")
            || !f2.iter().any(|x| x.code == "GUDS.HYGIENE.IGNORED_PATH")
        {
            return Err(format!("须检出 AC-17 Issue 与 .local 违规：{f2:?}"));
        }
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
