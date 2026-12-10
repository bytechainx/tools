// [INPUT]: 依赖 `crate::error`、`crate::evidence_checks`、`crate::json`、`crate::time_parse`、`crate::probe_optional_path` 与 `crate::read_json_file`，读取 `ci-check-evidence/v1` 证据回执、投影清单或预检夹具文件。
// [OUTPUT]: 导出 `check_evidence` 与 `check_evidence_with_digest`，编排缺证必拒、清单摘要加载、预检夹具批校验并委托单条回执规则检查。
// [POS]: `guds-validator` 的证据完备性与新鲜度校验编排门面，单向委托 `crate::evidence_checks` 执行核心回执规则。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 证据回执校验与新鲜度门禁引擎。

use std::collections::BTreeMap;
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::evidence_checks::{
    non_empty_str, validate_evidence_receipt, ReceiptCtx, ReceiptMode, CODE_INVALID,
};
use crate::json::JsonValue;
use crate::time_parse::{current_utc_ns, parse_now_arg};

const EVIDENCE_FIXTURES_FILE: &str = "guds-evidence-fixtures-v1.json";
const PROJECTION_MANIFEST_FILE: &str = "projection-manifest.json";
const CODE_MISSING: &str = "GUDS.EVIDENCE.MISSING";

/// 校验 GUDS 验证证据回执文件或契约证据预检夹具。
///
/// 实盘模式（`--evidence-file`）强制 `schema == "ci-check-evidence/v1"`、必填字段、至少一个合法提交 SHA、
/// 合法精确五态、仅 `result == "PASS"` 且 `exit_code == 0` 放行、多过期时间一致性与晚于 `finished_at` 校验、
/// `summary.contract_digest` 与工作区 `projection-manifest.json` 摘要一致校验、`STALE` 映射及未过期窗口校验；
/// 未传 `evidence_file` 且非 `require_evidence` 时校验 `contracts_dir/guds-evidence-fixtures-v1.json`。
///
/// # Errors
///
/// 当 `now_utc` 非合法 RFC 3339 时间戳或系统时钟异常时返回 `ToolError::InvalidArg`；
/// 当已存在的证据文件、投影清单或夹具文件为符号链接、无法读取或不是合法 JSON 时返回 `ToolError`。
pub fn check_evidence(
    root: &Path,
    evidence_file: Option<&Path>,
    contracts_dir: &Path,
    require_evidence: bool,
    now_utc: Option<&str>,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    check_evidence_with_digest(
        root,
        evidence_file,
        contracts_dir,
        require_evidence,
        now_utc,
        None,
    )
}

/// 校验 GUDS 验证证据回执文件，支持显式传入期望契约摘要（未传入时自动从 `contracts_dir/projection-manifest.json` 读取）。
///
/// # Errors
///
/// 当 `now_utc` 非合法 RFC 3339 时间戳或系统时钟异常时返回 `ToolError::InvalidArg`；
/// 当证据文件、投影清单或夹具文件为符号链接、无法读取或不是合法 JSON 时返回 `ToolError`。
pub fn check_evidence_with_digest(
    root: &Path,
    evidence_file: Option<&Path>,
    contracts_dir: &Path,
    require_evidence: bool,
    now_utc: Option<&str>,
    expected_contract_digest: Option<&str>,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let explicit_now_ns = match now_utc {
        Some(raw) => Some(parse_now_arg(raw)?),
        None => None,
    };
    let mut findings = Vec::new();
    let mut summary =
        BTreeMap::from([("require_evidence".into(), JsonValue::Bool(require_evidence))]);

    if let Some(ev_path) = evidence_file {
        summary.insert("mode".into(), JsonValue::Str("evidence_file".into()));
        let file_rel = rel_display(root, ev_path);
        if !crate::probe_optional_path(ev_path)? {
            let msg = format!("指定的证据文件不存在：{file_rel}");
            return Ok(finish_missing(summary, &file_rel, "$.evidence_file", msg));
        }
        let now_ns = match explicit_now_ns {
            Some(ns) => ns,
            None => current_utc_ns()?,
        };
        let manifest_digest = match expected_contract_digest
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(d) => Some(d.to_string()),
            None => load_manifest_contract_digest(contracts_dir)?,
        };
        let doc = crate::read_json_file(ev_path)?;
        let ctx = ReceiptCtx {
            file_rel: &file_rel,
            path_prefix: "$",
            mode: ReceiptMode::EnforceGate,
            now_ns: Some(now_ns),
            expected_contract_digest: manifest_digest.as_deref(),
        };
        validate_evidence_receipt(&doc, ctx, &mut findings);
        if let Some(res) = doc.get("result").and_then(JsonValue::as_str) {
            summary.insert("result".into(), JsonValue::Str(res.to_string()));
        }
        insert_count(&mut summary, "finding_count", findings.len());
        return Ok((findings, JsonValue::Object(summary)));
    }

    if require_evidence {
        summary.insert("mode".into(), JsonValue::Str("missing_required".into()));
        let msg = "已要求强校验验证证据（--require-evidence），但未提供 --evidence-file";
        return Ok(finish_missing(summary, "evidence", "$.evidence_file", msg));
    }

    summary.insert("mode".into(), JsonValue::Str("fixtures".into()));
    let fixtures_path = contracts_dir.join(EVIDENCE_FIXTURES_FILE);
    let fixtures_rel = rel_display(root, &fixtures_path);
    if !crate::probe_optional_path(&fixtures_path)? {
        let msg = format!("缺失契约证据预检夹具文件：{EVIDENCE_FIXTURES_FILE}");
        return Ok(finish_missing(
            summary,
            &fixtures_rel,
            EVIDENCE_FIXTURES_FILE,
            msg,
        ));
    }
    let doc = crate::read_json_file(&fixtures_path)?;
    let checked = validate_evidence_fixtures(&doc, &fixtures_rel, &mut findings);
    insert_count(&mut summary, "checked_fixtures", checked);
    insert_count(&mut summary, "finding_count", findings.len());
    Ok((findings, JsonValue::Object(summary)))
}

fn finish_missing(
    mut summary: BTreeMap<String, JsonValue>,
    file: &str,
    path: &str,
    msg: impl Into<String>,
) -> (Vec<Finding>, JsonValue) {
    let findings = vec![Finding::new(CODE_MISSING, file, path, msg)];
    insert_count(&mut summary, "finding_count", findings.len());
    (findings, JsonValue::Object(summary))
}

fn load_manifest_contract_digest(contracts_dir: &Path) -> Result<Option<String>, ToolError> {
    let manifest_path = contracts_dir.join(PROJECTION_MANIFEST_FILE);
    if !crate::probe_optional_path(&manifest_path)? {
        return Ok(None);
    }
    let doc = crate::read_json_file(&manifest_path)?;
    Ok(non_empty_str(doc.get("source_contract_digest"))
        .or_else(|| non_empty_str(doc.get("contract_digest")))
        .map(ToString::to_string))
}

fn validate_evidence_fixtures(
    doc: &JsonValue,
    file_rel: &str,
    findings: &mut Vec<Finding>,
) -> usize {
    let push_err = |out: &mut Vec<Finding>, path: String, msg: String| {
        out.push(Finding::new(CODE_INVALID, file_rel, path, msg));
    };
    if doc.as_object().is_none() {
        push_err(
            findings,
            "$".into(),
            "证据预检夹具根节点必须为 JSON 对象".into(),
        );
        return 0;
    }
    let Some(fixtures) = doc.get("fixtures").and_then(JsonValue::as_array) else {
        push_err(
            findings,
            "$.fixtures".into(),
            "证据预检夹具缺失合法的 fixtures 数组".into(),
        );
        return 0;
    };
    if fixtures.is_empty() {
        push_err(
            findings,
            "$.fixtures".into(),
            "证据预检夹具 fixtures 数组不能为空".into(),
        );
        return 0;
    }
    let mut checked = 0;
    for (idx, item) in fixtures.iter().enumerate() {
        let Some(evidence) = item.get("evidence") else {
            let msg = format!("证据预检夹具条目 [{idx}] 缺失 evidence 对象");
            push_err(findings, format!("$.fixtures[{idx}].evidence"), msg);
            continue;
        };
        checked += 1;
        let fid = non_empty_str(item.get("fixture_id")).unwrap_or("unknown");
        let expected_valid = item
            .get("expected_valid")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let expected_code = non_empty_str(item.get("expected_error_code"));
        let prefix = format!("$.fixtures[{idx}]({fid})");
        let ctx = ReceiptCtx {
            file_rel,
            path_prefix: &prefix,
            mode: ReceiptMode::FixtureSchema,
            now_ns: None,
            expected_contract_digest: None,
        };
        let mut sub = Vec::new();
        validate_evidence_receipt(evidence, ctx, &mut sub);
        if expected_valid {
            findings.extend(sub);
        } else if sub.is_empty() {
            let msg = format!("反例证据夹具 {fid} 预期被拒绝，但未触发任何违规发现");
            push_err(findings, prefix, msg);
        } else if let Some(req_code) = expected_code {
            if !sub.iter().any(|f| f.code == req_code) {
                let msg = format!("反例证据夹具 {fid} 期望命中错误码 {req_code}，但实际未命中");
                push_err(findings, prefix, msg);
            }
        }
    }
    checked
}

fn insert_count(map: &mut BTreeMap<String, JsonValue>, key: &str, count: usize) {
    map.insert(
        key.to_string(),
        JsonValue::Int(i64::try_from(count).unwrap_or(i64::MAX)),
    );
}

fn rel_display(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/")
}
