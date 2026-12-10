//! GUDS 证据回执校验与新鲜度门禁引擎。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json` 与 `crate::read_json_file`，校验 `ci-check-evidence/v1` 证据回执文件或契约证据预检夹具。
//! [OUTPUT]: 导出 `check_evidence`，执行缺证必拒、必填字段、五态枚举、`STALE` 映射与 `expires_at` 过期窗口校验。
//! [POS]: `guds-validator` 的证据完备性与新鲜度校验核心引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// `ci-check-evidence/v1` 允许的顶层五态枚举。
const ALLOWED_RESULTS: &[&str] = &["PASS", "FAIL", "BLOCKED", "INCONCLUSIVE", "NOT_APPLICABLE"];

/// 契约目录中默认的证据预检夹具文件名。
const EVIDENCE_FIXTURES_FILE: &str = "guds-evidence-fixtures-v1.json";

/// 校验 GUDS 验证证据回执文件或契约证据预检夹具。
///
/// 规则：
/// - 若 `require_evidence` 为真且未传 `evidence_file`，报 `GUDS.EVIDENCE.MISSING`；
/// - 若 `evidence_file` 指定路径不存在，报内容发现 `GUDS.EVIDENCE.MISSING`（不返回 `ToolError`）；
/// - 若 `evidence_file` 存在，校验 `schema == "ci-check-evidence/v1"`、必填字段、五态枚举、
///   `STALE` 映射不变量及 `expires_at < now_utc` 过期检测；
/// - 若未传 `evidence_file` 且非 `require_evidence`，校验 `contracts_dir/guds-evidence-fixtures-v1.json`。
///
/// # Errors
///
/// 当已存在的证据文件或夹具文件为符号链接、无法读取或不是合法 JSON 时返回 `ToolError`。
pub fn check_evidence(
    root: &Path,
    evidence_file: Option<&Path>,
    contracts_dir: &Path,
    require_evidence: bool,
    now_utc: Option<&str>,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let mut findings = Vec::new();
    let mut summary = BTreeMap::new();
    summary.insert(
        "require_evidence".to_string(),
        JsonValue::Bool(require_evidence),
    );

    if let Some(ev_path) = evidence_file {
        summary.insert(
            "mode".to_string(),
            JsonValue::Str("evidence_file".to_string()),
        );
        let file_rel = rel_display(root, ev_path);

        if matches!(fs::symlink_metadata(ev_path), Err(ref e) if e.kind() == ErrorKind::NotFound) {
            findings.push(Finding::new(
                "GUDS.EVIDENCE.MISSING",
                &file_rel,
                "evidence_file",
                format!("指定的证据文件不存在：{file_rel}"),
            ));
            summary.insert(
                "finding_count".to_string(),
                JsonValue::Int(i64::try_from(findings.len()).unwrap_or(i64::MAX)),
            );
            return Ok((findings, JsonValue::Object(summary)));
        }

        let doc = crate::read_json_file(ev_path)?;
        validate_evidence_receipt(&doc, &file_rel, "", now_utc, &mut findings);

        if let Some(res) = doc.get("result").and_then(JsonValue::as_str) {
            summary.insert("result".to_string(), JsonValue::Str(res.to_string()));
        }
        summary.insert(
            "finding_count".to_string(),
            JsonValue::Int(i64::try_from(findings.len()).unwrap_or(i64::MAX)),
        );
        return Ok((findings, JsonValue::Object(summary)));
    }

    if require_evidence {
        summary.insert(
            "mode".to_string(),
            JsonValue::Str("missing_required".to_string()),
        );
        findings.push(Finding::new(
            "GUDS.EVIDENCE.MISSING",
            "evidence",
            "evidence_file",
            "已要求强校验验证证据（--require-evidence），但未提供 --evidence-file",
        ));
        summary.insert(
            "finding_count".to_string(),
            JsonValue::Int(i64::try_from(findings.len()).unwrap_or(i64::MAX)),
        );
        return Ok((findings, JsonValue::Object(summary)));
    }

    summary.insert("mode".to_string(), JsonValue::Str("fixtures".to_string()));
    let fixtures_path = contracts_dir.join(EVIDENCE_FIXTURES_FILE);
    let fixtures_rel = rel_display(root, &fixtures_path);

    if matches!(fs::symlink_metadata(&fixtures_path), Err(ref e) if e.kind() == ErrorKind::NotFound)
    {
        findings.push(Finding::new(
            "GUDS.EVIDENCE.MISSING",
            &fixtures_rel,
            EVIDENCE_FIXTURES_FILE,
            format!("缺失契约证据预检夹具文件：{EVIDENCE_FIXTURES_FILE}"),
        ));
        summary.insert(
            "finding_count".to_string(),
            JsonValue::Int(i64::try_from(findings.len()).unwrap_or(i64::MAX)),
        );
        return Ok((findings, JsonValue::Object(summary)));
    }

    let doc = crate::read_json_file(&fixtures_path)?;
    let checked_fixtures = validate_evidence_fixtures(&doc, &fixtures_rel, &mut findings);
    summary.insert(
        "checked_fixtures".to_string(),
        JsonValue::Int(i64::try_from(checked_fixtures).unwrap_or(i64::MAX)),
    );
    summary.insert(
        "finding_count".to_string(),
        JsonValue::Int(i64::try_from(findings.len()).unwrap_or(i64::MAX)),
    );
    Ok((findings, JsonValue::Object(summary)))
}

/// 校验单条 `ci-check-evidence/v1` 证据回执对象。
fn validate_evidence_receipt(
    doc: &JsonValue,
    file_rel: &str,
    path_prefix: &str,
    now_utc: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    if doc.as_object().is_none() {
        findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            join_path(path_prefix, "$"),
            "证据回执根节点必须为 JSON 对象",
        ));
        return;
    }

    match doc.get("schema").and_then(JsonValue::as_str) {
        Some("ci-check-evidence/v1") => {}
        Some(other) => findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            join_path(path_prefix, "schema"),
            format!("证据回执 schema 非法：{other}，期望 ci-check-evidence/v1"),
        )),
        None => findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            join_path(path_prefix, "schema"),
            "证据回执缺失必填字符串字段 schema",
        )),
    }

    for field in ["check_id", "started_at", "finished_at"] {
        let valid = doc
            .get(field)
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !valid {
            findings.push(Finding::new(
                "GUDS.EVIDENCE.INVALID",
                file_rel,
                join_path(path_prefix, field),
                format!("证据回执缺失必填非空字符串字段 {field}"),
            ));
        }
    }

    let exit_code = doc.get("exit_code").and_then(JsonValue::as_i64);
    if exit_code.is_none() {
        findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            join_path(path_prefix, "exit_code"),
            "证据回执缺失必填整数字段 exit_code",
        ));
    }

    let result_str = doc
        .get("result")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match result_str {
        Some(res) if ALLOWED_RESULTS.contains(&res) => {}
        Some(res) => findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            join_path(path_prefix, "result"),
            format!(
                "证据顶层 result 值非法：{res}，仅允许五态 PASS/FAIL/BLOCKED/INCONCLUSIVE/NOT_APPLICABLE"
            ),
        )),
        None => findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            join_path(path_prefix, "result"),
            "证据回执缺失必填字段 result",
        )),
    }

    let summary_obj = doc.get("summary");
    let freshness = summary_obj
        .and_then(|s| s.get("guds_freshness_status"))
        .and_then(JsonValue::as_str)
        .map(str::trim);
    let expires_at = doc
        .get("expires_at")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let valid_until = summary_obj
        .and_then(|s| s.get("valid_until"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if freshness == Some("STALE") {
        if result_str != Some("FAIL") || exit_code != Some(1) {
            findings.push(Finding::new(
                "GUDS.EVIDENCE.INVALID",
                file_rel,
                join_path(path_prefix, "summary.guds_freshness_status"),
                "summary.guds_freshness_status 为 STALE 时，顶层 result 必须为 FAIL 且 exit_code 必须为 1",
            ));
        }
        if let (Some(exp), Some(vu)) = (expires_at, valid_until) {
            if exp != vu {
                findings.push(Finding::new(
                    "GUDS.EVIDENCE.STALE",
                    file_rel,
                    join_path(path_prefix, "expires_at"),
                    format!("STALE 映射中 expires_at（{exp}）与 summary.valid_until（{vu}）不一致"),
                ));
            }
        }
    }

    if let Some(now) = now_utc.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(exp) = expires_at.or(valid_until) {
            if normalize_utc_iso(exp) < normalize_utc_iso(now) {
                findings.push(Finding::new(
                    "GUDS.EVIDENCE.STALE",
                    file_rel,
                    join_path(path_prefix, "expires_at"),
                    format!("证据已过期：expires_at（{exp}）早于当前参考时间（{now}）"),
                ));
            }
        }
    }
}

/// 校验契约目录中的 `guds-evidence-fixtures-v1.json` 夹具集合及正反例极性。
fn validate_evidence_fixtures(
    doc: &JsonValue,
    file_rel: &str,
    findings: &mut Vec<Finding>,
) -> usize {
    if doc.as_object().is_none() {
        findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            "$",
            "证据预检夹具根节点必须为 JSON 对象",
        ));
        return 0;
    }

    let Some(fixtures_val) = doc.get("fixtures") else {
        return 0;
    };
    let Some(fixtures) = fixtures_val.as_array() else {
        findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            "fixtures",
            "证据预检夹具字段 fixtures 必须为数组",
        ));
        return 0;
    };

    let mut checked = 0;
    for (idx, item) in fixtures.iter().enumerate() {
        let Some(evidence) = item.get("evidence") else {
            continue;
        };
        checked += 1;
        let fixture_id = item
            .get("fixture_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown");
        let expected_valid = item
            .get("expected_valid")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let prefix = format!("fixtures[{idx}]({fixture_id})");
        let mut sub_findings = Vec::new();
        validate_evidence_receipt(evidence, file_rel, &prefix, None, &mut sub_findings);

        if expected_valid {
            findings.extend(sub_findings);
        } else if sub_findings.is_empty() {
            findings.push(Finding::new(
                "GUDS.EVIDENCE.INVALID",
                file_rel,
                prefix,
                format!("反例证据夹具 {fixture_id} 预期被拒绝，但未触发任何违规发现"),
            ));
        }
    }
    checked
}

/// 归一化 ISO-8601 UTC 时间戳小数秒位数，保证带/不带毫秒字符串可直接按字典序精确比较。
fn normalize_utc_iso(ts: &str) -> String {
    let Some(body) = ts.strip_suffix('Z') else {
        return ts.to_string();
    };
    if let Some((prefix, frac)) = body.split_once('.') {
        if prefix.len() == 19 && frac.bytes().all(|b| b.is_ascii_digit()) {
            let mut padded = frac.to_string();
            if padded.len() > 9 {
                padded.truncate(9);
            }
            while padded.len() < 9 {
                padded.push('0');
            }
            return format!("{prefix}.{padded}Z");
        }
    } else if body.len() == 19 {
        return format!("{body}.000000000Z");
    }
    ts.to_string()
}

/// 拼接可选前缀与字段定位路径。
fn join_path(prefix: &str, field: &str) -> String {
    if prefix.is_empty() {
        field.to_string()
    } else {
        format!("{prefix}.{field}")
    }
}

/// 将路径规范化为相对工作区根的 POSIX 展示字符串。
fn rel_display(root: &Path, target: &Path) -> String {
    let shown = target.strip_prefix(root).unwrap_or(target);
    shown.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_utc_iso_compares_with_and_without_millis() {
        assert_eq!(
            normalize_utc_iso("2026-12-10T00:00:00Z"),
            normalize_utc_iso("2026-12-10T00:00:00.000Z")
        );
        assert!(
            normalize_utc_iso("2026-12-09T23:59:59.999Z")
                < normalize_utc_iso("2026-12-10T00:00:00Z")
        );
    }
}
