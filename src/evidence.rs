// [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::time_parse`、`crate::probe_optional_path` 与 `crate::read_json_file`，校验 `ci-check-evidence/v1` 证据回执文件或契约证据预检夹具。
// [OUTPUT]: 导出 `check_evidence` 与 `check_evidence_with_digest`，执行缺证必拒、必填字段、五态枚举、实盘准入、`sha256:` 归一化摘要比对、`STALE` 映射与 RFC 3339 过期窗口校验。
// [POS]: `guds-validator` 的证据完备性与新鲜度校验核心引擎。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 证据回执校验与新鲜度门禁引擎。

use std::collections::BTreeMap;
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;
use crate::time_parse::{current_utc_ns, parse_now_arg, parse_rfc3339_ns, rfc3339_instants_equal};

/// `ci-check-evidence/v1` 允许的顶层五态枚举。
const ALLOWED_RESULTS: &[&str] = &["PASS", "FAIL", "BLOCKED", "INCONCLUSIVE", "NOT_APPLICABLE"];
const EVIDENCE_FIXTURES_FILE: &str = "guds-evidence-fixtures-v1.json";
const PROJECTION_MANIFEST_FILE: &str = "projection-manifest.json";
const CODE_INVALID: &str = "GUDS.EVIDENCE.INVALID";
const CODE_MISSING: &str = "GUDS.EVIDENCE.MISSING";
const CODE_STALE: &str = "GUDS.EVIDENCE.STALE";

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiptMode {
    EnforceGate,
    FixtureSchema,
}

#[derive(Clone, Copy)]
struct ReceiptCtx<'a> {
    file_rel: &'a str,
    path_prefix: &'a str,
    mode: ReceiptMode,
    now_ns: Option<i128>,
    expected_contract_digest: Option<&'a str>,
}

impl ReceiptCtx<'_> {
    fn push(self, findings: &mut Vec<Finding>, code: &str, field: &str, msg: impl Into<String>) {
        let path = if field.is_empty() {
            self.path_prefix.to_string()
        } else if self.path_prefix.is_empty() {
            field.to_string()
        } else {
            format!("{}.{field}", self.path_prefix)
        };
        findings.push(Finding::new(code, self.file_rel, path, msg));
    }

    fn invalid(self, findings: &mut Vec<Finding>, field: &str, msg: impl Into<String>) {
        self.push(findings, CODE_INVALID, field, msg);
    }

    fn stale(self, findings: &mut Vec<Finding>, field: &str, msg: impl Into<String>) {
        self.push(findings, CODE_STALE, field, msg);
    }
}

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
    Ok(doc
        .get("source_contract_digest")
        .or_else(|| doc.get("contract_digest"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string))
}

fn validate_evidence_receipt(doc: &JsonValue, ctx: ReceiptCtx<'_>, findings: &mut Vec<Finding>) {
    if doc.as_object().is_none() {
        ctx.invalid(findings, "", "证据回执根节点必须为 JSON 对象");
        return;
    }
    let start_len = findings.len();
    validate_core_fields(doc, ctx, findings);
    let finished_ns = validate_time_bounds(doc, ctx, findings);
    let (result_str, exit_code) = validate_result_and_exit(doc, ctx, findings);
    validate_freshness_and_expiry(doc, ctx, result_str, exit_code, finished_ns, findings);
    if ctx.mode == ReceiptMode::EnforceGate {
        let marked_stale = findings
            .iter()
            .skip(start_len)
            .any(|f| f.code == CODE_STALE);
        if let Some(res @ ("NOT_APPLICABLE" | "FAIL" | "BLOCKED" | "INCONCLUSIVE")) = result_str {
            if res != "FAIL" || !marked_stale {
                let msg = format!("实盘门禁仅允许 result=PASS 且 exit_code=0 放行，拒绝裁定：{res}（exit_code={exit_code:?}）");
                ctx.invalid(findings, "result", msg);
            }
        }
    }
}

fn validate_core_fields(doc: &JsonValue, ctx: ReceiptCtx<'_>, findings: &mut Vec<Finding>) {
    match doc.get("schema").and_then(JsonValue::as_str) {
        Some("ci-check-evidence/v1") => {}
        Some(o) => ctx.invalid(
            findings,
            "schema",
            format!("证据回执 schema 非法：{o}，期望 ci-check-evidence/v1"),
        ),
        None => ctx.invalid(findings, "schema", "证据回执缺失必填字符串字段 schema"),
    }
    for field in ["check_id", "started_at", "finished_at"] {
        if non_empty_str(doc.get(field)).is_none() {
            ctx.invalid(
                findings,
                field,
                format!("证据回执缺失必填非空字符串字段 {field}"),
            );
        }
    }
    let mut valid_sha_count = 0usize;
    for field in ["commit_sha", "head_sha", "candidate_sha"] {
        if let Some(raw) = doc.get(field).filter(|v| !matches!(v, JsonValue::Null)) {
            if raw.as_str().is_some_and(is_valid_commit_hex) {
                valid_sha_count += 1;
            } else {
                let msg = format!("证据回执字段 {field} 必须为非全零 40 或 64 位小写十六进制 SHA");
                ctx.invalid(findings, field, msg);
            }
        }
    }
    if ctx.mode == ReceiptMode::EnforceGate && valid_sha_count == 0 {
        let msg = "实盘证据回执必须提供至少一个合法非全零 40/64 位小写十六进制 SHA（commit_sha / head_sha / candidate_sha）";
        ctx.invalid(findings, "", msg);
    }
    if doc
        .get("summary")
        .is_some_and(|sv| !matches!(sv, JsonValue::Null | JsonValue::Object(_)))
    {
        ctx.invalid(findings, "summary", "证据回执字段 summary 必须为 JSON 对象");
    }
}

fn is_valid_commit_hex(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && s.bytes().any(|b| b != b'0')
}

fn validate_time_bounds(
    doc: &JsonValue,
    ctx: ReceiptCtx<'_>,
    findings: &mut Vec<Finding>,
) -> Option<i128> {
    let mut parse_field = |field: &str| {
        non_empty_str(doc.get(field)).and_then(|s| {
            let parsed = parse_rfc3339_ns(s);
            if parsed.is_none() {
                ctx.invalid(
                    findings,
                    field,
                    format!("证据回执 {field} 不是合法 RFC 3339 时间戳：{s}"),
                );
            }
            parsed
        })
    };
    let (started_ns, finished_ns) = (parse_field("started_at"), parse_field("finished_at"));
    if let (Some(st), Some(fin)) = (started_ns, finished_ns) {
        if fin < st {
            ctx.invalid(
                findings,
                "finished_at",
                "证据回执 finished_at 早于 started_at",
            );
        }
    }
    finished_ns
}

fn validate_result_and_exit<'a>(
    doc: &'a JsonValue,
    ctx: ReceiptCtx<'_>,
    findings: &mut Vec<Finding>,
) -> (Option<&'a str>, Option<i64>) {
    let exit_code = doc.get("exit_code").and_then(JsonValue::as_i64);
    if !exit_code.is_some_and(|v| v >= 0) {
        ctx.invalid(
            findings,
            "exit_code",
            "证据回执缺失必填非负整数字段 exit_code",
        );
    }
    let result_str = doc
        .get("result")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    match result_str {
        Some(res) if ALLOWED_RESULTS.contains(&res) => {}
        Some(res) => {
            let code = match ctx.mode {
                ReceiptMode::FixtureSchema => "GUDS.SCHEMA.INCOMPATIBLE",
                ReceiptMode::EnforceGate => CODE_INVALID,
            };
            let msg = format!("证据顶层 result 值非法：{res:?}，仅允许精确五态 PASS/FAIL/BLOCKED/INCONCLUSIVE/NOT_APPLICABLE");
            ctx.push(findings, code, "result", msg);
        }
        None => ctx.invalid(findings, "result", "证据回执缺失必填字段 result"),
    }
    if result_str == Some("PASS") && exit_code != Some(0) {
        let msg = format!("证据声明 result 为 PASS，但 exit_code 不是 0（实际：{exit_code:?}）");
        ctx.invalid(findings, "exit_code", msg);
    }
    (result_str, exit_code)
}

fn validate_freshness_and_expiry(
    doc: &JsonValue,
    ctx: ReceiptCtx<'_>,
    result_str: Option<&str>,
    exit_code: Option<i64>,
    finished_ns: Option<i128>,
    findings: &mut Vec<Finding>,
) {
    let summary_obj = doc.get("summary").and_then(JsonValue::as_object);
    let raw_freshness = summary_obj.and_then(|m| m.get("guds_freshness_status"));
    let freshness = raw_freshness.and_then(JsonValue::as_str);
    let expires_at = doc
        .get("expires_at")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let summary_vu = summary_obj
        .and_then(|m| m.get("valid_until"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());

    if raw_freshness
        .filter(|v| !matches!(v, JsonValue::Null))
        .is_some_and(|v| !matches!(v.as_str(), Some("FRESH" | "STALE")))
    {
        let msg = "证据 summary.guds_freshness_status 仅允许精确值 FRESH 或 STALE";
        ctx.invalid(findings, "summary.guds_freshness_status", msg);
    }
    if let Some(raw_cd) = summary_obj
        .and_then(|m| m.get("contract_digest"))
        .filter(|v| !matches!(v, JsonValue::Null))
    {
        match raw_cd.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            Some(actual) => {
                if let Some(exp) = ctx.expected_contract_digest {
                    if norm_digest(actual) != norm_digest(exp) {
                        let msg = format!("证据 summary.contract_digest（{actual}）与工作区 projection-manifest.json 摘要（{exp}）不一致");
                        ctx.stale(findings, "summary.contract_digest", msg);
                    }
                }
            }
            None => ctx.invalid(
                findings,
                "summary.contract_digest",
                "证据 summary.contract_digest 必须为非空字符串",
            ),
        }
    }
    if freshness == Some("STALE") {
        if result_str != Some("FAIL") || exit_code != Some(1) {
            let msg = "summary.guds_freshness_status 为 STALE 时，顶层 result 必须为 FAIL 且 exit_code 必须为 1";
            ctx.invalid(findings, "summary.guds_freshness_status", msg);
        }
        if !matches!((expires_at, summary_vu), (Some(e), Some(v)) if rfc3339_instants_equal(e, v)) {
            ctx.stale(
                findings,
                "expires_at",
                "STALE 映射必须同时提供相等的 expires_at 与 summary.valid_until",
            );
        }
        if ctx.mode == ReceiptMode::EnforceGate {
            ctx.stale(
                findings,
                "summary.guds_freshness_status",
                "证据 summary.guds_freshness_status 为 STALE，实盘门禁禁止放行",
            );
        }
    }
    validate_expiry_timestamps(doc, summary_obj, ctx, finished_ns, findings);
}

fn validate_expiry_timestamps(
    doc: &JsonValue,
    summary_obj: Option<&BTreeMap<String, JsonValue>>,
    ctx: ReceiptCtx<'_>,
    finished_ns: Option<i128>,
    findings: &mut Vec<Finding>,
) {
    let expiry_fields = [
        ("expires_at", doc.get("expires_at")),
        ("valid_until", doc.get("valid_until")),
        (
            "summary.valid_until",
            summary_obj.and_then(|m| m.get("valid_until")),
        ),
    ];
    let (mut present, mut parsed_expiries) = (0usize, Vec::new());
    for (field, maybe_val) in expiry_fields {
        let Some(val) = maybe_val.filter(|v| !matches!(v, JsonValue::Null)) else {
            continue;
        };
        present += 1;
        let Some(raw_ts) = val.as_str().filter(|s| !s.is_empty()) else {
            ctx.invalid(
                findings,
                field,
                format!("证据过期时间字段 {field} 必须为非空 RFC 3339 字符串"),
            );
            continue;
        };
        if let Some(ts_ns) = parse_rfc3339_ns(raw_ts) {
            parsed_expiries.push((field, ts_ns));
            if finished_ns.is_some_and(|fin| ts_ns <= fin) {
                ctx.invalid(
                    findings,
                    field,
                    format!("证据过期时间字段 {field}（{raw_ts}）必须严格晚于 finished_at"),
                );
            }
            if ctx.now_ns.is_some_and(|now| now >= ts_ns) {
                ctx.stale(
                    findings,
                    field,
                    format!("证据已过期：当前参考时间已达到或超过 {field}（{raw_ts}）"),
                );
            }
        } else {
            ctx.invalid(
                findings,
                field,
                format!("证据过期时间字段 {field} 不是合法 RFC 3339 时间戳：{raw_ts}"),
            );
        }
    }
    if let Some(&(first_field, first_ns)) = parsed_expiries.first() {
        for &(field, ts_ns) in &parsed_expiries[1..] {
            if ts_ns != first_ns {
                let msg =
                    format!("证据多个过期时间字段不一致：{field} 与 {first_field} 时刻不相等");
                ctx.invalid(findings, field, msg);
            }
        }
    }
    if ctx.mode == ReceiptMode::EnforceGate && present == 0 {
        let msg =
            "实盘证据缺失必需的过期时间字段（expires_at / valid_until / summary.valid_until）";
        ctx.push(findings, "GUDS.EVIDENCE.MISSING_EXPIRY", "expires_at", msg);
    }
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

fn norm_digest(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_prefix("sha256:").unwrap_or(&lower).to_string()
}

fn non_empty_str(val: Option<&JsonValue>) -> Option<&str> {
    val.and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;

    const SHA: &str = "a58c4fc8822bda4ff888966b66c24df6ba9f1409";

    fn mk(extra: &str) -> String {
        format!(r#"{{"schema":"ci-check-evidence/v1","check_id":"c1",{extra}}}"#)
    }

    fn eval_gate(raw: &str, expected_digest: Option<&str>) -> Vec<Finding> {
        let doc = parse_json(raw);
        assert!(doc.is_ok(), "测试 JSON 应合法：{raw}");
        let mut findings = Vec::new();
        if let Ok(v) = doc {
            let ctx = ReceiptCtx {
                file_rel: "ev.json",
                path_prefix: "$",
                mode: ReceiptMode::EnforceGate,
                now_ns: parse_rfc3339_ns("2026-12-10T00:00:00Z"),
                expected_contract_digest: expected_digest,
            };
            validate_evidence_receipt(&v, ctx, &mut findings);
        }
        findings
    }

    #[test]
    fn enforce_gate_validates_sha_expiry_digest_and_exact_enums() {
        let ok = eval_gate(
            &mk(&format!(
                r#""commit_sha":"{SHA}","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{{"guds_freshness_status":"FRESH","valid_until":"2099-01-01T00:00:00Z","contract_digest":"sha256:ABC123"}}"#
            )),
            Some("abc123"),
        );
        assert!(
            ok.is_empty(),
            "带 sha256: 前缀的合法实盘证据应通过，实际={ok:?}"
        );
        let ok_rev = eval_gate(
            &mk(&format!(
                r#""commit_sha":"{SHA}","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{{"guds_freshness_status":"FRESH","valid_until":"2099-01-01T00:00:00Z","contract_digest":"abc123"}}"#
            )),
            Some("SHA256:ABC123"),
        );
        assert!(
            ok_rev.is_empty(),
            "清单带 SHA256: 前缀时双端归一化应通过，实际={ok_rev:?}"
        );

        let stale = eval_gate(
            &mk(&format!(
                r#""commit_sha":"{SHA}","result":"FAIL","exit_code":1,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{{"guds_freshness_status":"STALE","valid_until":"2099-01-01T00:00:00Z"}}"#
            )),
            None,
        );
        assert!(
            stale.iter().any(|f| f.code == CODE_STALE)
                && !stale.iter().any(|f| f.code == CODE_INVALID),
            "STALE/FAIL 仅命中 STALE 且不重复追加 INVALID，实际={stale:?}"
        );
        let fresh_fail = eval_gate(
            &mk(&format!(
                r#""commit_sha":"{SHA}","result":"FAIL","exit_code":1,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{{"guds_freshness_status":"FRESH","valid_until":"2099-01-01T00:00:00Z"}}"#
            )),
            None,
        );
        assert!(
            fresh_fail.iter().any(|f| f.code == CODE_INVALID)
                && !fresh_fail.iter().any(|f| f.code == CODE_STALE),
            "非 STALE 的 FAIL 仍须报 INVALID，实际={fresh_fail:?}"
        );

        for (body, digest, code, reason) in [
            (
                format!(
                    r#""commit_sha":"{SHA}","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","summary":{{"guds_freshness_status":"FRESH"}}"#
                ),
                None,
                "GUDS.EVIDENCE.MISSING_EXPIRY",
                "缺过期时间须报 MISSING_EXPIRY",
            ),
            (
                String::from(
                    r#""result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{"guds_freshness_status":"FRESH","valid_until":"2099-01-01T00:00:00Z"}"#,
                ),
                None,
                CODE_INVALID,
                "缺失 SHA 须报 INVALID",
            ),
            (
                format!(
                    r#""commit_sha":"{SHA}","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","valid_until":"2099-01-02T00:00:00Z","summary":{{"guds_freshness_status":"FRESH"}}"#
                ),
                None,
                CODE_INVALID,
                "多过期时间不等须报 INVALID",
            ),
            (
                format!(
                    r#""commit_sha":"{SHA}","result":"PASS","exit_code":0,"started_at":"2099-01-01T00:00:00Z","finished_at":"2099-01-01T00:00:02Z","expires_at":"2099-01-01T00:00:02Z","summary":{{"guds_freshness_status":"FRESH"}}"#
                ),
                None,
                CODE_INVALID,
                "过期时间不大于 finished_at 须报 INVALID",
            ),
            (
                format!(
                    r#""commit_sha":"{SHA}","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{{"guds_freshness_status":"FRESH","contract_digest":"old"}}"#
                ),
                Some("new"),
                CODE_STALE,
                "contract_digest 失配须报 STALE",
            ),
        ] {
            let findings = eval_gate(&mk(&body), digest);
            assert!(findings.iter().any(|f| f.code == code), "{reason}");
        }

        let padded = eval_gate(
            &mk(&format!(
                r#""commit_sha":"{SHA}","result":" PASS ","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{{"guds_freshness_status":" FRESH "}}"#
            )),
            None,
        );
        assert!(
            padded
                .iter()
                .any(|f| f.path == "$.result" && f.code == CODE_INVALID),
            "含空白 result 须拒止"
        );
        assert!(
            padded
                .iter()
                .any(|f| f.path == "$.summary.guds_freshness_status" && f.code == CODE_INVALID),
            "含空白 freshness 须拒止"
        );
        assert!(
            is_valid_commit_hex(SHA)
                && is_valid_commit_hex(
                    "01c5851e4dde74942db4b4c5b513ea443d21c6f0d17c658435da4b7f5e23f76f"
                )
                && !is_valid_commit_hex("0000000000000000000000000000000000000000"),
            "SHA 须为非全零 40/64 位小写 hex"
        );
    }
}
