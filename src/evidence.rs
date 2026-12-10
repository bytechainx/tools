//! GUDS 证据回执校验与新鲜度门禁引擎。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::probe_optional_path` 与 `crate::read_json_file`，校验 `ci-check-evidence/v1` 证据回执文件或契约证据预检夹具。
//! [OUTPUT]: 导出 `check_evidence`，执行缺证必拒、必填字段、五态枚举、实盘准入、`STALE` 映射与 RFC 3339 过期窗口校验。
//! [POS]: `guds-validator` 的证据完备性与新鲜度校验核心引擎。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;

/// `ci-check-evidence/v1` 允许的顶层五态枚举。
const ALLOWED_RESULTS: &[&str] = &["PASS", "FAIL", "BLOCKED", "INCONCLUSIVE", "NOT_APPLICABLE"];

/// 契约目录中默认的证据预检夹具文件名。
const EVIDENCE_FIXTURES_FILE: &str = "guds-evidence-fixtures-v1.json";

/// 每秒对应的纳秒数。
const NANOS_PER_SEC: i128 = 1_000_000_000;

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
}

const CODE_INVALID: &str = "GUDS.EVIDENCE.INVALID";
const CODE_STALE: &str = "GUDS.EVIDENCE.STALE";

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
/// 实盘模式（`--evidence-file`）强制 `schema == "ci-check-evidence/v1"`、必填字段、合法五态、
/// 仅 `result == "PASS"` 且 `exit_code == 0` 放行（拒绝 `NOT_APPLICABLE`/`FAIL`/`BLOCKED`/`INCONCLUSIVE`、
/// 非法 `commit_sha`/`head_sha`/`candidate_sha`、`STALE` 及缺失/已过期的过期时间字段，未传 `now_utc` 时取当前系统 UTC 时间）；
/// 未传 `evidence_file` 且非 `require_evidence` 时校验 `contracts_dir/guds-evidence-fixtures-v1.json`。
///
/// # Errors
///
/// 当 `now_utc` 非合法 RFC 3339 时间戳或系统时钟异常时返回 `ToolError::InvalidArg`；
/// 当已存在的证据文件或夹具文件为符号链接、无法读取或不是合法 JSON 时返回 `ToolError`。
pub fn check_evidence(
    root: &Path,
    evidence_file: Option<&Path>,
    contracts_dir: &Path,
    require_evidence: bool,
    now_utc: Option<&str>,
) -> Result<(Vec<Finding>, JsonValue), ToolError> {
    let explicit_now_ns = match now_utc {
        Some(raw) => Some(parse_now_arg(raw)?),
        None => None,
    };

    let mut findings = Vec::new();
    let mut summary = BTreeMap::new();
    summary.insert("require_evidence".into(), JsonValue::Bool(require_evidence));

    if let Some(ev_path) = evidence_file {
        summary.insert("mode".into(), JsonValue::Str("evidence_file".into()));
        let file_rel = rel_display(root, ev_path);
        if !crate::probe_optional_path(ev_path)? {
            findings.push(Finding::new(
                "GUDS.EVIDENCE.MISSING",
                &file_rel,
                "$.evidence_file",
                format!("指定的证据文件不存在：{file_rel}"),
            ));
            insert_count(&mut summary, "finding_count", findings.len());
            return Ok((findings, JsonValue::Object(summary)));
        }
        let now_ns = match explicit_now_ns {
            Some(ns) => ns,
            None => current_utc_ns()?,
        };
        let doc = crate::read_json_file(ev_path)?;
        let ctx = ReceiptCtx {
            file_rel: &file_rel,
            path_prefix: "$",
            mode: ReceiptMode::EnforceGate,
            now_ns: Some(now_ns),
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
        findings.push(Finding::new(
            "GUDS.EVIDENCE.MISSING",
            "evidence",
            "$.evidence_file",
            "已要求强校验验证证据（--require-evidence），但未提供 --evidence-file",
        ));
        insert_count(&mut summary, "finding_count", findings.len());
        return Ok((findings, JsonValue::Object(summary)));
    }

    summary.insert("mode".into(), JsonValue::Str("fixtures".into()));
    let fixtures_path = contracts_dir.join(EVIDENCE_FIXTURES_FILE);
    let fixtures_rel = rel_display(root, &fixtures_path);
    if !crate::probe_optional_path(&fixtures_path)? {
        findings.push(Finding::new(
            "GUDS.EVIDENCE.MISSING",
            &fixtures_rel,
            EVIDENCE_FIXTURES_FILE,
            format!("缺失契约证据预检夹具文件：{EVIDENCE_FIXTURES_FILE}"),
        ));
        insert_count(&mut summary, "finding_count", findings.len());
        return Ok((findings, JsonValue::Object(summary)));
    }

    let doc = crate::read_json_file(&fixtures_path)?;
    let checked = validate_evidence_fixtures(&doc, &fixtures_rel, &mut findings);
    insert_count(&mut summary, "checked_fixtures", checked);
    insert_count(&mut summary, "finding_count", findings.len());
    Ok((findings, JsonValue::Object(summary)))
}

fn validate_evidence_receipt(doc: &JsonValue, ctx: ReceiptCtx<'_>, findings: &mut Vec<Finding>) {
    if doc.as_object().is_none() {
        ctx.invalid(findings, "", "证据回执根节点必须为 JSON 对象");
        return;
    }
    validate_core_fields(doc, ctx, findings);
    validate_time_bounds(doc, ctx, findings);
    let (result_str, exit_code) = validate_result_and_exit(doc, ctx, findings);
    validate_freshness_and_expiry(doc, ctx, result_str, exit_code, findings);
}

fn validate_core_fields(doc: &JsonValue, ctx: ReceiptCtx<'_>, findings: &mut Vec<Finding>) {
    match doc.get("schema").and_then(JsonValue::as_str) {
        Some("ci-check-evidence/v1") => {}
        Some(other) => ctx.invalid(
            findings,
            "schema",
            format!("证据回执 schema 非法：{other}，期望 ci-check-evidence/v1"),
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
    for field in ["commit_sha", "head_sha", "candidate_sha"] {
        if let Some(raw) = doc.get(field).filter(|v| !matches!(v, JsonValue::Null)) {
            if !raw.as_str().is_some_and(is_valid_commit_hex) {
                ctx.invalid(
                    findings,
                    field,
                    format!("证据回执字段 {field} 必须为非全零 40 或 64 位小写十六进制 SHA"),
                );
            }
        }
    }
    if let Some(sv) = doc.get("summary") {
        if !matches!(sv, JsonValue::Null | JsonValue::Object(_)) {
            ctx.invalid(findings, "summary", "证据回执字段 summary 必须为 JSON 对象");
        }
    }
}

fn is_valid_commit_hex(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && s.bytes().any(|b| b != b'0')
}

fn validate_time_bounds(doc: &JsonValue, ctx: ReceiptCtx<'_>, findings: &mut Vec<Finding>) {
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
    let started_ns = parse_field("started_at");
    let finished_ns = parse_field("finished_at");
    if let (Some(st), Some(fin)) = (started_ns, finished_ns) {
        if fin < st {
            ctx.invalid(
                findings,
                "finished_at",
                "证据回执 finished_at 早于 started_at",
            );
        }
    }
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

    let result_str = non_empty_str(doc.get("result"));
    match result_str {
        Some(res) if ALLOWED_RESULTS.contains(&res) => {}
        Some(res) => {
            let code = match ctx.mode {
                ReceiptMode::FixtureSchema => "GUDS.SCHEMA.INCOMPATIBLE",
                ReceiptMode::EnforceGate => CODE_INVALID,
            };
            ctx.push(
                findings,
                code,
                "result",
                format!("证据顶层 result 值非法：{res}，仅允许五态 PASS/FAIL/BLOCKED/INCONCLUSIVE/NOT_APPLICABLE"),
            );
        }
        None => ctx.invalid(findings, "result", "证据回执缺失必填字段 result"),
    }

    if result_str == Some("PASS") && exit_code != Some(0) {
        ctx.invalid(
            findings,
            "exit_code",
            format!("证据声明 result 为 PASS，但 exit_code 不是 0（实际：{exit_code:?}）"),
        );
    }

    if ctx.mode == ReceiptMode::EnforceGate {
        if let Some(res @ ("NOT_APPLICABLE" | "FAIL" | "BLOCKED" | "INCONCLUSIVE")) = result_str {
            ctx.invalid(
                findings,
                "result",
                format!(
                    "实盘门禁仅允许 result=PASS 且 exit_code=0 放行，拒绝裁定：{res}（exit_code={exit_code:?}）"
                ),
            );
        }
    }
    (result_str, exit_code)
}

fn validate_freshness_and_expiry(
    doc: &JsonValue,
    ctx: ReceiptCtx<'_>,
    result_str: Option<&str>,
    exit_code: Option<i64>,
    findings: &mut Vec<Finding>,
) {
    let summary_obj = doc.get("summary").and_then(JsonValue::as_object);
    let raw_freshness = summary_obj.and_then(|m| m.get("guds_freshness_status"));
    let freshness = raw_freshness.and_then(JsonValue::as_str).map(str::trim);
    let expires_at = non_empty_str(doc.get("expires_at"));
    let summary_vu = summary_obj.and_then(|m| non_empty_str(m.get("valid_until")));

    if let Some(val) = raw_freshness.filter(|v| !matches!(v, JsonValue::Null)) {
        if !matches!(val.as_str().map(str::trim), Some("FRESH" | "STALE")) {
            ctx.invalid(
                findings,
                "summary.guds_freshness_status",
                "证据 summary.guds_freshness_status 仅允许 FRESH 或 STALE",
            );
        }
    }

    if freshness == Some("STALE") {
        if result_str != Some("FAIL") || exit_code != Some(1) {
            ctx.invalid(
                findings,
                "summary.guds_freshness_status",
                "summary.guds_freshness_status 为 STALE 时，顶层 result 必须为 FAIL 且 exit_code 必须为 1",
            );
        }
        let synced = match (expires_at, summary_vu) {
            (Some(exp), Some(vu)) => match (parse_rfc3339_ns(exp), parse_rfc3339_ns(vu)) {
                (Some(a), Some(b)) => a == b,
                _ => exp == vu,
            },
            _ => false,
        };
        if !synced {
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

    validate_expiry_timestamps(doc, summary_obj, ctx, findings);
}

fn validate_expiry_timestamps(
    doc: &JsonValue,
    summary_obj: Option<&BTreeMap<String, JsonValue>>,
    ctx: ReceiptCtx<'_>,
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
    let mut present = 0usize;
    for (field, maybe_val) in expiry_fields {
        let Some(val) = maybe_val.filter(|v| !matches!(v, JsonValue::Null)) else {
            continue;
        };
        present += 1;
        let Some(raw_ts) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            ctx.invalid(
                findings,
                field,
                format!("证据过期时间字段 {field} 必须为非空 RFC 3339 字符串"),
            );
            continue;
        };
        match parse_rfc3339_ns(raw_ts) {
            Some(ts_ns) => {
                if ctx.now_ns.is_some_and(|now| now >= ts_ns) {
                    ctx.stale(
                        findings,
                        field,
                        format!("证据已过期：当前参考时间已达到或超过 {field}（{raw_ts}）"),
                    );
                }
            }
            None => ctx.invalid(
                findings,
                field,
                format!("证据过期时间字段 {field} 不是合法 RFC 3339 时间戳：{raw_ts}"),
            ),
        }
    }
    if ctx.mode == ReceiptMode::EnforceGate && present == 0 {
        ctx.push(
            findings,
            "GUDS.EVIDENCE.MISSING_EXPIRY",
            "expires_at",
            "实盘证据缺失必需的过期时间字段（expires_at / valid_until / summary.valid_until）",
        );
    }
}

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
    let Some(fixtures) = doc.get("fixtures").and_then(JsonValue::as_array) else {
        findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            "$.fixtures",
            "证据预检夹具缺失合法的 fixtures 数组",
        ));
        return 0;
    };
    if fixtures.is_empty() {
        findings.push(Finding::new(
            "GUDS.EVIDENCE.INVALID",
            file_rel,
            "$.fixtures",
            "证据预检夹具 fixtures 数组不能为空",
        ));
        return 0;
    }

    let mut checked = 0;
    for (idx, item) in fixtures.iter().enumerate() {
        let Some(evidence) = item.get("evidence") else {
            findings.push(Finding::new(
                "GUDS.EVIDENCE.INVALID",
                file_rel,
                format!("$.fixtures[{idx}].evidence"),
                format!("证据预检夹具条目 [{idx}] 缺失 evidence 对象"),
            ));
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
        };
        let mut sub = Vec::new();
        validate_evidence_receipt(evidence, ctx, &mut sub);
        if expected_valid {
            findings.extend(sub);
        } else if sub.is_empty() {
            findings.push(Finding::new(
                "GUDS.EVIDENCE.INVALID",
                file_rel,
                prefix,
                format!("反例证据夹具 {fid} 预期被拒绝，但未触发任何违规发现"),
            ));
        } else if let Some(req_code) = expected_code {
            if !sub.iter().any(|f| f.code == req_code) {
                findings.push(Finding::new(
                    "GUDS.EVIDENCE.INVALID",
                    file_rel,
                    prefix,
                    format!("反例证据夹具 {fid} 期望命中错误码 {req_code}，但实际未命中"),
                ));
            }
        }
    }
    checked
}

fn parse_now_arg(raw: &str) -> Result<i128, ToolError> {
    parse_rfc3339_ns(raw.trim()).ok_or_else(|| {
        ToolError::InvalidArg(format!(
            "--now 必须为合法 RFC 3339 时间戳（含 Z 或 ±HH:MM 偏移），收到：{raw}"
        ))
    })
}

fn current_utc_ns() -> Result<i128, ToolError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| ToolError::InvalidArg(format!("系统时钟早于 UNIX 纪元：{err}")))?;
    Ok(i128::from(dur.as_secs()) * NANOS_PER_SEC + i128::from(dur.subsec_nanos()))
}

/// 严格解析 RFC 3339 时间戳为统一 UTC 纪元纳秒，支持 `Z`/`z` 与 `+HH:MM`/`-HH:MM` 偏移及闰年校验。
fn parse_rfc3339_ns(ts: &str) -> Option<i128> {
    let b = ts.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (
        parse_u32_digits(&b[0..4])?,
        parse_u32_digits(&b[5..7])?,
        parse_u32_digits(&b[8..10])?,
    );
    let (hour, minute, second) = (
        parse_u32_digits(&b[11..13])?,
        parse_u32_digits(&b[14..16])?,
        parse_u32_digits(&b[17..19])?,
    );
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let (mut pos, mut nanos) = (19usize, 0i128);
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let mut scale = 100_000_000i128;
        while let Some(&ch) = b.get(pos) {
            if !ch.is_ascii_digit() {
                break;
            }
            if scale > 0 {
                nanos += i128::from(ch - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }
    let offset_secs = match b.get(pos..)? {
        [b'Z' | b'z'] => 0i128,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let (tz_h, tz_m) = (
                parse_u32_digits(&[*h1, *h2])?,
                parse_u32_digits(&[*m1, *m2])?,
            );
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            let total = i128::from(tz_h) * 3600 + i128::from(tz_m) * 60;
            if *sign == b'+' {
                total
            } else {
                -total
            }
        }
        _ => return None,
    };
    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let local_secs = i128::from(days) * 86_400
        + i128::from(hour) * 3600
        + i128::from(minute) * 60
        + i128::from(second);
    Some((local_secs - offset_secs) * NANOS_PER_SEC + nanos)
}

fn parse_u32_digits(slice: &[u8]) -> Option<u32> {
    let mut acc = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    (!slice.is_empty()).then_some(acc)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant 公历转 UNIX 纪元天数纯整数算法（零浮点、零 `as` 转换）。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719_468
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

    #[test]
    fn parse_rfc3339_handles_offsets_millis_and_leap_years() {
        assert_eq!(
            parse_rfc3339_ns("2026-12-10T00:00:00Z"),
            parse_rfc3339_ns("2026-12-10T00:00:00.000Z"),
            "带/不带毫秒的同一 UTC 时刻应相等"
        );
        assert_eq!(
            parse_rfc3339_ns("2026-12-10T01:00:00+08:00"),
            parse_rfc3339_ns("2026-12-09T17:00:00Z"),
            "+08:00 偏移应准确换算为 UTC"
        );
        assert!(
            parse_rfc3339_ns("2026-02-29T00:00:00Z").is_none(),
            "非闰年 2 月 29 日须拒绝"
        );
        assert!(
            parse_rfc3339_ns("2024-02-29T00:00:00Z").is_some(),
            "闰年 2 月 29 日应合法"
        );
    }

    #[test]
    fn enforce_gate_rejects_stale_fail_and_missing_expiry() {
        let stale = parse_json(
            r#"{"schema":"ci-check-evidence/v1","check_id":"c1","result":"FAIL","exit_code":1,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{"guds_freshness_status":"STALE","valid_until":"2099-01-01T00:00:00Z"}}"#,
        );
        assert!(stale.is_ok(), "测试 JSON 应合法");
        if let Ok(doc) = stale {
            let mut findings = Vec::new();
            let ctx = ReceiptCtx {
                file_rel: "ev.json",
                path_prefix: "$",
                mode: ReceiptMode::EnforceGate,
                now_ns: parse_rfc3339_ns("2026-12-10T00:00:00Z"),
            };
            validate_evidence_receipt(&doc, ctx, &mut findings);
            assert!(
                findings.iter().any(|f| f.code == "GUDS.EVIDENCE.STALE"),
                "STALE 回执须报 STALE"
            );
            assert!(
                findings.iter().any(|f| f.code == "GUDS.EVIDENCE.INVALID"),
                "FAIL 回执须报 INVALID"
            );
        }
        let no_exp = parse_json(
            r#"{"schema":"ci-check-evidence/v1","check_id":"c1","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","summary":{"guds_freshness_status":"FRESH"}}"#,
        );
        assert!(no_exp.is_ok(), "测试 JSON 应合法");
        if let Ok(doc) = no_exp {
            let mut findings = Vec::new();
            let ctx = ReceiptCtx {
                file_rel: "ev.json",
                path_prefix: "$",
                mode: ReceiptMode::EnforceGate,
                now_ns: parse_rfc3339_ns("2026-12-10T00:00:00Z"),
            };
            validate_evidence_receipt(&doc, ctx, &mut findings);
            assert!(
                findings
                    .iter()
                    .any(|f| f.code == "GUDS.EVIDENCE.MISSING_EXPIRY"),
                "缺过期时间须报 MISSING_EXPIRY"
            );
        }
        let na = parse_json(
            r#"{"schema":"ci-check-evidence/v1","check_id":"c1","result":"NOT_APPLICABLE","exit_code":0,"approval_ref":"DDR-057","started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","commit_sha":"ABCDEF0123456789abcdef0123456789abcdef01"}"#,
        );
        assert!(na.is_ok(), "测试 JSON 应合法");
        if let Ok(doc) = na {
            let mut findings = Vec::new();
            let ctx = ReceiptCtx {
                file_rel: "ev.json",
                path_prefix: "$",
                mode: ReceiptMode::EnforceGate,
                now_ns: parse_rfc3339_ns("2026-12-10T00:00:00Z"),
            };
            validate_evidence_receipt(&doc, ctx, &mut findings);
            assert!(
                findings
                    .iter()
                    .any(|f| f.path == "$.result" && f.code == "GUDS.EVIDENCE.INVALID"),
                "EnforceGate 必须拒绝 NOT_APPLICABLE"
            );
            assert!(
                findings
                    .iter()
                    .any(|f| f.path == "$.commit_sha" && f.code == "GUDS.EVIDENCE.INVALID"),
                "大写 commit_sha 必须报 GUDS.EVIDENCE.INVALID"
            );
        }
        assert!(
            is_valid_commit_hex("a58c4fc8822bda4ff888966b66c24df6ba9f1409")
                && is_valid_commit_hex(
                    "01c5851e4dde74942db4b4c5b513ea443d21c6f0d17c658435da4b7f5e23f76f"
                )
                && !is_valid_commit_hex("0000000000000000000000000000000000000000"),
            "commit SHA 校验须仅接受非全零 40/64 位小写 hex"
        );
    }
}
