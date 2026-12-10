// [INPUT]: 依赖 `std::collections::BTreeMap`、`crate::error::Finding`、`crate::json::JsonValue` 与 `crate::time_parse`，接收解析后的证据回执 JSON 与校验上下文。
// [OUTPUT]: 导出 `CODE_INVALID`、`CODE_STALE`、`ReceiptMode`、`ReceiptCtx`、`validate_evidence_receipt` 与 `non_empty_str`，执行必填字段、提交 SHA、精确五态、实盘准入、摘要归一化、STALE 映射与 RFC 3339 过期窗口校验。
// [POS]: `guds-validator` 的单条证据回执规则校验引擎，单向依赖 `crate::error`、`crate::json` 与 `crate::time_parse`，仅由 `crate::evidence` 消费。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! `ci-check-evidence/v1` 单条证据回执核心规则与新鲜度窗口校验子模块。

use std::collections::BTreeMap;

use crate::error::Finding;
use crate::json::JsonValue;
use crate::time_parse::{parse_rfc3339_ns, rfc3339_instants_equal};

/// `ci-check-evidence/v1` 允许的顶层五态枚举。
const ALLOWED_RESULTS: &[&str] = &["PASS", "FAIL", "BLOCKED", "INCONCLUSIVE", "NOT_APPLICABLE"];
pub(crate) const CODE_INVALID: &str = "GUDS.EVIDENCE.INVALID";
pub(crate) const CODE_STALE: &str = "GUDS.EVIDENCE.STALE";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReceiptMode {
    EnforceGate,
    FixtureSchema,
}

#[derive(Clone, Copy)]
pub(crate) struct ReceiptCtx<'a> {
    pub(crate) file_rel: &'a str,
    pub(crate) path_prefix: &'a str,
    pub(crate) mode: ReceiptMode,
    pub(crate) now_ns: Option<i128>,
    pub(crate) expected_contract_digest: Option<&'a str>,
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

pub(crate) fn validate_evidence_receipt(
    doc: &JsonValue,
    ctx: ReceiptCtx<'_>,
    findings: &mut Vec<Finding>,
) {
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

fn norm_digest(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_prefix("sha256:").unwrap_or(&lower).to_string()
}

pub(crate) fn non_empty_str(val: Option<&JsonValue>) -> Option<&str> {
    val.and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{
        is_valid_commit_hex, validate_evidence_receipt, ReceiptCtx, ReceiptMode, CODE_INVALID,
        CODE_STALE,
    };
    use crate::error::Finding;
    use crate::json::parse_json;
    use crate::time_parse::parse_rfc3339_ns;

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
