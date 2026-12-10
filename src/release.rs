//! GUDS 发布就绪度预检与 AC-17 卫生门禁引擎。
//!
//! [INPUT]: 依赖 `crate::error`、`crate::json`、`crate::read_json_file` 与 `crate::registry` 提供的矩阵结构校验能力，读取 `acceptance-matrix.json`。
//! [OUTPUT]: 导出 `check_release_readiness`，执行 5 条 `GUDS.RELEASE.NOT_READY` 规则、AC-17 卫生扫描与 `AC-001..AC-020` / `GATE-L0..GATE-L9` 全量就绪评估。
//! [POS]: `guds-validator` 的发布门禁子模块，通过 `crate::registry::check_release_readiness` 对外重导出保持调用面兼容。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::BTreeMap;
use std::path::Path;

use crate::error::{Finding, ToolError};
use crate::json::JsonValue;
use crate::registry::{
    collect_matrix_items, put_counts, rel, str_field, validate_acceptance_matrix, MatrixGroup,
    MatrixValidationStats,
};

/// 验收矩阵必需条目总数（`AC-001..AC-020` 共 20 项 + `GATE-L0..GATE-L9` 共 10 项）。
const REQUIRED_MATRIX_COUNT: usize = 30;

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
                counts.pass,
                counts.not_run,
                counts.fail,
                counts.blocked,
                counts.other,
                stats.missing_required,
                stats.duplicate_ids,
                stats.unknown_ids,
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

#[cfg(test)]
mod tests {
    use super::check_release_readiness;

    #[test]
    fn release_readiness_enforces_five_not_ready_rules_and_ac17() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("guds-release-unit-{}", std::process::id()));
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
        Ok(())
    }
}
