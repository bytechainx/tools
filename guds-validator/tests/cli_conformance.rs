// [INPUT]: 依赖 `tests/common/mod.rs` 共享工作区基座、`guds_validator::json::JsonValue`、`guds_validator::CHECKER_VERSION` 与 `std` 文件系统/时间库
// [OUTPUT]: 提供覆盖正例、4 类必拒反例、影响分析（含 `fallback_reasons`）、发布预检、工具错误及 16 类安全边界、工作区展开与 TOML 严格解析对抗回归场景的端到端 CLI 集成测试
// [POS]: `tests/` 下的独立 CLI 黑盒验收测试套件，在隔离临时工作区中端到端验证退出码 0/1/2、安全边界与 JSON 契约
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 校验器 CLI 退出码与 JSON 输出一致性集成测试。

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::time::{Duration, Instant};

use guds_validator::json::JsonValue;
use guds_validator::CHECKER_VERSION;

use common::{
    build_crates_lock, build_evidence, build_matrix, build_ownership, expect_release_contract,
    expect_str, expect_tool_error_envelope, finding_codes, run_cli, run_json, summary_field,
    TempWorkspace, CONTRACTS_REL, EDGE_ROSTER_REL, VALID_COMMIT_SHA,
};

const OWN_REL: &str =
    "specs/features/042-global-unified-data-standard/contracts/type-ownership-registry.json";
const ALL_CHECKS_SORTED: [&str; 5] = [
    "contracts",
    "dependencies",
    "evidence",
    "ownership",
    "registry",
];

fn evidence_gate(
    ws: &TempWorkspace,
    rel: &str,
    body: &str,
    now: Option<&str>,
    code: i32,
) -> Result<JsonValue, String> {
    let p = ws.write_rel(rel, body)?;
    let mut extra = vec![
        "--checks",
        "evidence",
        "--require-evidence",
        "--evidence-file",
        &p,
    ];
    if let Some(ts) = now {
        extra.extend_from_slice(&["--now", ts]);
    }
    ws.json("validate", &extra, code)
}

fn expect_code(doc: &JsonValue, expected: &str) -> Result<(), String> {
    let codes = finding_codes(doc)?;
    if codes.iter().any(|c| c == expected) {
        Ok(())
    } else {
        Err(format!("未命中 {expected}，实际={codes:?}"))
    }
}

fn expect_code_prefix(doc: &JsonValue, prefix: &str) -> Result<(), String> {
    let codes = finding_codes(doc)?;
    if codes.iter().any(|c| c.starts_with(prefix)) {
        Ok(())
    } else {
        Err(format!("未命中前缀 {prefix}，实际={codes:?}"))
    }
}

fn summary_bool(doc: &JsonValue, key: &str) -> Result<bool, String> {
    summary_field(doc, key)
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| format!("摘要缺少布尔 {key}: {doc:?}"))
}

fn summary_has(doc: &JsonValue, key: &str, needle: &str) -> Result<(), String> {
    let arr = summary_field(doc, key)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("摘要缺少数组 {key}"))?;
    if arr.iter().any(|v| v.as_str() == Some(needle)) {
        Ok(())
    } else {
        Err(format!("摘要 {key} 缺少 {needle:?}: {arr:?}"))
    }
}

fn expect_checks_eq(doc: &JsonValue, expected: &[&str]) -> Result<(), String> {
    let arr = summary_field(doc, "affected_checks")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| String::from("摘要缺少 affected_checks"))?;
    let actual: Vec<&str> = arr.iter().filter_map(JsonValue::as_str).collect();
    if actual.as_slice() == expected {
        Ok(())
    } else {
        Err(format!(
            "affected_checks 期望 {expected:?}，实际={actual:?}"
        ))
    }
}

fn scan_deps(ws: &TempWorkspace, code: i32) -> Result<JsonValue, String> {
    ws.json(
        "validate",
        &["--checks", "dependencies", "--scan-cargo"],
        code,
    )
}

fn expect_fallback_full(doc: &JsonValue, unknown: Option<&str>) -> Result<(), String> {
    expect_str(doc, "status", "PASS")?;
    if !summary_bool(doc, "fallback_full")? {
        return Err(format!("期望 fallback_full == true，输出={doc:?}"));
    }
    let reasons_len = doc
        .get("fallback_reasons")
        .and_then(JsonValue::as_array)
        .map_or(0, <[JsonValue]>::len);
    let reasons_cnt = summary_field(doc, "fallback_reasons_count")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    if reasons_len == 0 || reasons_cnt < 1 {
        return Err(format!(
            "全量回退必须输出非空 fallback_reasons 与计数：{doc:?}"
        ));
    }
    if let Some(u) = unknown {
        summary_has(doc, "unknown_files", u)?;
    }
    summary_has(doc, "affected_subrepos", "*")?;
    expect_checks_eq(doc, &ALL_CHECKS_SORTED)
}

/// 1. 正例：`validate --json` 在完整合法临时工作区返回 exit 0、`status == "PASS"` 且 `findings` 为空。
#[test]
fn positive_validate_passes_on_valid_workspace() -> Result<(), String> {
    let ws = TempWorkspace::new("positive")?;
    let doc = ws.json("validate", &[], 0)?;
    if doc.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        return Err(String::from("正例 schema_version 必须为 1"));
    }
    expect_str(&doc, "status", "PASS")?;
    let codes = finding_codes(&doc)?;
    if !codes.is_empty() {
        return Err(format!("正例期望空 findings，实际={codes:?}"));
    }
    Ok(())
}

/// 2. 反例 1（缺失引用）：未登记 crate 与未登记错误码同时命中 `MISSING_REPO_REF` 与 `MISSING_REF`。
#[test]
fn negative_missing_repo_and_error_code_refs_fail() -> Result<(), String> {
    let ws = TempWorkspace::new("missing-refs")?;
    ws.write_contract(
        "type-ownership-registry.json",
        &build_ownership(&[("GhostValue", "ghost_crate", "type/ghost_crate")]),
    )?;
    ws.write_contract(
        "operation-registry.json",
        r#"{"schema_version":1,"operations":[{"op_id":"op.bad","error_code":"GUDS.UNKNOWN.UNREGISTERED_CODE"}]}"#,
    )?;
    let doc = ws.json("validate", &[], 1)?;
    expect_str(&doc, "status", "FAIL")?;
    expect_code(&doc, "GUDS.OWNERSHIP.MISSING_REPO_REF")?;
    expect_code(&doc, "GUDS.REGISTRY.MISSING_REF")
}

/// 3. 反例 2（重复所有者）：两个 crate 同时声明 `Decimal` -> exit 1，命中 `DUPLICATE_OWNER`。
#[test]
fn negative_duplicate_type_owner_fails() -> Result<(), String> {
    let ws = TempWorkspace::new("dup-owner")?;
    ws.write_contract(
        "type-ownership-registry.json",
        &build_ownership(&[
            ("Decimal", "decimalx", "type/decimalx"),
            ("Decimal", "domainx", "type/domainx"),
        ]),
    )?;
    expect_code(
        &ws.json("validate", &[], 1)?,
        "GUDS.OWNERSHIP.DUPLICATE_OWNER",
    )
}

/// 4. 反例 3（循环依赖）：子仓 `Cargo.toml` 形成 `alpha -> beta -> gamma -> alpha` 且 `--scan-cargo`。
#[test]
fn negative_dependency_cycle_with_scan_cargo_fails() -> Result<(), String> {
    let ws = TempWorkspace::new("dep-cycle")?;
    let extra = [
        ("alpha", "crates/alpha"),
        ("beta", "crates/beta"),
        ("gamma", "crates/gamma"),
    ];
    ws.write_rel("crates.lock.json", &build_crates_lock(&extra))?;
    for (name, dep) in [("alpha", "beta"), ("beta", "gamma"), ("gamma", "alpha")] {
        let toml = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n[dependencies]\n{dep} = {{ path = \"../{dep}\" }}\n"
        );
        ws.write_rel(&format!("crates/{name}/Cargo.toml"), &toml)?;
    }
    expect_code(
        &ws.json("validate", &["--scan-cargo"], 1)?,
        "GUDS.DEPENDENCY.CYCLE",
    )
}

/// 5. 反例 4（缺证 & 过期证 & 非法 `result` 证）：覆盖缺失文件、`--require-evidence`、过期与非法五态。
#[test]
fn negative_evidence_missing_stale_and_invalid_result_fail() -> Result<(), String> {
    let ws = TempWorkspace::new("evidence")?;
    let missing_path = ws.root().join("missing-evidence.json");
    let missing = missing_path
        .to_str()
        .ok_or_else(|| String::from("缺失证据路径非 UTF-8"))?;
    expect_code(
        &ws.json("validate", &["--evidence-file", missing], 1)?,
        "GUDS.EVIDENCE.MISSING",
    )?;
    expect_code(
        &ws.json("validate", &["--require-evidence"], 1)?,
        "GUDS.EVIDENCE.MISSING",
    )?;

    let stale = ws.write_rel(
        "stale.json",
        &build_evidence("PASS", 0, "2026-12-09T00:00:02.000Z", "FRESH"),
    )?;
    let stale_args = [
        "--evidence-file",
        &stale,
        "--now",
        "2026-12-10T00:00:00.000Z",
    ];
    expect_code(&ws.json("validate", &stale_args, 1)?, "GUDS.EVIDENCE.STALE")?;

    let bad = ws.write_rel(
        "invalid.json",
        &build_evidence("STALE", 1, "2099-12-31T23:59:59.000Z", "STALE"),
    )?;
    expect_code_prefix(
        &ws.json("validate", &["--evidence-file", &bad], 1)?,
        "GUDS.EVIDENCE.",
    )
}

/// 6. 影响分析：窄映射 `fallback_full == false`、未知与未登记数据域子仓 fail-closed 且 `affected_checks` 按码点序。
#[test]
fn impact_narrow_mapping_and_unknown_path_fail_closed() -> Result<(), String> {
    let ws = TempWorkspace::new("impact")?;
    let narrow = ws.json("impact", &["--files", OWN_REL], 0)?;
    expect_str(&narrow, "status", "PASS")?;
    if summary_bool(&narrow, "fallback_full")?
        || narrow
            .get("fallback_reasons")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            != Some(0)
        || summary_field(&narrow, "fallback_reasons_count").and_then(JsonValue::as_i64) != Some(0)
    {
        return Err(format!(
            "窄映射期望 fallback_full == false 且 fallback_reasons 为空，输出={narrow:?}"
        ));
    }
    expect_checks_eq(&narrow, &["contracts", "ownership", "registry"])?;

    for bad_path in [
        "unknown/mystery/file.txt",
        "market_data/nonexistent_sub/src/lib.rs",
        "macro_data/README.md",
    ] {
        let unknown = ws.json("impact", &["--files", bad_path], 0)?;
        expect_fallback_full(&unknown, Some(bad_path))?;
    }
    Ok(())
}

/// 7. 发布预检：未就绪矩阵默认 exit 1，`--advisory` 仍诚实输出 `NOT_READY` 与非空 `findings`（exit 0）；拒绝多余未知 ID 与顶层未就绪状态。
#[test]
fn release_check_not_ready_and_advisory_mode() -> Result<(), String> {
    let ws = TempWorkspace::new("release-check")?;
    ws.write_contract("acceptance-matrix.json", &build_matrix("NOT_RUN"))?;

    let check_nr = |extra: &[&str],
                    exit: i32,
                    finding: &str,
                    advisory: bool,
                    total: i64|
     -> Result<JsonValue, String> {
        let doc = ws.json("release-check", extra, exit)?;
        expect_release_contract(&doc, "NOT_READY", advisory, total, 0, 0)?;
        expect_code(&doc, finding)?;
        Ok(doc)
    };
    check_nr(&[], 1, "GUDS.RELEASE.NOT_READY", false, 30)?;
    check_nr(&["--advisory"], 0, "GUDS.RELEASE.NOT_READY", true, 30)?;

    let extra = build_matrix("PASS").replacen(
        "]}\n",
        r#",{"id":"FAKE-1","status":"PASS","evidence_refs":["ev-1"],"approval_ref":"appr-1"}]}"#,
        1,
    );
    ws.write_contract("acceptance-matrix.json", &extra)?;
    check_nr(&[], 1, "GUDS.MATRIX.UNKNOWN_ID", false, 31)?;

    let top_in_prog =
        build_matrix("PASS").replacen(r#""status":"READY""#, r#""status":"IN_PROGRESS""#, 1);
    ws.write_contract("acceptance-matrix.json", &top_in_prog)?;
    check_nr(&[], 1, "GUDS.RELEASE.NOT_READY", false, 30)?;
    Ok(())
}

/// 8. 工具错误与元开关：未知子命令、空参数、重复选项、注入与未知选项均返回 exit 2 及统一 `ERROR` JSON 信封。
#[test]
fn tool_errors_and_meta_flags_conform_to_contract() -> Result<(), String> {
    let ws = TempWorkspace::new("tool-errors")?;
    let root = ws.root_str()?;
    expect_tool_error_envelope(&run_json(&["--json"], 2)?, None)?;
    let raw_cases: [(&str, &[&str]); 4] = [
        ("unknown-cmd", &["unknown-cmd", "--json"]),
        ("validate", &["validate", "--root", "", "--json"]),
        (
            "validate",
            &["validate", "--root", root, "--root", root, "--json"],
        ),
        (
            "validate",
            &["validate", "--root", root, "--json", "--json"],
        ),
    ];
    for (cmd, args) in raw_cases {
        expect_tool_error_envelope(&run_json(args, 2)?, Some(cmd))?;
    }
    let sub_cases: [(&str, &[&str]); 6] = [
        ("impact", &["--base", "-rf"]),
        ("impact", &["--base", "HEAD..main"]),
        ("impact", &["--files", ""]),
        ("impact", &["--files", "a", "--base", "main"]),
        ("validate", &["--checks", ""]),
        ("validate", &["--bogus"]),
    ];
    for (cmd, extra) in sub_cases {
        expect_tool_error_envelope(&ws.json(cmd, extra, 2)?, Some(cmd))?;
    }

    let (v_code, v_out, _) = run_cli(&["--version"])?;
    if v_code != 0 || v_out.trim() != CHECKER_VERSION {
        return Err(format!("--version 异常: code={v_code}, out={v_out}"));
    }
    let (h_code, h_out, _) = run_cli(&["--help"])?;
    if h_code != 0 || !h_out.contains("validate") || !h_out.contains("release-check") {
        return Err(format!("--help 异常: code={h_code}, out={h_out}"));
    }
    let (empty_code, empty_out, _) = run_cli(&[])?;
    if empty_code != 0 || !empty_out.contains("validate") || !empty_out.contains("release-check") {
        return Err(format!(
            "无参调用须输出帮助并退出 0: code={empty_code}, out={empty_out}"
        ));
    }
    let (sub_h_code, sub_h_out, _) = run_cli(&["validate", "--root", root, "--help"])?;
    if sub_h_code != 0 || !sub_h_out.contains("validate") {
        return Err(format!(
            "validate --root <dir> --help 异常: code={sub_h_code}, out={sub_h_out}"
        ));
    }
    Ok(())
}

/// 9. 红队对抗（越权跨仓边与 FL-01 禁止边）：未授权 `X -> type/*` 命中 `UNAUTHORIZED`，`infra -> type/*` 命中 `FORBIDDEN`。
#[test]
fn redteam_unauthorized_cross_repo_edge_and_fl01_forbidden_fail() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-unauth-edge")?;
    ws.write_rel(
        "crates.lock.json",
        &build_crates_lock(&[("exchange_adapter", "market_data/exchange_adapter")]),
    )?;
    ws.write_rel(
        "type/domainx/Cargo.toml",
        "[package]\nname = \"domainx\"\nversion = \"0.1.0\"\n[dependencies]\ntemporal = { path = \"../temporal\" }\n",
    )?;
    ws.write_rel(
        "market_data/exchange_adapter/Cargo.toml",
        "[package]\nname = \"exchange_adapter\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = { path = \"../../type/decimalx\" }\n",
    )?;
    let unauth = scan_deps(&ws, 1)?;
    expect_str(&unauth, "status", "FAIL")?;
    expect_code(&unauth, "GUDS.DEPENDENCY.UNAUTHORIZED")?;

    ws.write_rel(
        "infra/redisx/Cargo.toml",
        "[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = { path = \"../../type/decimalx\" }\n",
    )?;
    let fl01 = scan_deps(&ws, 1)?;
    expect_str(&fl01, "status", "FAIL")?;
    expect_code(&fl01, "GUDS.DEPENDENCY.FORBIDDEN")
}

/// 10. 红队对抗（父目录软链与悬空软链）：实链与悬空父目录软链均须返回 exit 2 而非降级 exit 1。
#[test]
fn redteam_parent_dir_symlink_traversal_blocked_exit_2() -> Result<(), String> {
    #[cfg(unix)]
    {
        let (ws, outer) = TempWorkspace::nested("redteam-parent-symlink")?;
        let outside_contracts = outer.join("outside-contracts");
        let real_contracts = ws.root().join(CONTRACTS_REL);
        fs::rename(&real_contracts, &outside_contracts)
            .map_err(|e| format!("移动契约目录到仓外失败: {e}"))?;
        std::os::unix::fs::symlink(&outside_contracts, &real_contracts)
            .map_err(|e| format!("创建父目录符号链接失败: {e}"))?;

        expect_tool_error_envelope(&ws.json("validate", &[], 2)?, Some("validate"))?;
        expect_tool_error_envelope(&ws.json("release-check", &[], 2)?, Some("release-check"))?;

        let dangling_dir = ws.root().join("dangling_ev_dir");
        std::os::unix::fs::symlink(outer.join("never-created"), &dangling_dir)
            .map_err(|e| format!("创建悬空父目录软链失败: {e}"))?;
        let dangling_ev_path = dangling_dir.join("ev.json");
        let dangling_ev = dangling_ev_path
            .to_str()
            .ok_or_else(|| String::from("悬空证据路径非 UTF-8"))?;
        let ev_doc = ws.json(
            "validate",
            &["--checks", "evidence", "--evidence-file", dangling_ev],
            2,
        )?;
        expect_tool_error_envelope(&ev_doc, Some("validate"))?;
    }
    Ok(())
}

/// 11. 红队对抗（`crates.lock.json` 路径穿越）：含 `../outside` 逃逸工作区边界时必须被拦截并返回 exit 2。
#[test]
fn redteam_crates_lock_path_traversal_blocked_exit_2() -> Result<(), String> {
    let (ws, outer) = TempWorkspace::nested("redteam-lock-traversal")?;
    let outside_dir = outer.join("outside");
    fs::create_dir_all(&outside_dir).map_err(|e| format!("创建仓外目录失败: {e}"))?;
    fs::write(
        outside_dir.join("Cargo.toml"),
        "[package]\nname = \"outside\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = \"0.1\"\n",
    )
    .map_err(|e| format!("写入仓外 Cargo.toml 失败: {e}"))?;

    ws.write_rel(
        "crates.lock.json",
        &build_crates_lock(&[("outside", "../outside")]),
    )?;
    expect_tool_error_envelope(&scan_deps(&ws, 2)?, Some("validate"))
}

/// 12. 红队对抗（`--scan-cargo` 零清单）：工作区含 0 个 `Cargo.toml` 时必须 fail-closed 返回 exit 1。
#[test]
fn redteam_scan_cargo_zero_manifests_fail_closed_exit_1() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-scan-cargo-zero")?;
    let doc = scan_deps(&ws, 1)?;
    expect_str(&doc, "status", "FAIL")?;
    expect_code_prefix(&doc, "GUDS.DEPENDENCY.")
}

/// 13. 红队对抗（证据实盘门禁）：`FAIL`、`STALE`、无过期、`+08:00` 过期、`NOT_APPLICABLE`、非法 SHA 与缺失 SHA 均须阻断。
#[test]
fn redteam_evidence_fail_stale_no_expiry_tz_and_missing_sha_blocked() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-evidence")?;
    let now = Some("2026-12-10T00:00:00Z");
    let fresh = build_evidence("PASS", 0, "2099-12-31T23:59:59Z", "FRESH");
    expect_str(
        &evidence_gate(&ws, "fresh.json", &fresh, now, 0)?,
        "status",
        "PASS",
    )?;

    let ev_fail = build_evidence("FAIL", 1, "2099-12-31T23:59:59Z", "FRESH");
    let ev_stale = build_evidence("FAIL", 1, "2099-12-31T23:59:59Z", "STALE");
    let ev_tz = build_evidence("PASS", 0, "2026-12-10T01:00:00+08:00", "FRESH");
    let no_exp = format!(
        "{{\"schema\":\"ci-check-evidence/v1\",\"check_id\":\"guds-contracts-check\",\"result\":\"PASS\",\"exit_code\":0,\"commit_sha\":\"{VALID_COMMIT_SHA}\",\"started_at\":\"2026-12-08T00:00:00Z\",\"finished_at\":\"2026-12-08T00:00:02Z\",\"summary\":{{\"guds_freshness_status\":\"FRESH\"}}}}"
    );
    let na_bad = r#"{"schema":"ci-check-evidence/v1","check_id":"guds-contracts-check","result":"NOT_APPLICABLE","exit_code":0,"approval_ref":"DDR-057","commit_sha":"ABCDEF0123456789abcdef0123456789abcdef01","started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-12-31T23:59:59Z","summary":{"guds_freshness_status":"FRESH","valid_until":"2099-12-31T23:59:59Z"}}"#;
    let reject = |rel: &str, body: &str, ts: Option<&str>, code: &str| -> Result<(), String> {
        expect_code(&evidence_gate(&ws, rel, body, ts, 1)?, code)
    };
    reject("fail.json", &ev_fail, now, "GUDS.EVIDENCE.INVALID")?;
    reject("stale-no-now.json", &ev_stale, None, "GUDS.EVIDENCE.STALE")?;
    reject(
        "no-expiry.json",
        &no_exp,
        now,
        "GUDS.EVIDENCE.MISSING_EXPIRY",
    )?;
    reject("tz-expired.json", &ev_tz, now, "GUDS.EVIDENCE.STALE")?;
    reject("na-bad-sha.json", na_bad, now, "GUDS.EVIDENCE.INVALID")?;

    let no_sha = r#"{"schema":"ci-check-evidence/v1","check_id":"guds-contracts-check","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-12-31T23:59:59Z","summary":{"guds_freshness_status":"FRESH","valid_until":"2099-12-31T23:59:59Z"}}"#;
    let missing_sha_doc = evidence_gate(&ws, "no-sha.json", no_sha, now, 1)?;
    expect_str(&missing_sha_doc, "status", "FAIL")?;
    expect_code_prefix(&missing_sha_doc, "GUDS.EVIDENCE.")
}

/// 14. 红队对抗（截断验收矩阵）：仅含 1 项 `PASS` 的矩阵在 `release-check` 中绝不放行 `READY`（exit 1）。
#[test]
fn redteam_truncated_acceptance_matrix_never_ready_exit_1() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-trunc-matrix")?;
    for (payload, expected_missing) in [
        (
            r#"{"schema_version":1,"status":"READY","items":[{"id":"AC-001","status":"PASS","evidence_refs":["ev-1"],"approval_ref":"appr-1"}]}"#,
            29,
        ),
        (
            r#"{"schema_version":1,"status":"READY","items":[{"id":"FAKE-1","status":"PASS","evidence_refs":["ev-1"],"approval_ref":"appr-1"}]}"#,
            30,
        ),
    ] {
        ws.write_contract("acceptance-matrix.json", payload)?;
        let doc = ws.json("release-check", &[], 1)?;
        expect_release_contract(&doc, "NOT_READY", false, 1, expected_missing, 0)?;
        if finding_codes(&doc)?.is_empty() {
            return Err(format!("截断矩阵必须输出非空 findings: {doc:?}"));
        }
    }
    Ok(())
}

/// 15. 红队对抗（`impact` 路径穿越）：含 `..` 穿越路径必须触发 `fallback_full == true` 并展开全量检查。
#[test]
fn redteam_impact_path_traversal_triggers_fallback_full() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-impact-traversal")?;
    for path in [
        "specs/features/042-global-unified-data-standard/../../../etc/passwd",
        "changelogs/../crates.lock.json",
    ] {
        expect_fallback_full(&ws.json("impact", &["--files", path], 0)?, None)?;
    }
    Ok(())
}

/// 16. 红队对抗（TOML 点分键、`[workspace].members` 绕过与 `owner/repo#123` AC-17 卫生拦截）。
#[test]
fn redteam_cargo_dotted_workspace_members_and_ac17_org_repo_refs() -> Result<(), String> {
    let check_fl01 = |tag: &str, files: &[(&str, &str)]| -> Result<(), String> {
        let ws = TempWorkspace::new(tag)?;
        for &(rel, body) in files {
            ws.write_rel(rel, body)?;
        }
        expect_code(&scan_deps(&ws, 1)?, "GUDS.DEPENDENCY.FORBIDDEN")
    };
    check_fl01(
        "redteam-root-dotted",
        &[(
            "infra/redisx/Cargo.toml",
            "dependencies.decimalx = { path = \"../../type/decimalx\" }\n[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n",
        )],
    )?;
    check_fl01(
        "redteam-target-dotted",
        &[(
            "infra/redisx/Cargo.toml",
            "[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n[target.'cfg(all())']\ndependencies.decimalx = { path = \"../../type/decimalx\" }\n",
        )],
    )?;
    check_fl01(
        "redteam-ws-members",
        &[
            ("infra/redisx/Cargo.toml", "[workspace]\nmembers = [\"crates/sub\"]\n"),
            (
                "infra/redisx/crates/sub/Cargo.toml",
                "[package]\nname = \"redisx-sub\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = { path = \"../../../type/decimalx\" }\n",
            ),
        ],
    )?;

    let ws = TempWorkspace::new("redteam-ac17-org-repo")?;
    for bad_ref in [
        "ZoneCNH/workspace#123",
        "https://github.com/ZoneCNH/workspace/issues/123",
        "https://github.com/ZoneCNH/workspace/pull/45",
    ] {
        let own = build_ownership(&[("Decimal", "decimalx", "type/decimalx")])
            .replace("docs/decisions/DDR-057.md", bad_ref);
        ws.write_contract("type-ownership-registry.json", &own)?;
        expect_code(
            &ws.json("validate", &["--checks", "ownership"], 1)?,
            "GUDS.HYGIENE.ISSUE_REF",
        )?;
    }
    Ok(())
}

/// 17. 红队对抗（`Cargo.toml` 深层嵌套 DoS、非法多字节转义/未闭合 `"""` 与 `[workspace].exclude` 跳过）。
#[test]
fn redteam_cargo_deep_nesting_malformed_escape_and_workspace_exclude() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-toml-hardening")?;
    let nested = format!(
        "[package]\nname = \"kernel\"\nversion = \"0.1.0\"\nnest = {}{}\n",
        "[".repeat(100),
        "]".repeat(100)
    );
    ws.write_rel("type/kernel/Cargo.toml", &nested)?;
    let started = Instant::now();
    let nest_doc = scan_deps(&ws, 2)?;
    let elapsed = started.elapsed();
    if elapsed > Duration::from_secs(5) {
        return Err(format!("深层嵌套 Cargo.toml 解析耗时过长: {elapsed:?}"));
    }
    expect_tool_error_envelope(&nest_doc, Some("validate"))?;

    for payload in [
        "[package]\nname = \"kernel\"\ndesc = \"\\中decimalx\"\n",
        "[package]\nname = \"kernel\"\ndesc = \"\"\"unclosed\n",
    ] {
        ws.write_rel("type/kernel/Cargo.toml", payload)?;
        expect_tool_error_envelope(&scan_deps(&ws, 2)?, Some("validate"))?;
    }

    let ws_exc = TempWorkspace::new("redteam-ws-exclude")?;
    ws_exc.write_rel(
        "infra/redisx/Cargo.toml",
        "[workspace]\nmembers = [\"*\"]\nexclude = [\"excluded_sub\"]\n",
    )?;
    ws_exc.write_rel(
        "infra/redisx/included_sub/Cargo.toml",
        "[package]\nname = \"redisx-included\"\nversion = \"0.1.0\"\n",
    )?;
    ws_exc.write_rel(
        "infra/redisx/excluded_sub/Cargo.toml",
        "[package]\nname = \"redisx-excluded\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = { path = \"../../../type/decimalx\" }\n",
    )?;
    expect_str(&scan_deps(&ws_exc, 0)?, "status", "PASS")
}

/// 18. 红队对抗（`impact`：`market_data/README.md` 防误命中、`type/kernel` 反向传递闭包与 `--files/--base` 互斥）。
#[test]
fn redteam_impact_readme_reverse_closure_and_mutex_flags() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-impact-hardening")?;
    ws.write_rel(
        "crates.lock.json",
        &build_crates_lock(&[
            ("market_data.rs", "market_data.rs"),
            ("binance", "market_data/binance.rs"),
        ]),
    )?;
    let md_doc = ws.json("impact", &["--files", "market_data/README.md"], 0)?;
    expect_fallback_full(&md_doc, Some("market_data/README.md"))?;

    ws.write_rel(
        EDGE_ROSTER_REL,
        r#"{"schema_version":1,"policy_version":"type-unification-edges/v1","infra_crates":["redisx"],"type_crates":["kernel","decimalx","temporal","domainx"],"edges":[{"edge_id":"E-01","from_repo":"decimalx","to_repo":"kernel","admission_status":"AUTHORIZED","authorized":true},{"edge_id":"E-02","from_repo":"domainx","to_repo":"decimalx","admission_status":"AUTHORIZED","authorized":true},{"edge_id":"E-03","from_repo":"binance","to_repo":"domainx","admission_status":"AUTHORIZED","authorized":true}]}"#,
    )?;
    for (rel, body) in [
        ("type/kernel/Cargo.toml", "[package]\nname = \"kernel\"\nversion = \"0.1.0\"\n"),
        ("type/decimalx/Cargo.toml", "[package]\nname = \"decimalx\"\nversion = \"0.1.0\"\n[dependencies]\nkernel = { path = \"../kernel\" }\n"),
        ("type/domainx/Cargo.toml", "[package]\nname = \"domainx\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = { path = \"../decimalx\" }\n"),
        ("market_data/binance.rs/Cargo.toml", "[package]\nname = \"binance\"\nversion = \"0.1.0\"\n[dependencies]\ndomainx = { path = \"../../type/domainx\" }\n"),
    ] {
        ws.write_rel(rel, body)?;
    }
    let rev_doc = ws.json("impact", &["--files", "type/kernel/src/lib.rs"], 0)?;
    expect_str(&rev_doc, "status", "PASS")?;
    if summary_bool(&rev_doc, "fallback_full")? {
        return Err(format!("已登记 kernel 变更不应全量回退: {rev_doc:?}"));
    }
    for repo in ["kernel", "decimalx", "domainx", "binance"] {
        summary_has(&rev_doc, "affected_subrepos", repo)?;
    }
    let has_redisx = summary_field(&rev_doc, "affected_subrepos")
        .and_then(JsonValue::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("redisx")));
    if has_redisx {
        return Err(format!("反向传递闭包不应误包含无关仓 redisx: {rev_doc:?}"));
    }
    expect_tool_error_envelope(
        &ws.json("impact", &["--files", "a", "--base", "main"], 2)?,
        Some("impact"),
    )
}

/// 19. R4 红队对抗（`workspace` 显式成员抗 `exclude=["*"]`、`crates/foo*` 匹配 `crates/foo` 与缺 `edge-roster.json` 全量回退）。
#[test]
fn redteam_r4_workspace_glob_exclude_and_missing_edge_roster() -> Result<(), String> {
    let ws_exc = TempWorkspace::new("redteam-r4-exc-star")?;
    ws_exc.write_rel(
        "infra/redisx/Cargo.toml",
        "[workspace]\nmembers = [\"crates/sub\"]\nexclude = [\"*\"]\n",
    )?;
    ws_exc.write_rel(
        "infra/redisx/crates/sub/Cargo.toml",
        "[package]\nname = \"redisx-sub\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = { path = \"../../../type/decimalx\" }\n",
    )?;
    expect_code(&scan_deps(&ws_exc, 1)?, "GUDS.DEPENDENCY.FORBIDDEN")?;

    let ws_glob = TempWorkspace::new("redteam-r4-glob-prefix")?;
    ws_glob.write_rel(
        "infra/redisx/Cargo.toml",
        "[workspace]\nmembers = [\"crates/foo*\"]\n",
    )?;
    ws_glob.write_rel(
        "infra/redisx/crates/foo/Cargo.toml",
        "[package]\nname = \"redisx-foo\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = { path = \"../../../type/decimalx\" }\n",
    )?;
    expect_code(&scan_deps(&ws_glob, 1)?, "GUDS.DEPENDENCY.FORBIDDEN")?;

    let ws_no_roster = TempWorkspace::new("redteam-r4-missing-roster")?;
    fs::remove_file(ws_no_roster.root().join(EDGE_ROSTER_REL))
        .map_err(|e| format!("移除 edge-roster.json 失败: {e}"))?;
    let fb_doc = ws_no_roster.json("impact", &["--files", "type/kernel/src/lib.rs"], 0)?;
    expect_fallback_full(&fb_doc, None)
}

/// 20. R1-B 红队对抗：重复键、重开表头、8KB 深度放大防爆栈、内联表不可变、多行键拒止（exit 2）与表数组子表隔离（exit 0）。
#[test]
fn redteam_r1b_toml_security_and_array_table_isolation() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-r1b-toml")?;
    let amp_8kb = format!(
        "[package]\nname = \"kernel\"\nversion = \"0.1.0\"\nk = {}\"1\"{}\n",
        "{ a.b.c.d.e.f.g.h = ".repeat(400),
        " }".repeat(400)
    );
    let reject_payloads = [
        "[package]\nname = \"kernel\"\n[dependencies]\ndecimalx = { path = \"../decimalx\" }\ndecimalx = \"0.1\"\n",
        "[package]\nname = \"kernel\"\n[dependencies]\na = \"0.1\"\n[dependencies]\nb = \"0.2\"\n",
        amp_8kb.as_str(),
        "[package]\nname = \"kernel\"\n[dependencies]\nx = { a = { b = \"1\" }, a.c = \"2\" }\n",
        "[package]\nname = \"kernel\"\n[dependencies]\n\"\"\"decimalx\"\"\" = \"0.1\"\n",
        "[package]\nname = \"kernel\"\n[dependencies]\n'''decimalx''' = \"0.1\"\n",
        "[package]\nname = \"kernel\"\nfoo = 1 bar = \"decimalx\"\n",
        "[package]\nname = \"kernel\"\ndesc = \"\"\"hello\"\"\"\"\"\"\n",
    ];
    for payload in reject_payloads {
        ws.write_rel("type/kernel/Cargo.toml", payload)?;
        let started = Instant::now();
        let doc = scan_deps(&ws, 2)?;
        if started.elapsed() > Duration::from_secs(5) {
            return Err(String::from("畸形/深度放大 Cargo.toml 校验耗时过长"));
        }
        expect_tool_error_envelope(&doc, Some("validate"))?;
    }

    let ws_arr = TempWorkspace::new("redteam-r1b-array-iso")?;
    ws_arr.write_rel(
        "infra/redisx/Cargo.toml",
        concat!(
            "[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n",
            "[[dependencies]]\nname = \"fake\"\n",
            "[dependencies.decimalx]\npath = \"../../type/decimalx\"\n",
            "[[target]]\nname = \"fake-target\"\n",
            "[target.x.dependencies]\nkernel = { path = \"../../type/kernel\" }\n",
        ),
    )?;
    expect_str(&scan_deps(&ws_arr, 0)?, "status", "PASS")
}
