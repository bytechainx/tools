// [INPUT]: 依赖 `tests/common/mod.rs` 共享工作区基座与 `guds_validator::json::JsonValue`
// [OUTPUT]: 提供覆盖 Cargo 清单、release-check 契约、evidence 校验、impact 影响分析边角语义与三重复验收矩阵 ID 去重的 SDD 跨语言一致性测试套件
// [POS]: `tests/` 下的 SDD 跨语言对齐与去重回归集成测试套件，与 `tests/sdd_spec.rs` 互补锁定核心契约边界
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 校验器 SDD 跨语言对齐与重复 ID 去重回归集成测试。

#![forbid(unsafe_code)]

mod common;

use guds_validator::json::JsonValue;

use common::{
    build_crates_lock, build_evidence, build_matrix, expect_release_contract, expect_str,
    expect_tool_error_envelope, finding_codes, summary_field, TempWorkspace, VALID_COMMIT_SHA,
};

fn expect_finding(doc: &JsonValue, code: &str) -> Result<(), String> {
    let codes = finding_codes(doc)?;
    if !codes.iter().any(|c| c == code) {
        return Err(format!("期望命中发现码 {code}，实际={codes:?}"));
    }
    Ok(())
}

fn expect_array_contains(doc: &JsonValue, key: &str, needle: &str) -> Result<(), String> {
    let arr = summary_field(doc, key)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("摘要缺少数组字段 {key}，报告={doc:?}"))?;
    if !arr.iter().any(|v| v.as_str() == Some(needle)) {
        return Err(format!("摘要 {key} 缺少 {needle:?}，实际={arr:?}"));
    }
    Ok(())
}

/// 回归 8（Iter 4 对齐）：锁定内联表尾随逗号、`workspace` 非法模式、非对象矩阵 exit 2、AC-17 追加 `NOT_READY`、STALE+FAIL 去重与 `impact` 边角路径语义。
#[test]
fn sdd_reg_iter4_parity_cargo_release_evidence_and_impact() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reg-iter4-parity")?;

    // 1. Cargo 内联表尾随逗号与 [workspace].members/exclude 非法模式（./、尾 /、中间段 *）均返回 exit 2。
    let bad_manifests = [
        "[package]\nname = \"kernel\"\n[dependencies]\ndecimalx = { path = \"../decimalx\", }\n",
        "[workspace]\nmembers = [\"./crates/sub\"]\n",
        "[workspace]\nmembers = [\"crates/sub/\"]\n",
        "[workspace]\nmembers = [\"crates/*/sub\"]\n",
        "[workspace]\nmembers = [\"crates/sub\"]\nexclude = [\"./crates/sub\"]\n",
        "[workspace]\nmembers = [\"crates/sub\"]\nexclude = [\"crates/sub/\"]\n",
        "[workspace]\nmembers = [\"crates/sub\"]\nexclude = [\"crates/*/sub\"]\n",
    ];
    for body in bad_manifests {
        ws.write_rel("type/kernel/Cargo.toml", body)?;
        let err_doc = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 2)?;
        expect_tool_error_envelope(&err_doc, Some("validate"))?;
    }

    // 2. release-check 非对象矩阵返回 exit 2；全 PASS 命中 AC-17 同步追加 GUDS.RELEASE.NOT_READY。
    ws.write_contract("acceptance-matrix.json", "[]")?;
    let non_obj = ws.json("release-check", &[], 2)?;
    expect_tool_error_envelope(&non_obj, Some("release-check"))?;

    let ac17_only = build_matrix("PASS").replacen(
        r#""status":"READY""#,
        r#""status":"READY","note":"see https://github.com/ZoneCNH/workspace/issues/77""#,
        1,
    );
    ws.write_contract("acceptance-matrix.json", &ac17_only)?;
    let rel_doc = ws.json("release-check", &[], 1)?;
    expect_release_contract(&rel_doc, "NOT_READY", false, 30, 0, 0)?;
    expect_finding(&rel_doc, "GUDS.HYGIENE.ISSUE_REF")?;
    expect_finding(&rel_doc, "GUDS.RELEASE.NOT_READY")?;

    // 3. evidence STALE+FAIL 仅报 STALE 不重复追加 INVALID；非 STALE 的 FAIL 仍报 INVALID。
    let run_ev = |p: &str| {
        ws.json(
            "validate",
            &[
                "--checks",
                "evidence",
                "--require-evidence",
                "--evidence-file",
                p,
                "--now",
                "2026-12-10T00:00:00Z",
            ],
            1,
        )
    };
    let stale_fail_p = ws.write_rel(
        "ev-stale-fail.json",
        &build_evidence("FAIL", 1, "2099-12-31T23:59:59Z", "STALE"),
    )?;
    let stale_doc = run_ev(&stale_fail_p)?;
    expect_finding(&stale_doc, "GUDS.EVIDENCE.STALE")?;
    if finding_codes(&stale_doc)?
        .iter()
        .any(|c| c == "GUDS.EVIDENCE.INVALID")
    {
        return Err(format!(
            "STALE+FAIL 不得重复追加 GUDS.EVIDENCE.INVALID：{stale_doc:?}"
        ));
    }
    let fresh_fail_p = ws.write_rel(
        "ev-fresh-fail.json",
        &build_evidence("FAIL", 1, "2099-12-31T23:59:59Z", "FRESH"),
    )?;
    expect_finding(&run_ev(&fresh_fail_p)?, "GUDS.EVIDENCE.INVALID")?;

    // 4. impact 边角：040- 嵌套回退、尾 / 与控制字符、./a/../b 原样保留、macro_data 两段登记。
    for bad_path in [
        "specs/features/040-foo/bar/contracts/edge-roster.json",
        "type/kernel/",
        "type/kernel/src/\tlib.rs",
        "./a/../b",
    ] {
        let fb = ws.json("impact", &["--files", bad_path], 0)?;
        if summary_field(&fb, "fallback_full").and_then(JsonValue::as_bool) != Some(true) {
            return Err(format!("{bad_path:?} 必须触发 fallback_full=true: {fb:?}"));
        }
        expect_array_contains(&fb, "unknown_files", bad_path)?;
    }
    let ok_040 = ws.json(
        "impact",
        &[
            "--files",
            "specs/features/040-demo/contracts/edge-roster.json",
        ],
        0,
    )?;
    if summary_field(&ok_040, "fallback_full").and_then(JsonValue::as_bool) != Some(false) {
        return Err(format!("合法单段 040- 路径不应全量回退: {ok_040:?}"));
    }
    ws.write_rel(
        "crates.lock.json",
        &build_crates_lock(&[("macro_data", "macro_data")]),
    )?;
    let md_ok = ws.json("impact", &["--files", "macro_data/Cargo.toml"], 0)?;
    if summary_field(&md_ok, "fallback_full").and_then(JsonValue::as_bool) != Some(false) {
        return Err(format!("已登记两段 macro_data 不应全量回退: {md_ok:?}"));
    }
    expect_array_contains(&md_ok, "affected_subrepos", "macro_data")
}

/// 回归 9（Iter 5 对齐）：锁定 `projection-manifest` 空/null 回退 `contract_digest`、`exclude=["."]` 与 257 不存在成员 exit 2、以及 RFC 3339 10 位小数秒拒止。
#[test]
fn sdd_reg_iter5_parity_manifest_fallback_ws_limits_and_frac_seconds() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reg-iter5-parity")?;
    let run_ev = |ev: &str, now: &str, code: i32| {
        ws.json(
            "validate",
            &[
                "--checks",
                "evidence",
                "--require-evidence",
                "--evidence-file",
                ev,
                "--now",
                now,
            ],
            code,
        )
    };

    // 1. source_contract_digest 为 null 或 "" 时回退到 contract_digest。
    let d = "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1";
    let mk = |cd: &str| {
        format!(
            "{{\"schema\":\"ci-check-evidence/v1\",\"check_id\":\"guds-contracts-check\",\"result\":\"PASS\",\"exit_code\":0,\"commit_sha\":\"{VALID_COMMIT_SHA}\",\"started_at\":\"2026-12-08T00:00:00Z\",\"finished_at\":\"2026-12-08T00:00:02Z\",\"expires_at\":\"2099-12-31T23:59:59Z\",\"summary\":{{\"guds_freshness_status\":\"FRESH\",\"valid_until\":\"2099-12-31T23:59:59Z\",\"contract_digest\":\"{cd}\"}}}}"
        )
    };
    let ok_ev = ws.write_rel("ev-fb-ok.json", &mk(&format!("sha256:{d}")))?;
    let bad_ev = ws.write_rel(
        "ev-fb-bad.json",
        &mk("sha256:0000000000000000000000000000000000000000000000000000000000000001"),
    )?;
    for src_val in ["null", "\"\""] {
        let m = format!(
            "{{\"schema_version\":1,\"source_contract_digest\":{src_val},\"contract_digest\":\"sha256:{d}\",\"projections\":[]}}"
        );
        ws.write_contract("projection-manifest.json", &m)?;
        expect_str(
            &run_ev(&ok_ev, "2026-12-10T00:00:00Z", 0)?,
            "status",
            "PASS",
        )?;
        expect_finding(
            &run_ev(&bad_ev, "2026-12-10T00:00:00Z", 1)?,
            "GUDS.EVIDENCE.STALE",
        )?;
    }

    // 2. exclude=["."], members=[""] / ["./"], 及 257 不存在成员均 exit 2；256 放行。
    let join_m = |n: usize| {
        (0..n)
            .map(|i| format!("\"m{i}\""))
            .collect::<Vec<_>>()
            .join(",")
    };
    ws.write_rel(
        "type/kernel/Cargo.toml",
        &format!("[workspace]\nmembers = [{}]\n", join_m(256)),
    )?;
    expect_str(
        &ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 0)?,
        "status",
        "PASS",
    )?;
    for body in [
        "[workspace]\nmembers = [\"crates/sub\"]\nexclude = [\".\"]\n".to_string(),
        "[workspace]\nmembers = [\"\"]\n".to_string(),
        "[workspace]\nmembers = [\"./\"]\n".to_string(),
        format!("[workspace]\nmembers = [{}]\n", join_m(257)),
    ] {
        ws.write_rel("type/kernel/Cargo.toml", &body)?;
        let err_doc = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 2)?;
        expect_tool_error_envelope(&err_doc, Some("validate"))?;
    }

    // 3. RFC 3339 10 位小数秒拒止（证据 exit 1 / --now exit 2），9 位放行。
    ws.write_contract(
        "projection-manifest.json",
        r#"{"schema_version":1,"projections":[]}"#,
    )?;
    let ev9 = ws.write_rel(
        "ev-frac-9.json",
        &build_evidence("PASS", 0, "2099-12-31T23:59:59.123456789Z", "FRESH"),
    )?;
    expect_str(
        &run_ev(&ev9, "2026-12-10T00:00:00.123456789Z", 0)?,
        "status",
        "PASS",
    )?;
    let ev10 = ws.write_rel(
        "ev-frac-10.json",
        &build_evidence("PASS", 0, "2099-12-31T23:59:59.1234567890Z", "FRESH"),
    )?;
    expect_finding(
        &run_ev(&ev10, "2026-12-10T00:00:00Z", 1)?,
        "GUDS.EVIDENCE.INVALID",
    )?;
    let bad_now = run_ev(&ev9, "2026-12-10T00:00:00.1234567890Z", 2)?;
    expect_tool_error_envelope(&bad_now, Some("validate"))
}

/// 回归 10：验收矩阵含 3 份相同 `AC-001` 时，返回 exit 1、`NOT_READY`、`duplicate_count == 2`，且 `GUDS.MATRIX.DUPLICATE_ID` 去重为 1 条并附带 `GUDS.RELEASE.NOT_READY`。
#[test]
fn sdd_reg_release_check_triple_same_id_dedupe() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reg-triple-dup-id")?;
    let dup_item =
        r#"{"id":"AC-001","status":"PASS","evidence_refs":["ev-1"],"approval_ref":"appr-1"}"#;
    let triple_matrix =
        build_matrix("PASS").replacen("]}\n", &format!(",{dup_item},{dup_item}]}}"), 1);
    ws.write_contract("acceptance-matrix.json", &triple_matrix)?;

    let doc = ws.json("release-check", &[], 1)?;
    expect_release_contract(&doc, "NOT_READY", false, 32, 0, 2)?;
    let codes = finding_codes(&doc)?;
    let dup_hits = codes
        .iter()
        .filter(|c| c.as_str() == "GUDS.MATRIX.DUPLICATE_ID")
        .count();
    let not_ready_hits = codes
        .iter()
        .filter(|c| c.as_str() == "GUDS.RELEASE.NOT_READY")
        .count();
    if dup_hits != 1 || not_ready_hits != 1 || codes.len() != 2 {
        return Err(format!(
            "3 份 AC-001 应去重为 1 条 DUPLICATE_ID + 1 条 NOT_READY，实际={codes:?}"
        ));
    }
    Ok(())
}
