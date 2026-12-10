// [INPUT]: 依赖 `tests/common/mod.rs` 共享工作区基座、`guds_validator::json::JsonValue` 与 `std::fs`
// [OUTPUT]: 提供覆盖 GUDS v1.0.0 6 大核心能力域、4 类必拒反例与 9 项规范/对抗回归的 SDD 规格不变量测试套件
// [POS]: `tests/` 下对应 `rust-v2.1.yml` `SCORED` 规范的 SDD 规格验证测试，锁定需求规格与实现行为同构
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 校验器 SDD 规范契约集成测试。

#![forbid(unsafe_code)]

mod common;

use std::fs;

use guds_validator::json::JsonValue;

use common::{
    build_crates_lock, build_evidence, build_matrix, build_ownership, expect_release_contract,
    expect_str, expect_tool_error_envelope, finding_codes, summary_field, TempWorkspace,
    CONTRACTS_REL, EDGE_ROSTER_REL, VALID_COMMIT_SHA,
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

/// 能力 1（注册表校验）：合法注册表通过，缺失必需注册表文件命中 `GUDS.REGISTRY.MISSING_FILE`。
#[test]
fn sdd_capability_1_registry_valid_and_missing_file() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-cap1-registry")?;
    let ok = ws.json("validate", &["--checks", "registry"], 0)?;
    expect_str(&ok, "status", "PASS")?;

    let target = ws.root().join(CONTRACTS_REL).join("dataset-registry.json");
    fs::remove_file(&target).map_err(|e| format!("删除契约文件失败: {e}"))?;
    let missing = ws.json("validate", &["--checks", "registry"], 1)?;
    expect_finding(&missing, "GUDS.REGISTRY.MISSING_FILE")
}

/// 能力 2（类型唯一所有权校验）：唯一所有权通过，`owner_path` 与锁文件失配时被拦截。
#[test]
fn sdd_capability_2_ownership_unique_and_path_mismatch() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-cap2-ownership")?;
    let ok = ws.json("validate", &["--checks", "ownership"], 0)?;
    expect_str(&ok, "status", "PASS")?;

    ws.write_contract(
        "type-ownership-registry.json",
        &build_ownership(&[("Decimal", "decimalx", "type/wrong_dir")]),
    )?;
    let bad = ws.json("validate", &["--checks", "ownership"], 1)?;
    expect_finding(&bad, "GUDS.OWNERSHIP.MISSING_REPO_REF")
}

/// 能力 3（跨仓依赖 DAG 校验）：白名单内无环 `Cargo.toml` 依赖边在 `--scan-cargo` 下通过。
#[test]
fn sdd_capability_3_dependencies_dag_whitelisted_cargo_pass() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-cap3-deps")?;
    ws.write_rel(
        "type/domainx/Cargo.toml",
        "[package]\nname = \"domainx\"\nversion = \"0.1.0\"\n\n[dependencies]\ntemporal = { path = \"../temporal\" }\n",
    )?;
    let ok = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 0)?;
    expect_str(&ok, "status", "PASS")
}

/// 能力 4（契约一致性校验）：验收矩阵存在重复 ID 且缺失必需 ID 时同时报出 `DUPLICATE_ID` 与 `MISSING_ID`。
#[test]
fn sdd_capability_4_contracts_matrix_duplicate_and_missing_id() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-cap4-contracts")?;
    let mut items: Vec<String> = (1..=19)
        .map(|n| {
            format!(
                "{{\"id\":\"AC-{n:03}\",\"status\":\"PASS\",\"evidence_refs\":[\"ev-1\"],\"approval_ref\":\"appr-1\"}}"
            )
        })
        .collect();
    items.push(String::from(
        r#"{"id":"AC-001","status":"PASS","evidence_refs":["ev-1"],"approval_ref":"appr-1"}"#,
    ));
    for n in 0..=9 {
        items.push(format!(
            "{{\"id\":\"GATE-L{n}\",\"status\":\"PASS\",\"evidence_refs\":[\"ev-1\"],\"approval_ref\":\"appr-1\"}}"
        ));
    }
    ws.write_contract(
        "acceptance-matrix.json",
        &format!(
            "{{\"schema_version\":1,\"status\":\"READY\",\"items\":[{}]}}",
            items.join(",")
        ),
    )?;
    let bad = ws.json("validate", &["--checks", "contracts"], 1)?;
    expect_finding(&bad, "GUDS.MATRIX.DUPLICATE_ID")?;
    expect_finding(&bad, "GUDS.MATRIX.MISSING_ID")
}

/// 能力 5（影响分析）：精准子仓路径返回窄集合，控制面锁文件与未知路径 fail-closed 全量回退。
#[test]
fn sdd_capability_5_impact_precision_and_fail_closed() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-cap5-impact")?;
    let type_doc = ws.json("impact", &["--files", "type/decimalx/src/lib.rs"], 0)?;
    if summary_field(&type_doc, "fallback_full").and_then(JsonValue::as_bool) != Some(false) {
        return Err(format!("type 子仓应精准映射而非全量回退: {type_doc:?}"));
    }
    expect_array_contains(&type_doc, "affected_subrepos", "decimalx")?;
    expect_array_contains(&type_doc, "affected_checks", "ownership")?;
    expect_array_contains(&type_doc, "affected_checks", "dependencies")?;

    let infra_doc = ws.json("impact", &["--files", "infra/redisx/src/lib.rs"], 0)?;
    if summary_field(&infra_doc, "fallback_full").and_then(JsonValue::as_bool) != Some(false) {
        return Err(format!("infra 子仓应精准映射而非全量回退: {infra_doc:?}"));
    }
    expect_array_contains(&infra_doc, "affected_subrepos", "redisx")?;
    expect_array_contains(&infra_doc, "affected_checks", "dependencies")?;

    let lock_doc = ws.json("impact", &["--files", "crates.lock.json"], 0)?;
    if summary_field(&lock_doc, "fallback_full").and_then(JsonValue::as_bool) != Some(true) {
        return Err(format!(
            "crates.lock.json 变更必须触发全量回退: {lock_doc:?}"
        ));
    }
    expect_array_contains(&lock_doc, "affected_subrepos", "*")
}

/// 能力 6（证据预检与发布门禁）：完整 30 项 `PASS` 就绪放行，含 `FAIL`/`BLOCKED` 时拒止发布。
#[test]
fn sdd_capability_6_evidence_and_release_check_ready_vs_blocked() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-cap6-release")?;
    let ready = ws.json("release-check", &[], 0)?;
    expect_release_contract(&ready, "READY", false, 30, 0, 0)?;
    if !finding_codes(&ready)?.is_empty() {
        return Err(format!("全 PASS 发布预检 findings 应为空，实际={ready:?}"));
    }

    ws.write_contract("acceptance-matrix.json", &build_matrix("BLOCKED"))?;
    let blocked = ws.json("release-check", &[], 1)?;
    expect_release_contract(&blocked, "NOT_READY", false, 30, 0, 0)?;
    expect_finding(&blocked, "GUDS.RELEASE.NOT_READY")
}

/// 必拒反例 1（缺失引用）：所有权未登记仓、操作未登记错误码与别名未登记数据集全部被拒。
#[test]
fn sdd_reject_1_missing_refs_across_ownership_operation_and_alias() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reject1-missing-ref")?;
    ws.write_contract(
        "type-ownership-registry.json",
        &build_ownership(&[("PhantomId", "unregistered_crate", "type/unregistered_crate")]),
    )?;
    ws.write_contract(
        "operation-registry.json",
        r#"{"schema_version":1,"operations":[{"op_id":"op.bad","error_code":"GUDS.FAKE.NO_SUCH_CODE"}]}"#,
    )?;
    ws.write_contract(
        "alias-registry.json",
        r#"{"schema_version":1,"mappings":[{"mapping_id":"alias.ghost","dataset_id":"market.ghost.missing","stable_id":"market.ghost.missing","alias":"GHOST"}]}"#,
    )?;
    let doc = ws.json("validate", &[], 1)?;
    expect_finding(&doc, "GUDS.OWNERSHIP.MISSING_REPO_REF")?;
    let codes = finding_codes(&doc)?;
    let missing_ref_hits = codes
        .iter()
        .filter(|c| c.as_str() == "GUDS.REGISTRY.MISSING_REF" || c.starts_with("GUDS.FK."))
        .count();
    if missing_ref_hits < 2 {
        return Err(format!(
            "操作表与别名表缺失引用应至少命中 2 条发现，实际={codes:?}"
        ));
    }
    Ok(())
}

/// 必拒反例 2（重复所有者）：两个受管仓同时声明核心类型 `EntityId` 必须命中 `DUPLICATE_OWNER`。
#[test]
fn sdd_reject_2_duplicate_type_owner_across_crates() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reject2-dup-owner")?;
    ws.write_contract(
        "type-ownership-registry.json",
        &build_ownership(&[
            ("EntityId", "kernel", "type/kernel"),
            ("EntityId", "domainx", "type/domainx"),
        ]),
    )?;
    let doc = ws.json("validate", &["--checks", "ownership"], 1)?;
    expect_finding(&doc, "GUDS.OWNERSHIP.DUPLICATE_OWNER")
}

/// 必拒反例 3（依赖循环与越权边）：同场景同时验证 FL-01 禁止边、未授权越权边与 2 节点环路。
#[test]
fn sdd_reject_3_cycle_fl01_forbidden_and_unauthorized_edge() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reject3-deps")?;
    ws.write_rel(
        "crates.lock.json",
        &build_crates_lock(&[
            ("adapter", "market_data/adapter"),
            ("alpha", "crates/alpha"),
            ("beta", "crates/beta"),
        ]),
    )?;
    ws.write_rel(
        "infra/redisx/Cargo.toml",
        "[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n\n[dependencies]\ndecimalx = { path = \"../../type/decimalx\" }\n",
    )?;
    ws.write_rel(
        "market_data/adapter/Cargo.toml",
        "[package]\nname = \"adapter\"\nversion = \"0.1.0\"\n\n[dependencies]\ndecimalx = { path = \"../../type/decimalx\" }\n",
    )?;
    ws.write_rel(
        "crates/alpha/Cargo.toml",
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\n\n[dependencies]\nbeta = { path = \"../beta\" }\n",
    )?;
    ws.write_rel(
        "crates/beta/Cargo.toml",
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\n\n[dependencies]\nalpha = { path = \"../alpha\" }\n",
    )?;

    let doc = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_finding(&doc, "GUDS.DEPENDENCY.FORBIDDEN")?;
    expect_finding(&doc, "GUDS.DEPENDENCY.UNAUTHORIZED")?;
    expect_finding(&doc, "GUDS.DEPENDENCY.CYCLE")
}

/// 必拒反例 4（缺证与证据失效）：强制模式缺证报 `MISSING`，过期回执报 `STALE`，非法 SHA 报 `INVALID`。
#[test]
fn sdd_reject_4_missing_and_stale_evidence() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reject4-evidence")?;
    let missing = ws.json(
        "validate",
        &["--checks", "evidence", "--require-evidence"],
        1,
    )?;
    expect_finding(&missing, "GUDS.EVIDENCE.MISSING")?;

    let expired_path = ws.write_rel(
        "expired.json",
        &build_evidence("PASS", 0, "2026-12-09T00:00:00Z", "FRESH"),
    )?;
    let stale = ws.json(
        "validate",
        &[
            "--checks",
            "evidence",
            "--require-evidence",
            "--evidence-file",
            &expired_path,
            "--now",
            "2026-12-10T00:00:00Z",
        ],
        1,
    )?;
    expect_finding(&stale, "GUDS.EVIDENCE.STALE")?;

    let na_path = ws.write_rel(
        "na-invalid-sha.json",
        r#"{"schema":"ci-check-evidence/v1","check_id":"guds-contracts-check","result":"NOT_APPLICABLE","exit_code":0,"approval_ref":"DDR-057","candidate_sha":"not-hex","started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-01-01T00:00:00Z","summary":{"guds_freshness_status":"FRESH","valid_until":"2099-01-01T00:00:00Z"}}"#,
    )?;
    let na_res = ws.json(
        "validate",
        &[
            "--checks",
            "evidence",
            "--require-evidence",
            "--evidence-file",
            &na_path,
            "--now",
            "2026-12-10T00:00:00Z",
        ],
        1,
    )?;
    expect_finding(&na_res, "GUDS.EVIDENCE.INVALID")
}

/// 回归 1：根表点分键、`[target.<cfg>]` 点分键与 `[workspace].members` 成员均不得绕过 FL-01 禁止边检测。
#[test]
fn sdd_reg_cargo_dotted_keys_and_workspace_members_fl01_blocked() -> Result<(), String> {
    let ws_root = TempWorkspace::new("sdd-reg-root-dotted")?;
    ws_root.write_rel(
        "infra/redisx/Cargo.toml",
        "dependencies.decimalx = { path = \"../../type/decimalx\" }\n\n[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n",
    )?;
    let d1 = ws_root.json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_finding(&d1, "GUDS.DEPENDENCY.FORBIDDEN")?;

    let ws_target = TempWorkspace::new("sdd-reg-target-dotted")?;
    ws_target.write_rel(
        "infra/redisx/Cargo.toml",
        "[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n\n[target.'cfg(all())']\ndependencies.decimalx = { path = \"../../type/decimalx\" }\n",
    )?;
    let d2 = ws_target.json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_finding(&d2, "GUDS.DEPENDENCY.FORBIDDEN")?;

    let ws_members = TempWorkspace::new("sdd-reg-ws-members")?;
    ws_members.write_rel(
        "infra/redisx/Cargo.toml",
        "[workspace]\nmembers = [\"crates/sub\"]\n",
    )?;
    ws_members.write_rel(
        "infra/redisx/crates/sub/Cargo.toml",
        "[package]\nname = \"redisx-sub\"\nversion = \"0.1.0\"\n\n[dependencies]\ndecimalx = { path = \"../../../type/decimalx\" }\n",
    )?;
    let d3 = ws_members.json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_finding(&d3, "GUDS.DEPENDENCY.FORBIDDEN")
}

/// 回归 2：父目录悬空软链必须返回 exit 2（`ToolError::Io`），不得降级为 exit 1。
#[test]
fn sdd_reg_dangling_parent_dir_symlink_returns_exit_2() -> Result<(), String> {
    #[cfg(unix)]
    {
        let (ws, outer) = TempWorkspace::nested("sdd-reg-dangling-parent")?;
        let dangling_dir = ws.root().join("dangling_dir");
        std::os::unix::fs::symlink(outer.join("nonexistent_target"), &dangling_dir)
            .map_err(|e| format!("创建悬空目录软链失败: {e}"))?;

        let ev_path = dangling_dir.join("ev.json");
        let ev_str = ev_path
            .to_str()
            .ok_or_else(|| String::from("证据路径非 UTF-8"))?;
        let ev_err = ws.json(
            "validate",
            &["--checks", "evidence", "--evidence-file", ev_str],
            2,
        )?;
        expect_tool_error_envelope(&ev_err, Some("validate"))?;

        let contracts_dir = ws.root().join(CONTRACTS_REL);
        fs::remove_dir_all(&contracts_dir).map_err(|e| format!("移除契约目录失败: {e}"))?;
        std::os::unix::fs::symlink(outer.join("ghost_contracts"), &contracts_dir)
            .map_err(|e| format!("创建悬空契约目录软链失败: {e}"))?;
        let reg_err = ws.json("validate", &["--checks", "registry"], 2)?;
        expect_tool_error_envelope(&reg_err, Some("validate"))?;
    }
    Ok(())
}

/// 回归 3：`release-check --advisory` 诚实返回 `status: "NOT_READY"` + 非空 `findings` + exit 0，并拒绝未知 ID 与顶层未就绪状态。
#[test]
fn sdd_reg_release_check_advisory_honest_unknown_id_and_top_status() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reg-release-honest")?;
    ws.write_contract("acceptance-matrix.json", &build_matrix("NOT_RUN"))?;
    let adv = ws.json("release-check", &["--advisory"], 0)?;
    expect_release_contract(&adv, "NOT_READY", true, 30, 0, 0)?;
    expect_finding(&adv, "GUDS.RELEASE.NOT_READY")?;

    let with_extra = build_matrix("PASS").replacen(
        "]}\n",
        r#",{"id":"EXTRA-99","status":"PASS","evidence_refs":["ev-1"],"approval_ref":"appr-1"}]}"#,
        1,
    );
    ws.write_contract("acceptance-matrix.json", &with_extra)?;
    let extra_doc = ws.json("release-check", &[], 1)?;
    expect_release_contract(&extra_doc, "NOT_READY", false, 31, 0, 0)?;
    expect_finding(&extra_doc, "GUDS.MATRIX.UNKNOWN_ID")?;

    let top_draft =
        build_matrix("PASS").replacen(r#""status":"READY""#, r#""status":"IN_PROGRESS""#, 1);
    ws.write_contract("acceptance-matrix.json", &top_draft)?;
    let top_doc = ws.json("release-check", &[], 1)?;
    expect_release_contract(&top_doc, "NOT_READY", false, 30, 0, 0)?;
    expect_finding(&top_doc, "GUDS.RELEASE.NOT_READY")
}

/// 回归 4：AC-17 捕获 `org/repo#123` 与 GitHub issues/pull URL，并拦截非字符串 `owner_path`/`authority_ref`。
#[test]
fn sdd_reg_ownership_ac17_owner_repo_urls_and_non_string_fields() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reg-ac17-hygiene")?;
    for bad_ref in [
        "org/repo#123",
        "https://github.com/org/repo/issues/123",
        "https://github.com/org/repo/pull/456",
    ] {
        let own = build_ownership(&[("Decimal", "decimalx", "type/decimalx")])
            .replace("docs/decisions/DDR-057.md", bad_ref);
        ws.write_contract("type-ownership-registry.json", &own)?;
        let doc = ws.json("validate", &["--checks", "ownership"], 1)?;
        expect_finding(&doc, "GUDS.HYGIENE.ISSUE_REF")?;
    }

    ws.write_contract(
        "type-ownership-registry.json",
        r#"{"schema_version":1,"entries":[{"type_name":"Decimal","owner_crate":"decimalx","owner_path":123,"authority_ref":456}]}"#,
    )?;
    let non_str = ws.json("validate", &["--checks", "ownership"], 1)?;
    expect_finding(&non_str, "GUDS.OWNERSHIP.SCHEMA_INVALID")
}

/// 回归 5：`impact` 数据域子仓强校验 `crates.lock.json` 登记，`macro_data/README.md` fail-closed 且 `affected_checks` 按码点序。
#[test]
fn sdd_reg_impact_data_domain_lock_fail_closed_and_codepoint_order() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reg-impact-data-domain")?;
    ws.write_rel(
        "crates.lock.json",
        &build_crates_lock(&[
            ("binance", "market_data/binance.rs"),
            ("fred.rs", "macro_data/fred.rs"),
        ]),
    )?;

    let ok = ws.json(
        "impact",
        &["--files", "market_data/binance.rs/src/lib.rs"],
        0,
    )?;
    if summary_field(&ok, "fallback_full").and_then(JsonValue::as_bool) != Some(false) {
        return Err(format!("已登记数据域子仓不应全量回退: {ok:?}"));
    }
    expect_array_contains(&ok, "affected_subrepos", "binance")?;
    let checks: Vec<&str> = summary_field(&ok, "affected_checks")
        .and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(JsonValue::as_str).collect())
        .unwrap_or_default();
    if checks != ["contracts", "dependencies", "evidence"] {
        return Err(format!("affected_checks 须按码点序输出，实际={checks:?}"));
    }

    for unknown in [
        "market_data/unregistered.rs/src/lib.rs",
        "macro_data/ghost.rs/src/lib.rs",
        "macro_data/README.md",
    ] {
        let fb = ws.json("impact", &["--files", unknown], 0)?;
        if summary_field(&fb, "fallback_full").and_then(JsonValue::as_bool) != Some(true) {
            return Err(format!("{unknown} 必须触发 fallback_full=true: {fb:?}"));
        }
        expect_array_contains(&fb, "unknown_files", unknown)?;
    }
    Ok(())
}

/// 回归 6（R4 对抗）：拦截 `/pull/` 伴随 `/issues/` 绕过与小写 `blocked_pending`，校验重复/缺失摘要计数，并验证 `sha256:` 契约摘要精确匹配。
#[test]
fn sdd_reg_r4_release_pull_bypass_lowercase_blocked_and_sha256_digest() -> Result<(), String> {
    let ws = TempWorkspace::new("sdd-reg-r4-release-ev")?;

    let pull_bypass = build_matrix("PASS").replacen(
        r#""status":"READY""#,
        r#""status":"READY","note":"see https://github.com/ZoneCNH/workspace/pull/42 (not /issues/x)""#,
        1,
    );
    ws.write_contract("acceptance-matrix.json", &pull_bypass)?;
    let pull_doc = ws.json("release-check", &[], 1)?;
    expect_release_contract(&pull_doc, "NOT_READY", false, 30, 0, 0)?;
    expect_finding(&pull_doc, "GUDS.HYGIENE.ISSUE_REF")?;

    let lower_blocked = build_matrix("PASS").replacen(
        r#""status":"READY""#,
        r#""status":"READY","real_consumer_slice":"blocked_pending""#,
        1,
    );
    ws.write_contract("acceptance-matrix.json", &lower_blocked)?;
    let blocked_doc = ws.json("release-check", &[], 1)?;
    expect_release_contract(&blocked_doc, "NOT_READY", false, 30, 0, 0)?;
    expect_finding(&blocked_doc, "GUDS.RELEASE.NOT_READY")?;

    let dup_matrix = build_matrix("PASS").replacen(r#""id":"AC-020""#, r#""id":"AC-001""#, 1);
    ws.write_contract("acceptance-matrix.json", &dup_matrix)?;
    let dup_doc = ws.json("release-check", &[], 1)?;
    expect_release_contract(&dup_doc, "NOT_READY", false, 30, 1, 1)?;
    expect_finding(&dup_doc, "GUDS.MATRIX.DUPLICATE_ID")?;
    expect_finding(&dup_doc, "GUDS.MATRIX.MISSING_ID")?;

    let digest = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    ws.write_contract(
        "projection-manifest.json",
        &format!(
            "{{\"schema_version\":1,\"source_contract_digest\":\"{digest}\",\"projections\":[]}}"
        ),
    )?;
    let make_ev = |cd: &str| {
        format!(
            "{{\"schema\":\"ci-check-evidence/v1\",\"check_id\":\"guds-contracts-check\",\"result\":\"PASS\",\"exit_code\":0,\"commit_sha\":\"{VALID_COMMIT_SHA}\",\"started_at\":\"2026-12-08T00:00:00Z\",\"finished_at\":\"2026-12-08T00:00:02Z\",\"expires_at\":\"2099-12-31T23:59:59Z\",\"summary\":{{\"guds_freshness_status\":\"FRESH\",\"valid_until\":\"2099-12-31T23:59:59Z\",\"contract_digest\":\"{cd}\"}}}}"
        )
    };
    let ok_path = ws.write_rel("ev-sha256-ok.json", &make_ev(&format!("sha256:{digest}")))?;
    let ok_doc = ws.json(
        "validate",
        &[
            "--checks",
            "evidence",
            "--require-evidence",
            "--evidence-file",
            &ok_path,
            "--now",
            "2026-12-10T00:00:00Z",
        ],
        0,
    )?;
    expect_str(&ok_doc, "status", "PASS")?;
    if !finding_codes(&ok_doc)?.is_empty() {
        return Err(format!(
            "带 sha256: 前缀的匹配摘要不应误报 STALE，实际={ok_doc:?}"
        ));
    }

    let bad_path = ws.write_rel(
        "ev-sha256-mismatch.json",
        &make_ev("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    )?;
    let bad_doc = ws.json(
        "validate",
        &[
            "--checks",
            "evidence",
            "--require-evidence",
            "--evidence-file",
            &bad_path,
            "--now",
            "2026-12-10T00:00:00Z",
        ],
        1,
    )?;
    expect_finding(&bad_doc, "GUDS.EVIDENCE.STALE")
}

/// 回归 7（R2-B）：`impact` 未知路径不得短路 `edge-roster.json` 校验，非对象/坏 JSON 返回 exit 2，多条畸形授权边逐条写入回退原因，控制面统一命中 `control-plane-fallback`。
#[test]
fn sdd_reg_impact_no_short_circuit_non_object_roster_and_control_plane_rule() -> Result<(), String>
{
    let ws = TempWorkspace::new("sdd-reg-impact-roster-parity")?;
    let cp = ws.json("impact", &["--files", "crates.lock.json"], 0)?;
    expect_array_contains(&cp, "matched_rules", "control-plane-fallback")?;
    expect_array_contains(
        &cp,
        "fallback_reasons",
        "命中控制面全量回退规则：control-plane-fallback",
    )?;

    ws.write_rel(
        EDGE_ROSTER_REL,
        r#"{"allowed_edges":[{"from":"a","authorized":true},{"from":"b","to":"","authorized":true}]}"#,
    )?;
    let multi = ws.json("impact", &["--files", "untracked/mystery.txt"], 0)?;
    if summary_field(&multi, "fallback_full").and_then(JsonValue::as_bool) != Some(true)
        || summary_field(&multi, "fallback_reasons_count").and_then(JsonValue::as_i64) != Some(3)
    {
        return Err(format!(
            "未知路径+2条畸形授权边须累加 3 条回退原因且不短路：{multi:?}"
        ));
    }

    for bad_roster in ["[]", "{not-json"] {
        ws.write_rel(EDGE_ROSTER_REL, bad_roster)?;
        let err_doc = ws.json("impact", &["--files", "untracked/mystery.txt"], 2)?;
        expect_tool_error_envelope(&err_doc, Some("impact"))?;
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
    let stale_fail_p = ws.write_rel(
        "ev-stale-fail.json",
        &build_evidence("FAIL", 1, "2099-12-31T23:59:59Z", "STALE"),
    )?;
    let stale_doc = ws.json(
        "validate",
        &[
            "--checks",
            "evidence",
            "--require-evidence",
            "--evidence-file",
            &stale_fail_p,
            "--now",
            "2026-12-10T00:00:00Z",
        ],
        1,
    )?;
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
    let fresh_fail_doc = ws.json(
        "validate",
        &[
            "--checks",
            "evidence",
            "--require-evidence",
            "--evidence-file",
            &fresh_fail_p,
            "--now",
            "2026-12-10T00:00:00Z",
        ],
        1,
    )?;
    expect_finding(&fresh_fail_doc, "GUDS.EVIDENCE.INVALID")?;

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
