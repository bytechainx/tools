//! [INPUT]: 依赖 `guds-validator` 独立二进制（`CARGO_BIN_EXE_guds-validator`）、`guds_validator::json::parse_json` 与 `std` 进程/文件系统
//! [OUTPUT]: 提供覆盖 GUDS v1.0.0 6 大核心能力域与 4 类必拒反例的 SDD 规格不变量测试套件
//! [POS]: `tests/` 下对应 `rust-v2.1.yml` `SCORED` 规范的 SDD 规格验证测试，锁定需求规格与实现行为同构
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use guds_validator::json::{parse_json, JsonValue};

static SPEC_SEQ: AtomicU64 = AtomicU64::new(1);

const CONTRACTS_REL: &str = "specs/features/042-global-unified-data-standard/contracts";
const EDGE_ROSTER_REL: &str =
    "specs/features/040-global-eight-unification-type-storage/contracts/edge-roster.json";

#[derive(Debug)]
struct SpecWorkspace {
    root: PathBuf,
}

impl SpecWorkspace {
    fn new(tag: &str) -> Result<Self, String> {
        let seq = SPEC_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "guds-validator-sdd-{}-{seq}-{tag}",
            std::process::id()
        ));
        fs::create_dir_all(&root).map_err(|e| format!("创建 SDD 临时目录失败: {e}"))?;
        let ws = Self { root };
        ws.seed_valid()?;
        Ok(ws)
    }

    fn root_str(&self) -> Result<&str, String> {
        self.root
            .to_str()
            .ok_or_else(|| String::from("临时目录非 UTF-8"))
    }

    fn write_rel(&self, rel: &str, content: &str) -> Result<String, String> {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建父目录失败: {e}"))?;
        }
        fs::write(&full, content).map_err(|e| format!("写入 SDD 夹具失败: {e}"))?;
        full.to_str()
            .map(String::from)
            .ok_or_else(|| String::from("夹具路径非 UTF-8"))
    }

    fn write_contract(&self, name: &str, content: &str) -> Result<String, String> {
        self.write_rel(&format!("{CONTRACTS_REL}/{name}"), content)
    }

    fn remove_contract(&self, name: &str) -> Result<(), String> {
        let full = self.root.join(CONTRACTS_REL).join(name);
        fs::remove_file(&full).map_err(|e| format!("删除契约文件失败: {e}"))
    }

    fn run_json(&self, cmd: &str, extra: &[&str], expected_code: i32) -> Result<JsonValue, String> {
        let mut args = vec![cmd, "--root", self.root_str()?];
        args.extend_from_slice(extra);
        args.push("--json");
        let out = Command::new(env!("CARGO_BIN_EXE_guds-validator"))
            .args(&args)
            .output()
            .map_err(|e| format!("启动 guds-validator 失败: {e}"))?;
        let code = out
            .status
            .code()
            .ok_or_else(|| String::from("进程无退出码"))?;
        let stdout = String::from_utf8(out.stdout).map_err(|e| format!("stdout 非 UTF-8: {e}"))?;
        let stderr = String::from_utf8(out.stderr).map_err(|e| format!("stderr 非 UTF-8: {e}"))?;
        if code != expected_code {
            return Err(format!(
                "命令 {args:?} 期望退出码 {expected_code}，实际 {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ));
        }
        let body = if stdout.trim().is_empty() {
            stderr.as_str()
        } else {
            stdout.as_str()
        };
        parse_json(body).map_err(|e| format!("解析输出 JSON 失败: {e}\n原始输出:\n{body}"))
    }

    fn seed_valid(&self) -> Result<(), String> {
        self.write_rel("crates.lock.json", &build_lock(&[]))?;
        self.write_rel(
            EDGE_ROSTER_REL,
            r#"{"schema_version":1,"infra_crates":["redisx"],"type_crates":["kernel","decimalx","temporal","domainx"],"edges":[{"edge_id":"E-01","from_repo":"domainx","to_repo":"temporal","admission_status":"ADMITTED","authorized":true}]}"#,
        )?;
        self.write_contract("acceptance-matrix.json", &build_matrix("PASS"))?;
        self.write_contract(
            "type-ownership-registry.json",
            &build_ownership(&[
                ("EntityId", "kernel", "type/kernel"),
                ("Decimal", "decimalx", "type/decimalx"),
                ("EpochNanos", "temporal", "type/temporal"),
                ("Price", "domainx", "type/domainx"),
            ]),
        )?;
        for (name, body) in VALID_CONTRACTS {
            self.write_contract(name, body)?;
        }
        Ok(())
    }
}

impl Drop for SpecWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn finding_codes(doc: &JsonValue) -> Result<Vec<String>, String> {
    let arr = doc
        .get("findings")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| String::from("报告缺少 findings 数组"))?;
    Ok(arr
        .iter()
        .filter_map(|item| item.get("code").and_then(JsonValue::as_str))
        .map(String::from)
        .collect())
}

fn expect_finding(doc: &JsonValue, code: &str) -> Result<(), String> {
    let codes = finding_codes(doc)?;
    if !codes.iter().any(|c| c == code) {
        return Err(format!("期望命中发现码 {code}，实际={codes:?}"));
    }
    Ok(())
}

fn summary_field<'a>(doc: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    doc.get("summary")
        .and_then(|s| s.get(key))
        .or_else(|| doc.get(key))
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
    let ws = SpecWorkspace::new("cap1-registry")?;
    let ok = ws.run_json("validate", &["--checks", "registry"], 0)?;
    if ok.get("status").and_then(JsonValue::as_str) != Some("PASS") {
        return Err(format!("合法注册表应返回 PASS，实际={ok:?}"));
    }

    ws.remove_contract("dataset-registry.json")?;
    let missing = ws.run_json("validate", &["--checks", "registry"], 1)?;
    expect_finding(&missing, "GUDS.REGISTRY.MISSING_FILE")
}

/// 能力 2（类型唯一所有权校验）：唯一所有权通过，`owner_path` 与锁文件失配时被拦截。
#[test]
fn sdd_capability_2_ownership_unique_and_path_mismatch() -> Result<(), String> {
    let ws = SpecWorkspace::new("cap2-ownership")?;
    let ok = ws.run_json("validate", &["--checks", "ownership"], 0)?;
    if ok.get("status").and_then(JsonValue::as_str) != Some("PASS") {
        return Err(format!("合法所有权应返回 PASS，实际={ok:?}"));
    }

    ws.write_contract(
        "type-ownership-registry.json",
        &build_ownership(&[("Decimal", "decimalx", "type/wrong_dir")]),
    )?;
    let bad = ws.run_json("validate", &["--checks", "ownership"], 1)?;
    expect_finding(&bad, "GUDS.OWNERSHIP.MISSING_REPO_REF")
}

/// 能力 3（跨仓依赖 DAG 校验）：白名单内无环 `Cargo.toml` 依赖边在 `--scan-cargo` 下通过。
#[test]
fn sdd_capability_3_dependencies_dag_whitelisted_cargo_pass() -> Result<(), String> {
    let ws = SpecWorkspace::new("cap3-deps")?;
    ws.write_rel(
        "type/domainx/Cargo.toml",
        "[package]\nname = \"domainx\"\nversion = \"0.1.0\"\n\n[dependencies]\ntemporal = { path = \"../temporal\" }\n",
    )?;
    let ok = ws.run_json("validate", &["--checks", "dependencies", "--scan-cargo"], 0)?;
    if ok.get("status").and_then(JsonValue::as_str) != Some("PASS") {
        return Err(format!("白名单无环依赖应返回 PASS，实际={ok:?}"));
    }
    Ok(())
}

/// 能力 4（契约一致性校验）：验收矩阵存在重复 ID 且缺失必需 ID 时同时报出 `DUPLICATE_ID` 与 `MISSING_ID`。
#[test]
fn sdd_capability_4_contracts_matrix_duplicate_and_missing_id() -> Result<(), String> {
    let ws = SpecWorkspace::new("cap4-contracts")?;
    let mut items: Vec<String> = (1..=19)
        .map(|n| format!("{{\"id\":\"AC-{n:03}\",\"status\":\"PASS\"}}"))
        .collect();
    items.push(String::from(r#"{"id":"AC-001","status":"PASS"}"#));
    for n in 0..=9 {
        items.push(format!("{{\"id\":\"GATE-L{n}\",\"status\":\"PASS\"}}"));
    }
    ws.write_contract(
        "acceptance-matrix.json",
        &format!("{{\"schema_version\":1,\"items\":[{}]}}", items.join(",")),
    )?;
    let bad = ws.run_json("validate", &["--checks", "contracts"], 1)?;
    expect_finding(&bad, "GUDS.MATRIX.DUPLICATE_ID")?;
    expect_finding(&bad, "GUDS.MATRIX.MISSING_ID")
}

/// 能力 5（影响分析）：精准子仓路径返回窄集合，控制面锁文件与未知路径 fail-closed 全量回退。
#[test]
fn sdd_capability_5_impact_precision_and_fail_closed() -> Result<(), String> {
    let ws = SpecWorkspace::new("cap5-impact")?;
    let type_doc = ws.run_json("impact", &["--files", "type/decimalx/src/lib.rs"], 0)?;
    if summary_field(&type_doc, "fallback_full").and_then(JsonValue::as_bool) != Some(false) {
        return Err(format!("type 子仓应精准映射而非全量回退: {type_doc:?}"));
    }
    expect_array_contains(&type_doc, "affected_subrepos", "decimalx")?;
    expect_array_contains(&type_doc, "affected_checks", "ownership")?;
    expect_array_contains(&type_doc, "affected_checks", "dependencies")?;

    let infra_doc = ws.run_json("impact", &["--files", "infra/redisx/src/lib.rs"], 0)?;
    if summary_field(&infra_doc, "fallback_full").and_then(JsonValue::as_bool) != Some(false) {
        return Err(format!("infra 子仓应精准映射而非全量回退: {infra_doc:?}"));
    }
    expect_array_contains(&infra_doc, "affected_subrepos", "redisx")?;
    expect_array_contains(&infra_doc, "affected_checks", "dependencies")?;

    let lock_doc = ws.run_json("impact", &["--files", "crates.lock.json"], 0)?;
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
    let ws = SpecWorkspace::new("cap6-release")?;
    let ready = ws.run_json("release-check", &[], 0)?;
    if summary_field(&ready, "readiness").and_then(JsonValue::as_str) != Some("READY") {
        return Err(format!("全 PASS 矩阵应返回 READY，实际={ready:?}"));
    }
    if !finding_codes(&ready)?.is_empty() {
        return Err(format!("全 PASS 发布预检 findings 应为空，实际={ready:?}"));
    }

    ws.write_contract("acceptance-matrix.json", &build_matrix("BLOCKED"))?;
    let blocked = ws.run_json("release-check", &[], 1)?;
    if blocked.get("status").and_then(JsonValue::as_str) != Some("NOT_READY") {
        return Err(format!(
            "含 BLOCKED 矩阵状态必须为 NOT_READY，实际={blocked:?}"
        ));
    }
    expect_finding(&blocked, "GUDS.RELEASE.NOT_READY")
}

/// 必拒反例 1（缺失引用）：所有权未登记仓、操作未登记错误码与别名未登记数据集全部被拒。
#[test]
fn sdd_reject_1_missing_refs_across_ownership_operation_and_alias() -> Result<(), String> {
    let ws = SpecWorkspace::new("reject1-missing-ref")?;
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
    let doc = ws.run_json("validate", &[], 1)?;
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
    let ws = SpecWorkspace::new("reject2-dup-owner")?;
    ws.write_contract(
        "type-ownership-registry.json",
        &build_ownership(&[
            ("EntityId", "kernel", "type/kernel"),
            ("EntityId", "domainx", "type/domainx"),
        ]),
    )?;
    let doc = ws.run_json("validate", &["--checks", "ownership"], 1)?;
    expect_finding(&doc, "GUDS.OWNERSHIP.DUPLICATE_OWNER")
}

/// 必拒反例 3（依赖循环与越权边）：同场景同时验证 FL-01 禁止边、未授权越权边与 2 节点环路。
#[test]
fn sdd_reject_3_cycle_fl01_forbidden_and_unauthorized_edge() -> Result<(), String> {
    let ws = SpecWorkspace::new("reject3-deps")?;
    ws.write_rel(
        "crates.lock.json",
        &build_lock(&[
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

    let doc = ws.run_json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_finding(&doc, "GUDS.DEPENDENCY.FORBIDDEN")?;
    expect_finding(&doc, "GUDS.DEPENDENCY.UNAUTHORIZED")?;
    expect_finding(&doc, "GUDS.DEPENDENCY.CYCLE")
}

/// 必拒反例 4（缺证与证据失效）：强制模式缺证报 `MISSING`，过期回执报 `STALE`。
#[test]
fn sdd_reject_4_missing_and_stale_evidence() -> Result<(), String> {
    let ws = SpecWorkspace::new("reject4-evidence")?;
    let missing = ws.run_json(
        "validate",
        &["--checks", "evidence", "--require-evidence"],
        1,
    )?;
    expect_finding(&missing, "GUDS.EVIDENCE.MISSING")?;

    let expired_path = ws.write_rel(
        "expired.json",
        r#"{"schema":"ci-check-evidence/v1","check_id":"guds-contracts-check","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2026-12-09T00:00:00Z","summary":{"guds_freshness_status":"FRESH","valid_until":"2026-12-09T00:00:00Z"}}"#,
    )?;
    let stale = ws.run_json(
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
    let na_res = ws.run_json(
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
    let ws_root = SpecWorkspace::new("reg-root-dotted")?;
    ws_root.write_rel(
        "infra/redisx/Cargo.toml",
        "dependencies.decimalx = { path = \"../../type/decimalx\" }\n\n[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n",
    )?;
    let d1 = ws_root.run_json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_finding(&d1, "GUDS.DEPENDENCY.FORBIDDEN")?;

    let ws_target = SpecWorkspace::new("reg-target-dotted")?;
    ws_target.write_rel(
        "infra/redisx/Cargo.toml",
        "[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n\n[target.'cfg(all())']\ndependencies.decimalx = { path = \"../../type/decimalx\" }\n",
    )?;
    let d2 = ws_target.run_json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_finding(&d2, "GUDS.DEPENDENCY.FORBIDDEN")?;

    let ws_members = SpecWorkspace::new("reg-ws-members")?;
    ws_members.write_rel(
        "infra/redisx/Cargo.toml",
        "[workspace]\nmembers = [\"crates/sub\"]\n",
    )?;
    ws_members.write_rel(
        "infra/redisx/crates/sub/Cargo.toml",
        "[package]\nname = \"redisx-sub\"\nversion = \"0.1.0\"\n\n[dependencies]\ndecimalx = { path = \"../../../type/decimalx\" }\n",
    )?;
    let d3 = ws_members.run_json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_finding(&d3, "GUDS.DEPENDENCY.FORBIDDEN")
}

/// 回归 2：父目录悬空软链必须返回 exit 2（`ToolError::Io`），不得降级为 exit 1。
#[test]
fn sdd_reg_dangling_parent_dir_symlink_returns_exit_2() -> Result<(), String> {
    #[cfg(unix)]
    {
        let ws = SpecWorkspace::new("reg-dangling-parent")?;
        let dangling_dir = ws.root.join("dangling_dir");
        std::os::unix::fs::symlink(ws.root.join("nonexistent_target"), &dangling_dir)
            .map_err(|e| format!("创建悬空目录软链失败: {e}"))?;

        let ev_path = dangling_dir.join("ev.json");
        let ev_str = ev_path
            .to_str()
            .ok_or_else(|| String::from("证据路径非 UTF-8"))?;
        let ev_err = ws.run_json(
            "validate",
            &["--checks", "evidence", "--evidence-file", ev_str],
            2,
        )?;
        if ev_err.get("status").and_then(JsonValue::as_str) != Some("ERROR") {
            return Err(format!("悬空父目录证据应返回 ERROR，实际={ev_err:?}"));
        }

        let contracts_dir = ws.root.join(CONTRACTS_REL);
        fs::remove_dir_all(&contracts_dir).map_err(|e| format!("移除契约目录失败: {e}"))?;
        std::os::unix::fs::symlink(ws.root.join("ghost_contracts"), &contracts_dir)
            .map_err(|e| format!("创建悬空契约目录软链失败: {e}"))?;
        let reg_err = ws.run_json("validate", &["--checks", "registry"], 2)?;
        if reg_err.get("status").and_then(JsonValue::as_str) != Some("ERROR") {
            return Err(format!("悬空契约目录应返回 ERROR，实际={reg_err:?}"));
        }
    }
    Ok(())
}

/// 回归 3：`release-check --advisory` 诚实返回 `status: "NOT_READY"` + 非空 `findings` + exit 0，并拒绝未知 ID 与顶层未就绪状态。
#[test]
fn sdd_reg_release_check_advisory_honest_unknown_id_and_top_status() -> Result<(), String> {
    let ws = SpecWorkspace::new("reg-release-honest")?;
    ws.write_contract("acceptance-matrix.json", &build_matrix("NOT_RUN"))?;
    let adv = ws.run_json("release-check", &["--advisory"], 0)?;
    if adv.get("status").and_then(JsonValue::as_str) != Some("NOT_READY") {
        return Err(format!(
            "advisory 必须诚实返回 status=NOT_READY，实际={adv:?}"
        ));
    }
    expect_finding(&adv, "GUDS.RELEASE.NOT_READY")?;

    let with_extra = build_matrix("PASS").replace("]}", r#",{"id":"EXTRA-99","status":"PASS"}]}"#);
    ws.write_contract("acceptance-matrix.json", &with_extra)?;
    let extra_doc = ws.run_json("release-check", &[], 1)?;
    if extra_doc.get("status").and_then(JsonValue::as_str) != Some("NOT_READY") {
        return Err(format!(
            "含多余未知 ID 须返回 NOT_READY，实际={extra_doc:?}"
        ));
    }
    expect_finding(&extra_doc, "GUDS.MATRIX.UNKNOWN_ID")?;

    let top_draft = build_matrix("PASS").replace(
        r#""schema_version":1,"#,
        r#""schema_version":1,"status":"IN_PROGRESS","#,
    );
    ws.write_contract("acceptance-matrix.json", &top_draft)?;
    let top_doc = ws.run_json("release-check", &[], 1)?;
    if top_doc.get("status").and_then(JsonValue::as_str) != Some("NOT_READY") {
        return Err(format!(
            "顶层 IN_PROGRESS 须返回 NOT_READY，实际={top_doc:?}"
        ));
    }
    expect_finding(&top_doc, "GUDS.RELEASE.NOT_READY")
}

/// 回归 4：AC-17 捕获 `org/repo#123` 与 GitHub issues/pull URL，并拦截非字符串 `owner_path`/`authority_ref`。
#[test]
fn sdd_reg_ownership_ac17_owner_repo_urls_and_non_string_fields() -> Result<(), String> {
    let ws = SpecWorkspace::new("reg-ac17-hygiene")?;
    for bad_ref in [
        "org/repo#123",
        "https://github.com/org/repo/issues/123",
        "https://github.com/org/repo/pull/456",
    ] {
        let own = build_ownership(&[("Decimal", "decimalx", "type/decimalx")])
            .replace("docs/decisions/DDR-057.md", bad_ref);
        ws.write_contract("type-ownership-registry.json", &own)?;
        let doc = ws.run_json("validate", &["--checks", "ownership"], 1)?;
        expect_finding(&doc, "GUDS.HYGIENE.ISSUE_REF")?;
    }

    ws.write_contract(
        "type-ownership-registry.json",
        r#"{"schema_version":1,"entries":[{"type_name":"Decimal","owner_crate":"decimalx","owner_path":123,"authority_ref":456}]}"#,
    )?;
    let non_str = ws.run_json("validate", &["--checks", "ownership"], 1)?;
    expect_finding(&non_str, "GUDS.OWNERSHIP.SCHEMA_INVALID")
}

/// 回归 5：`impact` 数据域子仓强校验 `crates.lock.json` 登记，`macro_data/README.md` fail-closed 且 `affected_checks` 按码点序。
#[test]
fn sdd_reg_impact_data_domain_lock_fail_closed_and_codepoint_order() -> Result<(), String> {
    let ws = SpecWorkspace::new("reg-impact-data-domain")?;
    ws.write_rel(
        "crates.lock.json",
        &build_lock(&[
            ("binance", "market_data/binance.rs"),
            ("fred.rs", "macro_data/fred.rs"),
        ]),
    )?;

    let ok = ws.run_json(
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
        let fb = ws.run_json("impact", &["--files", unknown], 0)?;
        if summary_field(&fb, "fallback_full").and_then(JsonValue::as_bool) != Some(true) {
            return Err(format!("{unknown} 必须触发 fallback_full=true: {fb:?}"));
        }
        expect_array_contains(&fb, "unknown_files", unknown)?;
    }
    Ok(())
}

fn build_lock(extra: &[(&str, &str)]) -> String {
    let base = [
        ("kernel", "type/kernel"),
        ("decimalx", "type/decimalx"),
        ("temporal", "type/temporal"),
        ("domainx", "type/domainx"),
        ("redisx", "infra/redisx"),
    ];
    let rows: Vec<String> = base
        .iter()
        .chain(extra.iter())
        .map(|(n, p)| format!("{{\"name\":\"{n}\",\"path\":\"{p}\",\"kind\":\"crate\"}}"))
        .collect();
    format!("{{\"schema_version\":1,\"repos\":[{}]}}\n", rows.join(","))
}

fn build_ownership(entries: &[(&str, &str, &str)]) -> String {
    let rows: Vec<String> = entries
        .iter()
        .map(|(ty, c, p)| format!("{{\"type_name\":\"{ty}\",\"owner_crate\":\"{c}\",\"owner_path\":\"{p}\",\"layer\":\"type\",\"status\":\"ACTIVE\",\"authority_ref\":\"docs/decisions/DDR-057.md\"}}"))
        .collect();
    format!(
        "{{\"schema_version\":1,\"entries\":[{}]}}\n",
        rows.join(",")
    )
}

fn build_matrix(tail_status: &str) -> String {
    let ac = (1..=20).map(|n| {
        let st = if n == 20 { tail_status } else { "PASS" };
        format!("{{\"id\":\"AC-{n:03}\",\"status\":\"{st}\"}}")
    });
    let gates = (0..=9).map(|n| {
        let st = if n == 9 { tail_status } else { "PASS" };
        format!("{{\"id\":\"GATE-L{n}\",\"status\":\"{st}\"}}")
    });
    let items: Vec<String> = ac.chain(gates).collect();
    format!("{{\"schema_version\":1,\"items\":[{}]}}\n", items.join(","))
}

const VALID_CONTRACTS: [(&str, &str); 6] = [
    (
        "dataset-registry.json",
        r#"{"schema_version":1,"datasets":[{"dataset_id":"market.binance.spot.kline.1m","stable_id":"market.binance.spot.kline.1m"}]}"#,
    ),
    (
        "alias-registry.json",
        r#"{"schema_version":1,"conflict_policy":{"error_code":"GUDS.IDENTITY.CONFLICT"},"mappings":[{"mapping_id":"alias.btcusdt","dataset_id":"market.binance.spot.kline.1m","stable_id":"market.binance.spot.kline.1m","alias":"BTCUSDT"}]}"#,
    ),
    (
        "operation-registry.json",
        r#"{"schema_version":1,"operations":[{"op_id":"op.add","error_code":"GUDS.UNIT.MISMATCH"}]}"#,
    ),
    (
        "lifecycle-lineage-quality-error.json",
        r#"{"schema_version":1,"error_codes":[{"code":"GUDS.TYPE.INVALID"},{"code":"GUDS.UNIT.MISMATCH"},{"code":"GUDS.DECIMAL.OVERFLOW"},{"code":"GUDS.TIME.PIT_VIOLATION"},{"code":"GUDS.QUALITY.GAP"},{"code":"GUDS.IDENTITY.CONFLICT"},{"code":"GUDS.STORAGE.LOSS"},{"code":"GUDS.SCHEMA.INCOMPATIBLE"},{"code":"GUDS.AUTH.DENIED"},{"code":"GUDS.LINEAGE.MERKLE_INVALID"},{"code":"GUDS.EVIDENCE.STALE"}]}"#,
    ),
    (
        "projection-manifest.json",
        r#"{"schema_version":1,"projections":[]}"#,
    ),
    (
        "guds-evidence-fixtures-v1.json",
        r#"{"schema_version":1,"fixtures":[{"fixture_id":"GUDS-EV-001","expected_valid":true,"evidence":{"schema":"ci-check-evidence/v1","check_id":"guds-contracts-check","result":"PASS","exit_code":0,"started_at":"2026-12-10T00:00:00.000Z","finished_at":"2026-12-10T00:00:02.000Z","expires_at":"2099-12-31T23:59:59.000Z","summary":{"guds_freshness_status":"FRESH","valid_until":"2099-12-31T23:59:59.000Z"}}}]}"#,
    ),
];
