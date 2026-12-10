//! [INPUT]: 依赖 guds-validator 独立二进制（CARGO_BIN_EXE_guds-validator）、guds_validator::json::parse_json 与 std 进程/文件系统
//! [OUTPUT]: 提供覆盖正例、缺失引用、重复所有者、循环依赖、缺证与过期证、影响分析、发布预检与工具错误的 8 类端到端 CLI 集成测试
//! [POS]: tests/ 下的独立 CLI 黑盒验收测试套件，在隔离临时工作区中端到端验证退出码 0/1/2 与 JSON 契约
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use guds_validator::json::{parse_json, JsonValue};
use guds_validator::CHECKER_VERSION;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

const CONTRACTS_REL: &str = "specs/features/042-global-unified-data-standard/contracts";
const OWN_REL: &str =
    "specs/features/042-global-unified-data-standard/contracts/type-ownership-registry.json";
const EDGE_ROSTER_REL: &str =
    "specs/features/040-global-eight-unification-type-storage/contracts/edge-roster.json";

/// 独立临时工作区夹具，离开作用域自动清理全部临时文件。
#[derive(Debug)]
struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Result<Self, String> {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "guds-validator-test-{}-{seq}-{tag}",
            std::process::id()
        ));
        fs::create_dir_all(&root).map_err(|e| format!("创建临时目录失败: {e}"))?;
        let ws = Self { root };
        ws.seed_valid()?;
        Ok(ws)
    }

    fn root_str(&self) -> Result<&str, String> {
        self.root
            .to_str()
            .ok_or_else(|| String::from("目录非 UTF-8"))
    }

    fn path_str(&self, rel: &str) -> Result<String, String> {
        self.root
            .join(rel)
            .to_str()
            .map(String::from)
            .ok_or_else(|| String::from("路径非 UTF-8"))
    }

    fn write_rel(&self, rel: &str, content: &str) -> Result<String, String> {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建父目录失败: {e}"))?;
        }
        fs::write(&full, content).map_err(|e| format!("写入夹具失败: {e}"))?;
        self.path_str(rel)
    }

    fn write_contract(&self, name: &str, content: &str) -> Result<String, String> {
        self.write_rel(&format!("{CONTRACTS_REL}/{name}"), content)
    }

    fn json(&self, cmd: &str, extra: &[&str], expect_code: i32) -> Result<JsonValue, String> {
        let mut args = vec![cmd, "--root", self.root_str()?];
        args.extend_from_slice(extra);
        args.push("--json");
        run_json(&args, expect_code)
    }

    fn seed_valid(&self) -> Result<(), String> {
        self.write_rel("crates.lock.json", &build_crates_lock(&[]))?;
        self.write_rel(
            EDGE_ROSTER_REL,
            r#"{"schema_version":1,"infra_crates":["redisx"],"type_crates":["kernel","decimalx","temporal","domainx"],"edges":[{"edge_id":"E-01","from_repo":"domainx","to_repo":"temporal"}]}"#,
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
        for (name, body) in BASE_CONTRACTS {
            self.write_contract(name, body)?;
        }
        Ok(())
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_cli(args: &[&str]) -> Result<(i32, String, String), String> {
    let out = Command::new(env!("CARGO_BIN_EXE_guds-validator"))
        .args(args)
        .output()
        .map_err(|e| format!("启动 guds-validator 失败: {e}"))?;
    let code = out
        .status
        .code()
        .ok_or_else(|| String::from("进程无退出码"))?;
    let stdout = String::from_utf8(out.stdout).map_err(|e| format!("stdout 非 UTF-8: {e}"))?;
    let stderr = String::from_utf8(out.stderr).map_err(|e| format!("stderr 非 UTF-8: {e}"))?;
    Ok((code, stdout, stderr))
}

fn run_json(args: &[&str], expected_code: i32) -> Result<JsonValue, String> {
    let (code, stdout, stderr) = run_cli(args)?;
    if code != expected_code {
        return Err(format!(
            "命令 {args:?} 退出码期望 {expected_code}，实际 {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ));
    }
    let text = if stdout.trim().is_empty() {
        stderr.as_str()
    } else {
        stdout.as_str()
    };
    parse_json(text).map_err(|e| format!("命令 {args:?} 解析 JSON 失败: {e}\n原始输出:\n{text}"))
}

fn expect_str(doc: &JsonValue, key: &str, expected: &str) -> Result<(), String> {
    let actual = doc.get(key).and_then(JsonValue::as_str);
    if actual != Some(expected) {
        return Err(format!("字段 {key} 期望 {expected:?}，实际 {actual:?}"));
    }
    Ok(())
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

fn expect_code(doc: &JsonValue, expected: &str) -> Result<(), String> {
    let codes = finding_codes(doc)?;
    if !codes.iter().any(|c| c == expected) {
        return Err(format!("未命中 {expected}，实际 findings={codes:?}"));
    }
    Ok(())
}

fn summary_field<'a>(doc: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    doc.get("summary")
        .and_then(|s| s.get(key))
        .or_else(|| doc.get(key))
}

fn summary_bool(doc: &JsonValue, key: &str) -> Result<bool, String> {
    summary_field(doc, key)
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| format!("摘要缺少布尔字段 {key}，报告={doc:?}"))
}

fn summary_has(doc: &JsonValue, key: &str, needle: &str) -> Result<(), String> {
    let arr = summary_field(doc, key)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("摘要缺少数组字段 {key}"))?;
    if !arr.iter().any(|v| v.as_str() == Some(needle)) {
        return Err(format!("摘要数组 {key} 缺少 {needle:?}，实际={arr:?}"));
    }
    Ok(())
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
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n\n[dependencies]\n{dep} = {{ path = \"../{dep}\" }}\n"
        );
        ws.write_rel(&format!("crates/{name}/Cargo.toml"), &toml)?;
    }
    expect_code(
        &ws.json("validate", &["--scan-cargo"], 1)?,
        "GUDS.DEPENDENCY.CYCLE",
    )
}

/// 5. 反例 4（缺证 & 过期证 & 非法 result 证）：覆盖缺失文件、`--require-evidence`、过期与非法五态。
#[test]
fn negative_evidence_missing_stale_and_invalid_result_fail() -> Result<(), String> {
    let ws = TempWorkspace::new("evidence")?;
    let missing = ws.path_str("missing-evidence.json")?;
    let d1 = ws.json("validate", &["--evidence-file", &missing], 1)?;
    expect_code(&d1, "GUDS.EVIDENCE.MISSING")?;
    let d2 = ws.json("validate", &["--require-evidence"], 1)?;
    expect_code(&d2, "GUDS.EVIDENCE.MISSING")?;

    let stale_body = build_evidence("PASS", 0, "2026-12-09T00:00:02.000Z", "FRESH");
    let stale = ws.write_rel("stale.json", &stale_body)?;
    let stale_args = [
        "--evidence-file",
        &stale,
        "--now",
        "2026-12-10T00:00:00.000Z",
    ];
    expect_code(&ws.json("validate", &stale_args, 1)?, "GUDS.EVIDENCE.STALE")?;

    let bad_body = build_evidence("STALE", 1, "2099-12-31T23:59:59.000Z", "STALE");
    let bad = ws.write_rel("invalid.json", &bad_body)?;
    let codes = finding_codes(&ws.json("validate", &["--evidence-file", &bad], 1)?)?;
    if !codes.iter().any(|c| c.starts_with("GUDS.EVIDENCE.")) {
        return Err(format!(
            "非法 result 证据未命中 GUDS.EVIDENCE.*，实际={codes:?}"
        ));
    }
    Ok(())
}

/// 6. 影响分析：窄映射 `fallback_full == false` 与未知路径 fail-closed `fallback_full == true`。
#[test]
fn impact_narrow_mapping_and_unknown_path_fail_closed() -> Result<(), String> {
    let ws = TempWorkspace::new("impact")?;
    let narrow = ws.json("impact", &["--files", OWN_REL], 0)?;
    expect_str(&narrow, "status", "PASS")?;
    if summary_bool(&narrow, "fallback_full")? {
        return Err(format!(
            "窄映射期望 fallback_full == false，输出={narrow:?}"
        ));
    }
    summary_has(&narrow, "affected_checks", "ownership")?;

    let unknown = ws.json("impact", &["--files", "unknown/mystery/file.txt"], 0)?;
    if !summary_bool(&unknown, "fallback_full")? {
        return Err(format!(
            "未知路径期望 fallback_full == true，输出={unknown:?}"
        ));
    }
    summary_has(&unknown, "unknown_files", "unknown/mystery/file.txt")?;
    for req in [
        "registry",
        "ownership",
        "dependencies",
        "contracts",
        "evidence",
    ] {
        summary_has(&unknown, "affected_checks", req)?;
    }
    Ok(())
}

/// 7. 发布预检：含 `NOT_RUN` 矩阵默认返回 exit 1（`NOT_READY`），加 `--advisory` 返回 exit 0。
#[test]
fn release_check_not_ready_and_advisory_mode() -> Result<(), String> {
    let ws = TempWorkspace::new("release-check")?;
    ws.write_contract("acceptance-matrix.json", &build_matrix("NOT_RUN"))?;

    let strict = ws.json("release-check", &[], 1)?;
    expect_str(&strict, "status", "NOT_READY")?;
    expect_code(&strict, "GUDS.RELEASE.NOT_READY")?;

    let adv = ws.json("release-check", &["--advisory"], 0)?;
    expect_str(&adv, "status", "PASS")?;
    if summary_field(&adv, "readiness").and_then(JsonValue::as_str) != Some("NOT_READY") {
        return Err(format!("advisory 须标注 readiness=NOT_READY，实际={adv:?}"));
    }
    Ok(())
}

/// 8. 工具错误与元开关：未知子命令、非法 `--base -rf` 注入与重复/缺值/未知选项均退出 2。
#[test]
fn tool_errors_and_meta_flags_conform_to_contract() -> Result<(), String> {
    let ws = TempWorkspace::new("tool-errors")?;
    let root = ws.root_str()?;
    let cases = [
        vec!["unknown-cmd", "--json"],
        vec!["impact", "--root", root, "--base", "-rf", "--json"],
        vec!["validate", "--root", root, "--root", root, "--json"],
        vec!["validate", "--root", "--json"],
        vec!["validate", "--root", root, "--bogus", "--json"],
    ];
    for args in cases {
        let doc = run_json(&args, 2)?;
        if doc.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
            return Err(format!("命令 {args:?} 缺少 schema_version=1"));
        }
        expect_str(&doc, "status", "TOOL_ERROR")?;
        let err_s = doc.get("error").and_then(JsonValue::as_str).unwrap_or("");
        if err_s.trim().is_empty() {
            return Err(format!("命令 {args:?} 缺少非空 error 字段"));
        }
    }

    let (v_code, v_out, _) = run_cli(&["--version"])?;
    if v_code != 0 || v_out.trim() != CHECKER_VERSION {
        return Err(format!("--version 异常: code={v_code}, out={v_out}"));
    }
    let (h_code, h_out, _) = run_cli(&["--help"])?;
    if h_code != 0 || !h_out.contains("validate") || !h_out.contains("release-check") {
        return Err(format!("--help 异常: code={h_code}, out={h_out}"));
    }
    Ok(())
}

fn build_crates_lock(extra: &[(&str, &str)]) -> String {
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

fn build_evidence(result: &str, exit_code: i32, expires_at: &str, freshness: &str) -> String {
    format!("{{\"schema\":\"ci-check-evidence/v1\",\"check_id\":\"guds-contracts-check\",\"result\":\"{result}\",\"exit_code\":{exit_code},\"started_at\":\"2026-12-08T00:00:00.000Z\",\"finished_at\":\"2026-12-08T00:00:02.000Z\",\"expires_at\":\"{expires_at}\",\"summary\":{{\"guds_freshness_status\":\"{freshness}\",\"valid_until\":\"{expires_at}\"}}}}\n")
}

const BASE_CONTRACTS: [(&str, &str); 6] = [
    (
        "dataset-registry.json",
        r#"{"schema_version":1,"datasets":[{"dataset_id":"market.binance.spot.kline.1m"}]}"#,
    ),
    (
        "alias-registry.json",
        r#"{"schema_version":1,"conflict_policy":{"error_code":"GUDS.IDENTITY.CONFLICT"},"mappings":[{"mapping_id":"alias.btcusdt","dataset_id":"market.binance.spot.kline.1m","alias":"BTCUSDT"}]}"#,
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
