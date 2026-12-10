//! [INPUT]: 依赖 `guds-validator` 独立二进制（`CARGO_BIN_EXE_guds-validator`）、`guds_validator::json::parse_json` 与 `std` 进程/文件系统
//! [OUTPUT]: 提供覆盖正例、4 类必拒反例、影响分析、发布预检、工具错误及 7 类高危红队对抗场景的端到端 CLI 集成测试
//! [POS]: `tests/` 下的独立 CLI 黑盒验收测试套件，在隔离临时工作区中端到端验证退出码 0/1/2、安全边界与 JSON 契约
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
const ALL_CHECKS_SORTED: [&str; 5] = [
    "contracts",
    "dependencies",
    "evidence",
    "ownership",
    "registry",
];

/// 独立临时工作区夹具，离开作用域自动清理全部临时文件。
#[derive(Debug)]
struct TempWorkspace {
    root: PathBuf,
    cleanup_root: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Result<Self, String> {
        let root = next_temp_dir(tag)?;
        let ws = Self {
            cleanup_root: root.clone(),
            root,
        };
        ws.seed_valid()?;
        Ok(ws)
    }

    fn nested(tag: &str) -> Result<(Self, PathBuf), String> {
        let outer = next_temp_dir(tag)?;
        let root = outer.join("workspace");
        fs::create_dir_all(&root).map_err(|e| format!("创建嵌套工作区失败: {e}"))?;
        let ws = Self {
            root,
            cleanup_root: outer.clone(),
        };
        ws.seed_valid()?;
        Ok((ws, outer))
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
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).map_err(|e| format!("创建父目录失败: {e}"))?;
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

    fn evidence_gate(
        &self,
        rel: &str,
        body: &str,
        now: Option<&str>,
        code: i32,
    ) -> Result<JsonValue, String> {
        let p = self.write_rel(rel, body)?;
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
        self.json("validate", &extra, code)
    }

    fn seed_valid(&self) -> Result<(), String> {
        self.write_rel("crates.lock.json", &build_crates_lock(&[]))?;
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
        for (name, body) in BASE_CONTRACTS {
            self.write_contract(name, body)?;
        }
        Ok(())
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.cleanup_root);
    }
}

fn next_temp_dir(tag: &str) -> Result<PathBuf, String> {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "guds-validator-test-{}-{seq}-{tag}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).map_err(|e| format!("创建临时目录失败: {e}"))?;
    Ok(dir)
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

fn expect_tool_error_envelope(doc: &JsonValue, expected_cmd: &str) -> Result<(), String> {
    if doc.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        return Err(format!("工具错误缺少 schema_version=1: {doc:?}"));
    }
    expect_str(doc, "checker_version", CHECKER_VERSION)?;
    expect_str(doc, "command", expected_cmd)?;
    expect_str(doc, "status", "ERROR")?;
    if doc
        .get("error")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .is_empty()
    {
        return Err(format!("工具错误缺少非空 error: {doc:?}"));
    }
    if !finding_codes(doc)?.is_empty() {
        return Err(format!("工具错误 findings 必须为空: {doc:?}"));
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
        .filter_map(|i| i.get("code").and_then(JsonValue::as_str))
        .map(String::from)
        .collect())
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

fn summary_field<'a>(doc: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    doc.get("summary")
        .and_then(|s| s.get(key))
        .or_else(|| doc.get(key))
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
        let toml = format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n[dependencies]\n{dep} = {{ path = \"../{dep}\" }}\n");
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
    let missing = ws.path_str("missing-evidence.json")?;
    expect_code(
        &ws.json("validate", &["--evidence-file", &missing], 1)?,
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
    expect_code(
        &ws.json(
            "validate",
            &[
                "--evidence-file",
                &stale,
                "--now",
                "2026-12-10T00:00:00.000Z",
            ],
            1,
        )?,
        "GUDS.EVIDENCE.STALE",
    )?;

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
    if summary_bool(&narrow, "fallback_full")? {
        return Err(format!(
            "窄映射期望 fallback_full == false，输出={narrow:?}"
        ));
    }
    expect_checks_eq(&narrow, &["contracts", "ownership", "registry"])?;

    for bad_path in [
        "unknown/mystery/file.txt",
        "market_data/nonexistent_sub/src/lib.rs",
        "macro_data/README.md",
    ] {
        let unknown = ws.json("impact", &["--files", bad_path], 0)?;
        if !summary_bool(&unknown, "fallback_full")? {
            return Err(format!(
                "{bad_path} 期望 fallback_full == true，输出={unknown:?}"
            ));
        }
        summary_has(&unknown, "unknown_files", bad_path)?;
        expect_checks_eq(&unknown, &ALL_CHECKS_SORTED)?;
    }
    Ok(())
}

/// 7. 发布预检：未就绪矩阵默认 exit 1，`--advisory` 仍诚实输出 `NOT_READY` 与非空 `findings`（exit 0）；拒绝多余未知 ID 与顶层未就绪状态。
#[test]
fn release_check_not_ready_and_advisory_mode() -> Result<(), String> {
    let ws = TempWorkspace::new("release-check")?;
    ws.write_contract("acceptance-matrix.json", &build_matrix("NOT_RUN"))?;

    let strict = ws.json("release-check", &[], 1)?;
    expect_str(&strict, "status", "NOT_READY")?;
    expect_code(&strict, "GUDS.RELEASE.NOT_READY")?;

    let adv = ws.json("release-check", &["--advisory"], 0)?;
    expect_str(&adv, "status", "NOT_READY")?;
    expect_code(&adv, "GUDS.RELEASE.NOT_READY")?;
    if summary_field(&adv, "readiness").and_then(JsonValue::as_str) != Some("NOT_READY") {
        return Err(format!("advisory 须标注 readiness=NOT_READY，实际={adv:?}"));
    }

    let extra = build_matrix("PASS").replace("]}", r#",{"id":"FAKE-1","status":"PASS"}]}"#);
    ws.write_contract("acceptance-matrix.json", &extra)?;
    let extra_doc = ws.json("release-check", &[], 1)?;
    expect_str(&extra_doc, "status", "NOT_READY")?;
    expect_code(&extra_doc, "GUDS.MATRIX.UNKNOWN_ID")?;

    let top_in_prog = build_matrix("PASS").replace(
        r#""schema_version":1,"#,
        r#""schema_version":1,"status":"IN_PROGRESS","#,
    );
    ws.write_contract("acceptance-matrix.json", &top_in_prog)?;
    let top_doc = ws.json("release-check", &[], 1)?;
    expect_str(&top_doc, "status", "NOT_READY")?;
    expect_code(&top_doc, "GUDS.RELEASE.NOT_READY")
}

/// 8. 工具错误与元开关：未知子命令、空参数、重复选项、注入与未知选项均返回 exit 2 及统一 `ERROR` JSON 信封。
#[test]
fn tool_errors_and_meta_flags_conform_to_contract() -> Result<(), String> {
    let ws = TempWorkspace::new("tool-errors")?;
    let root = ws.root_str()?;
    let missing_sub = run_json(&["--json"], 2)?;
    if !matches!(missing_sub.get("command"), Some(JsonValue::Null))
        || missing_sub.get("status").and_then(JsonValue::as_str) != Some("ERROR")
    {
        return Err(format!(
            "缺子命令 --json 必须返回 command=null 且 status=ERROR，实际={missing_sub:?}"
        ));
    }
    for (cmd, args) in [
        ("unknown-cmd", &["unknown-cmd", "--json"][..]),
        ("validate", &["validate", "--root", "", "--json"][..]),
        (
            "validate",
            &["validate", "--root", root, "--root", root, "--json"][..],
        ),
        (
            "validate",
            &["validate", "--root", root, "--json", "--json"][..],
        ),
    ] {
        expect_tool_error_envelope(&run_json(args, 2)?, cmd)?;
    }
    for (cmd, extra) in [
        ("impact", &["--base", "-rf"][..]),
        ("impact", &["--base", "HEAD..main"][..]),
        ("impact", &["--files", ""][..]),
        ("validate", &["--checks", ""][..]),
        ("validate", &["--bogus"][..]),
    ] {
        expect_tool_error_envelope(&ws.json(cmd, extra, 2)?, cmd)?;
    }

    let (v_code, v_out, _) = run_cli(&["--version"])?;
    if v_code != 0 || v_out.trim() != CHECKER_VERSION {
        return Err(format!("--version 异常: code={v_code}, out={v_out}"));
    }
    let (h_code, h_out, _) = run_cli(&["--help"])?;
    if h_code != 0 || !h_out.contains("validate") || !h_out.contains("release-check") {
        return Err(format!("--help 异常: code={h_code}, out={h_out}"));
    }
    let (sub_h_code, sub_h_out, _) = run_cli(&["validate", "--root", root, "--help"])?;
    if sub_h_code != 0 || !sub_h_out.contains("validate") {
        return Err(format!(
            "validate --root <dir> --help 异常: code={sub_h_code}, out={sub_h_out}"
        ));
    }
    Ok(())
}

/// 9. 红队对抗（越权跨仓边与 FL-01 禁止边）：未授权 `X -> type/*` 命中 `GUDS.DEPENDENCY.UNAUTHORIZED`，`infra -> type/*` 命中 `GUDS.DEPENDENCY.FORBIDDEN`。
#[test]
fn redteam_unauthorized_cross_repo_edge_and_fl01_forbidden_fail() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-unauth-edge")?;
    ws.write_rel(
        "crates.lock.json",
        &build_crates_lock(&[("exchange_adapter", "market_data/exchange_adapter")]),
    )?;
    ws.write_rel(
        "type/domainx/Cargo.toml",
        "[package]\nname = \"domainx\"\nversion = \"0.1.0\"\n\n[dependencies]\ntemporal = { path = \"../temporal\" }\n",
    )?;
    ws.write_rel(
        "market_data/exchange_adapter/Cargo.toml",
        "[package]\nname = \"exchange_adapter\"\nversion = \"0.1.0\"\n\n[dependencies]\ndecimalx = { path = \"../../type/decimalx\" }\n",
    )?;
    let unauth = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_str(&unauth, "status", "FAIL")?;
    expect_code(&unauth, "GUDS.DEPENDENCY.UNAUTHORIZED")?;

    ws.write_rel(
        "infra/redisx/Cargo.toml",
        "[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n\n[dependencies]\ndecimalx = { path = \"../../type/decimalx\" }\n",
    )?;
    let fl01 = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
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
        let real_contracts = ws.root.join(CONTRACTS_REL);
        fs::rename(&real_contracts, &outside_contracts)
            .map_err(|e| format!("移动契约目录到仓外失败: {e}"))?;
        std::os::unix::fs::symlink(&outside_contracts, &real_contracts)
            .map_err(|e| format!("创建父目录符号链接失败: {e}"))?;

        let val_doc = ws.json("validate", &[], 2)?;
        expect_tool_error_envelope(&val_doc, "validate")?;
        let rel_doc = ws.json("release-check", &[], 2)?;
        expect_tool_error_envelope(&rel_doc, "release-check")?;

        let dangling_dir = ws.root.join("dangling_ev_dir");
        std::os::unix::fs::symlink(outer.join("never-created"), &dangling_dir)
            .map_err(|e| format!("创建悬空父目录软链失败: {e}"))?;
        let dangling_ev = ws.path_str("dangling_ev_dir/ev.json")?;
        let ev_doc = ws.json(
            "validate",
            &["--checks", "evidence", "--evidence-file", &dangling_ev],
            2,
        )?;
        expect_tool_error_envelope(&ev_doc, "validate")?;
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
        "[package]\nname = \"outside\"\nversion = \"0.1.0\"\n\n[dependencies]\ndecimalx = \"0.1\"\n",
    )
    .map_err(|e| format!("写入仓外 Cargo.toml 失败: {e}"))?;

    ws.write_rel(
        "crates.lock.json",
        &build_crates_lock(&[("outside", "../outside")]),
    )?;
    let doc = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 2)?;
    expect_tool_error_envelope(&doc, "validate")
}

/// 12. 红队对抗（`--scan-cargo` 零清单）：工作区含 0 个 `Cargo.toml` 时必须 fail-closed 返回 exit 1。
#[test]
fn redteam_scan_cargo_zero_manifests_fail_closed_exit_1() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-scan-cargo-zero")?;
    let doc = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
    expect_str(&doc, "status", "FAIL")?;
    expect_code_prefix(&doc, "GUDS.DEPENDENCY.")
}

/// 13. 红队对抗（证据实盘门禁）：`FAIL`、`STALE`、无过期、`+08:00` 过期、`NOT_APPLICABLE` 与非法 SHA 均须阻断。
#[test]
fn redteam_evidence_fail_stale_no_expiry_and_tz_offset_expired_blocked() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-evidence")?;
    let now = Some("2026-12-10T00:00:00Z");
    let ok = ws.evidence_gate(
        "fresh.json",
        &build_evidence("PASS", 0, "2099-12-31T23:59:59Z", "FRESH"),
        now,
        0,
    )?;
    expect_str(&ok, "status", "PASS")?;

    let no_exp = r#"{"schema":"ci-check-evidence/v1","check_id":"guds-contracts-check","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","summary":{"guds_freshness_status":"FRESH"}}"#;
    let na_bad = r#"{"schema":"ci-check-evidence/v1","check_id":"guds-contracts-check","result":"NOT_APPLICABLE","exit_code":0,"approval_ref":"DDR-057","commit_sha":"ABCDEF0123456789abcdef0123456789abcdef01","started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-12-31T23:59:59Z","summary":{"guds_freshness_status":"FRESH","valid_until":"2099-12-31T23:59:59Z"}}"#;
    for (rel, body, ts, code) in [
        (
            "fail.json",
            build_evidence("FAIL", 1, "2099-12-31T23:59:59Z", "FRESH"),
            now,
            "GUDS.EVIDENCE.INVALID",
        ),
        (
            "stale-no-now.json",
            build_evidence("FAIL", 1, "2099-12-31T23:59:59Z", "STALE"),
            None,
            "GUDS.EVIDENCE.STALE",
        ),
        (
            "no-expiry.json",
            no_exp.to_string(),
            now,
            "GUDS.EVIDENCE.MISSING_EXPIRY",
        ),
        (
            "tz-expired.json",
            build_evidence("PASS", 0, "2026-12-10T01:00:00+08:00", "FRESH"),
            now,
            "GUDS.EVIDENCE.STALE",
        ),
        (
            "na-bad-sha.json",
            na_bad.to_string(),
            now,
            "GUDS.EVIDENCE.INVALID",
        ),
    ] {
        expect_code(&ws.evidence_gate(rel, &body, ts, 1)?, code)?;
    }
    Ok(())
}

/// 14. 红队对抗（截断验收矩阵）：仅含 1 项 `PASS` 的矩阵在 `release-check` 中绝不放行 `READY`（exit 1）。
#[test]
fn redteam_truncated_acceptance_matrix_never_ready_exit_1() -> Result<(), String> {
    let ws = TempWorkspace::new("redteam-trunc-matrix")?;
    for payload in [
        r#"{"schema_version":1,"items":[{"id":"AC-001","status":"PASS"}]}"#,
        r#"{"schema_version":1,"items":[{"id":"FAKE-1","status":"PASS"}]}"#,
    ] {
        ws.write_contract("acceptance-matrix.json", payload)?;
        let doc = ws.json("release-check", &[], 1)?;
        expect_str(&doc, "status", "NOT_READY")?;
        if summary_field(&doc, "readiness").and_then(JsonValue::as_str) != Some("NOT_READY")
            || finding_codes(&doc)?.is_empty()
        {
            return Err(format!(
                "截断矩阵必须输出 NOT_READY 与非空 findings: {doc:?}"
            ));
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
        let doc = ws.json("impact", &["--files", path], 0)?;
        expect_str(&doc, "status", "PASS")?;
        if !summary_bool(&doc, "fallback_full")? {
            return Err(format!(
                "穿越路径 {path} 必须触发 fallback_full=true: {doc:?}"
            ));
        }
        summary_has(&doc, "affected_subrepos", "*")?;
        expect_checks_eq(&doc, &ALL_CHECKS_SORTED)?;
    }
    Ok(())
}

/// 16. 红队对抗（TOML 点分键、`[workspace].members` 绕过与 `owner/repo#123` AC-17 卫生拦截）。
#[test]
fn redteam_cargo_dotted_workspace_members_and_ac17_org_repo_refs() -> Result<(), String> {
    let bypasses: [(&str, &[(&str, &str)]); 3] = [
        (
            "redteam-root-dotted",
            &[(
                "infra/redisx/Cargo.toml",
                "dependencies.decimalx = { path = \"../../type/decimalx\" }\n[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n",
            )],
        ),
        (
            "redteam-target-dotted",
            &[(
                "infra/redisx/Cargo.toml",
                "[package]\nname = \"redisx\"\nversion = \"0.1.0\"\n[target.'cfg(all())']\ndependencies.decimalx = { path = \"../../type/decimalx\" }\n",
            )],
        ),
        (
            "redteam-ws-members",
            &[
                ("infra/redisx/Cargo.toml", "[workspace]\nmembers = [\"crates/sub\"]\n"),
                (
                    "infra/redisx/crates/sub/Cargo.toml",
                    "[package]\nname = \"redisx-sub\"\nversion = \"0.1.0\"\n[dependencies]\ndecimalx = { path = \"../../../type/decimalx\" }\n",
                ),
            ],
        ),
    ];
    for (tag, files) in bypasses {
        let ws = TempWorkspace::new(tag)?;
        for &(rel, body) in files {
            ws.write_rel(rel, body)?;
        }
        let doc = ws.json("validate", &["--checks", "dependencies", "--scan-cargo"], 1)?;
        expect_code(&doc, "GUDS.DEPENDENCY.FORBIDDEN")?;
    }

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
    let rows: Vec<String> = entries.iter().map(|(ty, c, p)| format!("{{\"type_name\":\"{ty}\",\"owner_crate\":\"{c}\",\"owner_path\":\"{p}\",\"layer\":\"type\",\"status\":\"ACTIVE\",\"authority_ref\":\"docs/decisions/DDR-057.md\"}}")).collect();
    format!(
        "{{\"schema_version\":1,\"entries\":[{}]}}\n",
        rows.join(",")
    )
}

fn build_matrix(tail_status: &str) -> String {
    let ac = (1..=20).map(|n| {
        format!(
            "{{\"id\":\"AC-{n:03}\",\"status\":\"{}\"}}",
            if n == 20 { tail_status } else { "PASS" }
        )
    });
    let gates = (0..=9).map(|n| {
        format!(
            "{{\"id\":\"GATE-L{n}\",\"status\":\"{}\"}}",
            if n == 9 { tail_status } else { "PASS" }
        )
    });
    format!(
        "{{\"schema_version\":1,\"items\":[{}]}}\n",
        ac.chain(gates).collect::<Vec<_>>().join(",")
    )
}

fn build_evidence(result: &str, exit_code: i32, expires_at: &str, freshness: &str) -> String {
    format!("{{\"schema\":\"ci-check-evidence/v1\",\"check_id\":\"guds-contracts-check\",\"result\":\"{result}\",\"exit_code\":{exit_code},\"started_at\":\"2026-12-08T00:00:00.000Z\",\"finished_at\":\"2026-12-08T00:00:02.000Z\",\"expires_at\":\"{expires_at}\",\"summary\":{{\"guds_freshness_status\":\"{freshness}\",\"valid_until\":\"{expires_at}\"}}}}\n")
}

const BASE_CONTRACTS: [(&str, &str); 6] = [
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
