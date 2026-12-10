//! [INPUT]: 依赖 `guds-validator` 独立二进制（`CARGO_BIN_EXE_guds-validator`）、`guds_validator::impact::analyze_impact`、`guds_validator::error::ToolError`、`guds_validator::json::parse_json` 与 `std` 进程/文件系统
//! [OUTPUT]: 提供覆盖符号链接边界、16 MiB 文件体积边界、Git 引用注入边界与 0/1/2 退出码契约边界的 AIDD 边界测试套件
//! [POS]: `tests/` 下对应 `rust-v2.1.yml` `SCORED` 规范的 AIDD 安全与边界验证测试，阻断安全防线与退出码契约退化
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use guds_validator::error::ToolError;
use guds_validator::impact::analyze_impact;
use guds_validator::json::{parse_json, JsonValue};
use guds_validator::CHECKER_VERSION;

static AIDD_SEQ: AtomicU64 = AtomicU64::new(1);

const CONTRACTS_REL: &str = "specs/features/042-global-unified-data-standard/contracts";
const EDGE_ROSTER_REL: &str =
    "specs/features/040-global-eight-unification-type-storage/contracts/edge-roster.json";
const SIXTEEN_MIB: usize = 16 * 1024 * 1024;

#[derive(Debug)]
struct BoundaryWorkspace {
    root: PathBuf,
    cleanup_root: PathBuf,
}

impl BoundaryWorkspace {
    fn new(tag: &str) -> Result<(Self, PathBuf), String> {
        let seq = AIDD_SEQ.fetch_add(1, Ordering::Relaxed);
        let outer = std::env::temp_dir().join(format!(
            "guds-validator-aidd-{}-{seq}-{tag}",
            std::process::id()
        ));
        let root = outer.join("workspace");
        fs::create_dir_all(&root).map_err(|e| format!("创建 AIDD 临时工作区失败: {e}"))?;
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
            .ok_or_else(|| String::from("工作区路径非 UTF-8"))
    }

    fn write_rel(&self, rel: &str, content: &str) -> Result<String, String> {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建父目录失败: {e}"))?;
        }
        fs::write(&full, content).map_err(|e| format!("写入文件失败: {e}"))?;
        full.to_str()
            .map(String::from)
            .ok_or_else(|| String::from("文件路径非 UTF-8"))
    }

    fn write_contract(&self, name: &str, content: &str) -> Result<String, String> {
        self.write_rel(&format!("{CONTRACTS_REL}/{name}"), content)
    }

    fn run_json(&self, cmd: &str, extra: &[&str], expected_code: i32) -> Result<JsonValue, String> {
        let mut args = vec![cmd, "--root", self.root_str()?];
        args.extend_from_slice(extra);
        args.push("--json");
        run_json(&args, expected_code)
    }

    fn seed_valid(&self) -> Result<(), String> {
        self.write_rel("crates.lock.json", VALID_LOCK)?;
        self.write_rel(
            EDGE_ROSTER_REL,
            r#"{"schema_version":1,"infra_crates":["redisx"],"type_crates":["kernel","decimalx","temporal","domainx"],"edges":[{"edge_id":"E-01","from_repo":"domainx","to_repo":"temporal","admission_status":"ADMITTED","authorized":true}]}"#,
        )?;
        self.write_contract("acceptance-matrix.json", &build_matrix("PASS"))?;
        self.write_contract("type-ownership-registry.json", VALID_OWNERSHIP)?;
        for (name, body) in BASE_CONTRACTS {
            self.write_contract(name, body)?;
        }
        Ok(())
    }
}

impl Drop for BoundaryWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.cleanup_root);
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
            "命令 {args:?} 期望退出码 {expected_code}，实际 {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ));
    }
    let body = if stdout.trim().is_empty() {
        stderr.as_str()
    } else {
        stdout.as_str()
    };
    parse_json(body).map_err(|e| format!("解析 JSON 输出失败: {e}\n原始输出:\n{body}"))
}

fn expect_error_envelope(doc: &JsonValue, expected_cmd: Option<&str>) -> Result<(), String> {
    if doc.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        return Err(format!("错误信封缺少 schema_version=1: {doc:?}"));
    }
    if doc.get("checker_version").and_then(JsonValue::as_str) != Some(CHECKER_VERSION) {
        return Err(format!("错误信封 checker_version 不匹配: {doc:?}"));
    }
    let cmd_ok = match expected_cmd {
        Some(expected) => doc.get("command").and_then(JsonValue::as_str) == Some(expected),
        None => matches!(doc.get("command"), Some(JsonValue::Null)),
    };
    if !cmd_ok {
        return Err(format!(
            "错误信封 command 期望 {expected_cmd:?}，实际={:?}",
            doc.get("command")
        ));
    }
    if doc.get("status").and_then(JsonValue::as_str) != Some("ERROR") {
        return Err(format!("错误信封 status 必须为 ERROR: {doc:?}"));
    }
    let err_msg = doc.get("error").and_then(JsonValue::as_str).unwrap_or("");
    if err_msg.trim().is_empty() {
        return Err(format!("错误信封缺少非空 error 字段: {doc:?}"));
    }
    let Some(findings) = doc.get("findings").and_then(JsonValue::as_array) else {
        return Err(format!("错误信封缺少 findings 数组: {doc:?}"));
    };
    if !findings.is_empty() {
        return Err(format!("错误信封 findings 必须为空: {findings:?}"));
    }
    Ok(())
}

fn write_padded_json(path: &Path, prefix: &str, total_bytes: usize) -> Result<(), String> {
    let prefix_bytes = prefix.as_bytes();
    if total_bytes < prefix_bytes.len() {
        return Err(String::from("目标字节长度小于 JSON 前缀长度"));
    }
    let mut file = File::create(path).map_err(|e| format!("创建边界体积文件失败: {e}"))?;
    file.write_all(prefix_bytes)
        .map_err(|e| format!("写入 JSON 前缀失败: {e}"))?;
    let mut remaining = total_bytes - prefix_bytes.len();
    let chunk = vec![b' '; 64 * 1024];
    while remaining > 0 {
        let step = remaining.min(chunk.len());
        file.write_all(&chunk[..step])
            .map_err(|e| format!("写入空白填充字节失败: {e}"))?;
        remaining -= step;
    }
    file.flush().map_err(|e| format!("刷盘失败: {e}"))
}

/// 1. 符号链接边界：叶文件软链、证据文件软链与父目录软链穿越均必须被拦截（exit 2）。
#[test]
fn aidd_symlink_leaf_evidence_and_parent_dir_boundaries() -> Result<(), String> {
    #[cfg(unix)]
    {
        // 叶文件软链：crates.lock.json 指向仓外真实文件。
        let (ws1, outer1) = BoundaryWorkspace::new("symlink-leaf")?;
        let outside_lock = outer1.join("outside-crates.lock.json");
        fs::write(&outside_lock, VALID_LOCK).map_err(|e| format!("写入仓外锁文件失败: {e}"))?;
        let lock_path = ws1.root.join("crates.lock.json");
        fs::remove_file(&lock_path).map_err(|e| format!("移除原锁文件失败: {e}"))?;
        std::os::unix::fs::symlink(&outside_lock, &lock_path)
            .map_err(|e| format!("创建叶软链失败: {e}"))?;
        let d1 = ws1.run_json("validate", &["--checks", "ownership"], 2)?;
        expect_error_envelope(&d1, Some("validate"))?;

        // 证据文件软链：--evidence-file 指向仓外合法证据。
        let (ws2, outer2) = BoundaryWorkspace::new("symlink-evidence")?;
        let outside_ev = outer2.join("outside-evidence.json");
        fs::write(
            &outside_ev,
            r#"{"schema":"ci-check-evidence/v1","check_id":"guds-contracts-check","result":"PASS","exit_code":0,"started_at":"2026-12-08T00:00:00Z","finished_at":"2026-12-08T00:00:02Z","expires_at":"2099-12-31T23:59:59Z","summary":{"guds_freshness_status":"FRESH","valid_until":"2099-12-31T23:59:59Z"}}"#,
        )
        .map_err(|e| format!("写入仓外证据失败: {e}"))?;
        let link_ev = ws2.root.join("link-evidence.json");
        std::os::unix::fs::symlink(&outside_ev, &link_ev)
            .map_err(|e| format!("创建证据软链失败: {e}"))?;
        let link_ev_str = link_ev
            .to_str()
            .ok_or_else(|| String::from("证据软链路径非 UTF-8"))?;
        let d2 = ws2.run_json(
            "validate",
            &["--checks", "evidence", "--evidence-file", link_ev_str],
            2,
        )?;
        expect_error_envelope(&d2, Some("validate"))?;

        // 父目录软链：contracts 目录整体指向仓外。
        let (ws3, outer3) = BoundaryWorkspace::new("symlink-parent")?;
        let outside_contracts = outer3.join("outside-contracts");
        let real_contracts = ws3.root.join(CONTRACTS_REL);
        fs::rename(&real_contracts, &outside_contracts)
            .map_err(|e| format!("迁移契约目录失败: {e}"))?;
        std::os::unix::fs::symlink(&outside_contracts, &real_contracts)
            .map_err(|e| format!("创建父目录软链失败: {e}"))?;
        let d3 = ws3.run_json("validate", &[], 2)?;
        expect_error_envelope(&d3, Some("validate"))?;
    }
    Ok(())
}

/// 2. 16 MiB 文件体积边界：`16 MiB - 1` 字节合法 JSON 放行（exit 0），`16 MiB + 1` 字节必须拒止（exit 2）。
#[test]
fn aidd_file_size_16mib_limit_boundary() -> Result<(), String> {
    let (ws, _outer) = BoundaryWorkspace::new("size-16mib")?;
    let manifest = ws.root.join(CONTRACTS_REL).join("projection-manifest.json");
    let valid_prefix = r#"{"schema_version":1,"projections":[]}"#;

    write_padded_json(&manifest, valid_prefix, SIXTEEN_MIB - 1)?;
    let ok = ws.run_json("validate", &["--checks", "registry,contracts"], 0)?;
    if ok.get("status").and_then(JsonValue::as_str) != Some("PASS") {
        return Err(format!("16 MiB - 1 字节合法 JSON 应放行，实际={ok:?}"));
    }

    write_padded_json(&manifest, valid_prefix, SIXTEEN_MIB + 1)?;
    let rejected = ws.run_json("validate", &["--checks", "registry,contracts"], 2)?;
    expect_error_envelope(&rejected, Some("validate"))
}

/// 3. Git 引用注入边界：短横线选项注入、空白/控制字符、多点范围与 reflog 语法全部返回 exit 2。
#[test]
fn aidd_git_ref_injection_boundaries_cli_and_engine() -> Result<(), String> {
    let (ws, _outer) = BoundaryWorkspace::new("git-ref-injection")?;
    let bad_refs = [
        "",
        "-rf",
        "--upload-pack=sh",
        "--output=/tmp/pwn",
        "main extra",
        "HEAD\nmain",
        "HEAD\tmain",
        "HEAD\u{0007}bell",
        "HEAD..main",
        "origin/main...HEAD",
        "HEAD@{0}",
    ];
    for bad in bad_refs {
        let base_doc = ws.run_json("impact", &["--base", bad], 2)?;
        expect_error_envelope(&base_doc, Some("impact"))?;

        let head_doc = ws.run_json("impact", &["--head", bad], 2)?;
        expect_error_envelope(&head_doc, Some("impact"))?;
    }

    // OS 命令行参数不可含 NUL 字节，直接向引擎校验 NUL 注入拦截。
    let nul_err = analyze_impact(&ws.root, Some("HEAD\0evil"), Some("HEAD"), None);
    if !matches!(nul_err, Err(ToolError::InvalidArg(_))) {
        return Err(format!(
            "含 NUL 字节的 Git ref 必须返回 InvalidArg，实际={nul_err:?}"
        ));
    }
    Ok(())
}

/// 4. 退出码 0/1/2 完整契约边界：锁定正常通过（0）、治理发现（1）与工具/参数/语法错误（2）三分界。
#[test]
fn aidd_exit_code_0_1_2_contract_boundaries() -> Result<(), String> {
    let (ws, outer) = BoundaryWorkspace::new("exit-codes")?;
    let root = ws.root_str()?;

    // 退出码 0 边界：元开关、合法 validate、impact 与完整 release-check。
    let (h_code, _, _) = run_cli(&["--help"])?;
    let (v_code, _, _) = run_cli(&["--version"])?;
    if h_code != 0 || v_code != 0 {
        return Err(format!(
            "--help/--version 必须退出 0，实际=({h_code}, {v_code})"
        ));
    }
    let val_ok = ws.run_json("validate", &[], 0)?;
    if val_ok.get("status").and_then(JsonValue::as_str) != Some("PASS") {
        return Err(format!("合法 validate 应为 PASS，实际={val_ok:?}"));
    }
    let imp_ok = ws.run_json("impact", &["--files", "type/kernel/src/lib.rs"], 0)?;
    if imp_ok.get("status").and_then(JsonValue::as_str) != Some("PASS") {
        return Err(format!("合法 impact 应为 PASS，实际={imp_ok:?}"));
    }
    let rel_ok = ws.run_json("release-check", &[], 0)?;
    if rel_ok
        .get("summary")
        .and_then(|s| s.get("readiness"))
        .and_then(JsonValue::as_str)
        != Some("READY")
    {
        return Err(format!("全 PASS 发布预检应为 READY，实际={rel_ok:?}"));
    }

    // 退出码 1 边界：未就绪矩阵在严格模式返回 1，在 advisory 模式返回 0。
    ws.write_contract("acceptance-matrix.json", &build_matrix("NOT_RUN"))?;
    let not_ready = ws.run_json("release-check", &[], 1)?;
    if not_ready.get("status").and_then(JsonValue::as_str) != Some("NOT_READY") {
        return Err(format!("未就绪发布预检应为 NOT_READY，实际={not_ready:?}"));
    }
    let adv_doc = ws.run_json("release-check", &["--advisory"], 0)?;
    if adv_doc
        .get("summary")
        .and_then(|s| s.get("readiness"))
        .and_then(JsonValue::as_str)
        != Some("NOT_READY")
    {
        return Err(format!("advisory 预检应标注 NOT_READY，实际={adv_doc:?}"));
    }

    // 退出码 2 边界：参数错误、不存在根目录、重复 JSON 键与语法损坏 JSON。
    let missing_root = outer.join("does-not-exist");
    let missing_root_s = missing_root
        .to_str()
        .ok_or_else(|| String::from("缺失目录路径非 UTF-8"))?;
    let missing_doc = run_json(&["validate", "--root", missing_root_s, "--json"], 2)?;
    expect_error_envelope(&missing_doc, Some("validate"))?;

    let arg_cases: [(Option<&str>, &[&str]); 5] = [
        (None, &["--json"]),
        (Some("bogus"), &["bogus", "--json"]),
        (Some("validate"), &["validate", "--root", "", "--json"]),
        (
            Some("validate"),
            &["validate", "--root", root, "--checks", "", "--json"],
        ),
        (
            Some("validate"),
            &["validate", "--root", root, "--json", "--json"],
        ),
    ];
    for (cmd, args) in arg_cases {
        let doc = run_json(args, 2)?;
        expect_error_envelope(&doc, cmd)?;
    }

    ws.write_rel(
        "crates.lock.json",
        r#"{"schema_version":1,"schema_version":1,"repos":[]}"#,
    )?;
    let dup_key = ws.run_json("validate", &["--checks", "ownership"], 2)?;
    expect_error_envelope(&dup_key, Some("validate"))?;

    ws.write_rel("crates.lock.json", "{broken_json")?;
    let bad_json = ws.run_json("validate", &["--checks", "ownership"], 2)?;
    expect_error_envelope(&bad_json, Some("validate"))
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

const VALID_LOCK: &str = r#"{"schema_version":1,"repos":[{"name":"kernel","path":"type/kernel","kind":"crate"},{"name":"decimalx","path":"type/decimalx","kind":"crate"},{"name":"temporal","path":"type/temporal","kind":"crate"},{"name":"domainx","path":"type/domainx","kind":"crate"},{"name":"redisx","path":"infra/redisx","kind":"crate"}]}"#;

const VALID_OWNERSHIP: &str = r#"{"schema_version":1,"entries":[{"type_name":"EntityId","owner_crate":"kernel","owner_path":"type/kernel","layer":"type","status":"ACTIVE","authority_ref":"docs/decisions/DDR-057.md"},{"type_name":"Decimal","owner_crate":"decimalx","owner_path":"type/decimalx","layer":"type","status":"ACTIVE","authority_ref":"docs/decisions/DDR-057.md"},{"type_name":"EpochNanos","owner_crate":"temporal","owner_path":"type/temporal","layer":"type","status":"ACTIVE","authority_ref":"docs/decisions/DDR-057.md"},{"type_name":"Price","owner_crate":"domainx","owner_path":"type/domainx","layer":"type","status":"ACTIVE","authority_ref":"docs/decisions/DDR-057.md"}]}"#;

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
