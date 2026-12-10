//! [INPUT]: 依赖 `guds-validator` 独立二进制（`CARGO_BIN_EXE_guds-validator`）、`guds_validator::json::{parse_json, JsonValue}`、`guds_validator::CHECKER_VERSION` 与 `std` 进程/文件系统
//! [OUTPUT]: 提供跨集成测试共享的 `TempWorkspace`、`run_cli`、`run_json`、`write_base_contracts`、`expect_release_contract`、夹具构造器与 JSON 断言基座
//! [POS]: `tests/common/` 下的唯一共享测试基座，仅容纳全部集成测试共同调用的最小核心辅助设施（零豁免属性与零 `dead_code`）
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use guds_validator::json::{parse_json, JsonValue};
use guds_validator::CHECKER_VERSION;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// GUDS 核心契约目录相对路径。
pub(crate) const CONTRACTS_REL: &str = "specs/features/042-global-unified-data-standard/contracts";

/// 跨仓依赖边白名单（`edge-roster.json`）相对路径。
pub(crate) const EDGE_ROSTER_REL: &str =
    "specs/features/040-global-eight-unification-type-storage/contracts/edge-roster.json";

/// 合法 40 位小写十六进制提交 SHA，用于正例证据回执与夹具。
pub(crate) const VALID_COMMIT_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

const BASE_CONTRACTS: [(&str, &str); 5] = [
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
];

/// 独立临时工作区夹具，离开作用域自动清理全部临时文件。
#[derive(Debug)]
pub(crate) struct TempWorkspace {
    root: PathBuf,
    cleanup_root: PathBuf,
}

impl TempWorkspace {
    /// 创建并初始化包含合法基线契约的独立临时工作区。
    pub(crate) fn new(tag: &str) -> Result<Self, String> {
        let root = next_temp_dir(tag)?;
        let ws = Self {
            cleanup_root: root.clone(),
            root,
        };
        ws.seed_valid()?;
        Ok(ws)
    }

    /// 创建带外层隔离目录的嵌套临时工作区，用于软链逃逸与仓外路径边界测试。
    pub(crate) fn nested(tag: &str) -> Result<(Self, PathBuf), String> {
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

    /// 返回工作区根目录路径引用。
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// 返回 UTF-8 编码的工作区根目录路径切片。
    pub(crate) fn root_str(&self) -> Result<&str, String> {
        self.root
            .to_str()
            .ok_or_else(|| String::from("工作区根目录非 UTF-8"))
    }

    /// 写入工作区相对路径文件并自动创建缺失父目录，返回写入后的 UTF-8 完整路径。
    pub(crate) fn write_rel(&self, rel: &str, content: &str) -> Result<String, String> {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建父目录失败: {e}"))?;
        }
        fs::write(&full, content).map_err(|e| format!("写入测试夹具失败: {e}"))?;
        full.to_str()
            .map(String::from)
            .ok_or_else(|| String::from("写入后的夹具路径非 UTF-8"))
    }

    /// 写入 GUDS 默认契约目录下的单个契约文件。
    pub(crate) fn write_contract(&self, name: &str, content: &str) -> Result<String, String> {
        self.write_rel(&format!("{CONTRACTS_REL}/{name}"), content)
    }

    /// 以 `--root <ws> ... --json` 执行子命令，校验退出码并解析 JSON 报告。
    pub(crate) fn json(
        &self,
        cmd: &str,
        extra: &[&str],
        expected_code: i32,
    ) -> Result<JsonValue, String> {
        let mut args = vec![cmd, "--root", self.root_str()?];
        args.extend_from_slice(extra);
        args.push("--json");
        run_json(&args, expected_code)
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
        write_base_contracts(self)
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
    fs::create_dir_all(&dir).map_err(|e| format!("创建临时工作区目录失败: {e}"))?;
    Ok(dir)
}

/// 向目标工作区写入 6 个基线契约注册表与合法证据预检夹具。
pub(crate) fn write_base_contracts(ws: &TempWorkspace) -> Result<(), String> {
    for (name, body) in BASE_CONTRACTS {
        ws.write_contract(name, body)?;
    }
    let ev = build_evidence("PASS", 0, "2099-12-31T23:59:59.000Z", "FRESH");
    let fixtures = format!(
        "{{\"schema_version\":1,\"fixtures\":[{{\"fixture_id\":\"GUDS-EV-001\",\"expected_valid\":true,\"evidence\":{}}}]}}\n",
        ev.trim()
    );
    ws.write_contract("guds-evidence-fixtures-v1.json", &fixtures)?;
    Ok(())
}

/// 直接执行 `guds-validator` 二进制并返回 `(退出码, stdout, stderr)`。
pub(crate) fn run_cli(args: &[&str]) -> Result<(i32, String, String), String> {
    let out = Command::new(env!("CARGO_BIN_EXE_guds-validator"))
        .args(args)
        .output()
        .map_err(|e| format!("启动 guds-validator 进程失败: {e}"))?;
    let code = out
        .status
        .code()
        .ok_or_else(|| String::from("guds-validator 进程无退出码"))?;
    let stdout = String::from_utf8(out.stdout).map_err(|e| format!("stdout 非 UTF-8: {e}"))?;
    let stderr = String::from_utf8(out.stderr).map_err(|e| format!("stderr 非 UTF-8: {e}"))?;
    Ok((code, stdout, stderr))
}

/// 执行 `guds-validator`、校验期望退出码并严格从 `stdout` 解析合法 `JsonValue`（禁止回退解析 `stderr`）。
pub(crate) fn run_json(args: &[&str], expected_code: i32) -> Result<JsonValue, String> {
    let (code, stdout, stderr) = run_cli(args)?;
    if code != expected_code {
        return Err(format!(
            "命令 {args:?} 退出码期望 {expected_code}，实际 {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ));
    }
    if stdout.trim().is_empty() {
        return Err(format!(
            "命令 {args:?} 的 --json 输出 stdout 为空（禁止回退解析 stderr）\nstderr:\n{stderr}"
        ));
    }
    parse_json(&stdout).map_err(|e| {
        format!("命令 {args:?} 解析 stdout JSON 失败: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}

/// 断言 JSON 顶层字符串字段等于期望值。
pub(crate) fn expect_str(doc: &JsonValue, key: &str, expected: &str) -> Result<(), String> {
    let actual = doc.get(key).and_then(JsonValue::as_str);
    if actual != Some(expected) {
        return Err(format!("字段 {key} 期望 {expected:?}，实际 {actual:?}"));
    }
    Ok(())
}

/// 提取报告 `findings` 数组中的全部错误码。
pub(crate) fn finding_codes(doc: &JsonValue) -> Result<Vec<String>, String> {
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

/// 校验工具错误（exit 2）统一 JSON 信封结构。
pub(crate) fn expect_tool_error_envelope(
    doc: &JsonValue,
    expected_cmd: Option<&str>,
) -> Result<(), String> {
    if doc.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        return Err(format!("工具错误信封缺少 schema_version=1: {doc:?}"));
    }
    expect_str(doc, "checker_version", CHECKER_VERSION)?;
    match expected_cmd {
        Some(cmd) => expect_str(doc, "command", cmd)?,
        None => {
            if !matches!(doc.get("command"), Some(JsonValue::Null)) {
                return Err(format!(
                    "缺子命令错误信封 command 必须为 null，实际={:?}",
                    doc.get("command")
                ));
            }
        }
    }
    expect_str(doc, "status", "ERROR")?;
    if doc
        .get("error")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .is_empty()
    {
        return Err(format!("工具错误信封缺少非空 error 字段: {doc:?}"));
    }
    if !finding_codes(doc)?.is_empty() {
        return Err(format!("工具错误信封 findings 必须为空: {doc:?}"));
    }
    Ok(())
}

/// 校验 `release-check` 报告的顶层 `readiness`/`advisory` 展开与摘要计数键（`total_items`/`missing_count`/`duplicate_count`）。
pub(crate) fn expect_release_contract(
    doc: &JsonValue,
    expected_readiness: &str,
    expected_advisory: bool,
    expected_total: i64,
    expected_missing: i64,
    expected_duplicate: i64,
) -> Result<(), String> {
    expect_str(doc, "status", expected_readiness)?;
    expect_str(doc, "readiness", expected_readiness)?;
    if doc.get("advisory").and_then(JsonValue::as_bool) != Some(expected_advisory) {
        return Err(format!(
            "release-check 顶层 advisory 期望 {expected_advisory}，实际={:?}",
            doc.get("advisory")
        ));
    }
    let summary = doc
        .get("summary")
        .ok_or_else(|| format!("release-check 报告缺少 summary 对象: {doc:?}"))?;
    if summary.get("advisory").and_then(JsonValue::as_bool) != Some(expected_advisory) {
        return Err(format!(
            "release-check summary.advisory 期望 {expected_advisory}，实际={:?}",
            summary.get("advisory")
        ));
    }
    for (key, expected) in [
        ("total_items", expected_total),
        ("missing_count", expected_missing),
        ("duplicate_count", expected_duplicate),
    ] {
        let actual = summary.get(key).and_then(JsonValue::as_i64);
        if actual != Some(expected) {
            return Err(format!(
                "release-check summary.{key} 期望 {expected}，实际={actual:?}（summary={summary:?}）"
            ));
        }
    }
    Ok(())
}

/// 读取报告 `summary` 下（或回退到顶层）的指定字段。
pub(crate) fn summary_field<'a>(doc: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    doc.get("summary")
        .and_then(|s| s.get(key))
        .or_else(|| doc.get(key))
}

/// 构造包含 5 个基线仓与可选扩展仓的 `crates.lock.json` 夹具。
pub(crate) fn build_crates_lock(extra: &[(&str, &str)]) -> String {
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

/// 构造 `type-ownership-registry.json` 夹具。
pub(crate) fn build_ownership(entries: &[(&str, &str, &str)]) -> String {
    let rows: Vec<String> = entries
        .iter()
        .map(|(ty, c, p)| {
            format!(
                "{{\"type_name\":\"{ty}\",\"owner_crate\":\"{c}\",\"owner_path\":\"{p}\",\"layer\":\"type\",\"status\":\"ACTIVE\",\"authority_ref\":\"docs/decisions/DDR-057.md\"}}"
            )
        })
        .collect();
    format!(
        "{{\"schema_version\":1,\"entries\":[{}]}}\n",
        rows.join(",")
    )
}

/// 构造完整 30 项（`AC-001..AC-020` 与 `GATE-L0..GATE-L9`）验收矩阵夹具，正例带合法顶层就绪状态与凭证引用。
pub(crate) fn build_matrix(tail_status: &str) -> String {
    let ac = (1..=20).map(|n| {
        let st = if n == 20 { tail_status } else { "PASS" };
        format!(
            "{{\"id\":\"AC-{n:03}\",\"status\":\"{st}\",\"evidence_refs\":[\"ev-1\"],\"approval_ref\":\"appr-1\"}}"
        )
    });
    let gates = (0..=9).map(|n| {
        let st = if n == 9 { tail_status } else { "PASS" };
        format!(
            "{{\"id\":\"GATE-L{n}\",\"status\":\"{st}\",\"evidence_refs\":[\"ev-1\"],\"approval_ref\":\"appr-1\"}}"
        )
    });
    let items: Vec<String> = ac.chain(gates).collect();
    format!(
        "{{\"schema_version\":1,\"status\":\"READY\",\"items\":[{}]}}\n",
        items.join(",")
    )
}

/// 构造带合法 40 位小写十六进制 `commit_sha` 的 `ci-check-evidence/v1` 证据回执夹具。
pub(crate) fn build_evidence(
    result: &str,
    exit_code: i32,
    expires_at: &str,
    freshness: &str,
) -> String {
    format!(
        "{{\"schema\":\"ci-check-evidence/v1\",\"check_id\":\"guds-contracts-check\",\"result\":\"{result}\",\"exit_code\":{exit_code},\"commit_sha\":\"{VALID_COMMIT_SHA}\",\"started_at\":\"2026-12-08T00:00:00.000Z\",\"finished_at\":\"2026-12-08T00:00:02.000Z\",\"expires_at\":\"{expires_at}\",\"summary\":{{\"guds_freshness_status\":\"{freshness}\",\"valid_until\":\"{expires_at}\"}}}}\n"
    )
}
