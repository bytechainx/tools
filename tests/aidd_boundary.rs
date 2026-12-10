// [INPUT]: 依赖 `tests/common/mod.rs` 共享工作区基座、`guds_validator::impact::analyze_impact`、`guds_validator::error::ToolError`、`guds_validator::json::JsonValue` 与 `std` 文件系统
// [OUTPUT]: 提供覆盖符号链接边界、16 MiB 文件体积边界、Git 引用注入边界与 0/1/2 退出码契约边界的 AIDD 边界测试套件
// [POS]: `tests/` 下对应 `rust-v2.1.yml` `SCORED` 规范的 AIDD 安全与边界验证测试，阻断安全防线与退出码契约退化
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 校验器 AIDD 边界与安全防护集成测试。

#![forbid(unsafe_code)]

mod common;

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use guds_validator::error::ToolError;
use guds_validator::impact::analyze_impact;
use guds_validator::json::JsonValue;

use common::{
    build_crates_lock, build_evidence, build_matrix, expect_release_contract, expect_str,
    expect_tool_error_envelope, run_cli, run_json, summary_field, TempWorkspace, CONTRACTS_REL,
};

const SIXTEEN_MIB: usize = 16 * 1024 * 1024;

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
        let (ws1, outer1) = TempWorkspace::nested("aidd-symlink-leaf")?;
        let outside_lock = outer1.join("outside-crates.lock.json");
        fs::write(&outside_lock, build_crates_lock(&[]))
            .map_err(|e| format!("写入仓外锁文件失败: {e}"))?;
        let lock_path = ws1.root().join("crates.lock.json");
        fs::remove_file(&lock_path).map_err(|e| format!("移除原锁文件失败: {e}"))?;
        std::os::unix::fs::symlink(&outside_lock, &lock_path)
            .map_err(|e| format!("创建叶软链失败: {e}"))?;
        let d1 = ws1.json("validate", &["--checks", "ownership"], 2)?;
        expect_tool_error_envelope(&d1, Some("validate"))?;

        // 证据文件软链：--evidence-file 指向仓外合法证据。
        let (ws2, outer2) = TempWorkspace::nested("aidd-symlink-evidence")?;
        let outside_ev = outer2.join("outside-evidence.json");
        fs::write(
            &outside_ev,
            build_evidence("PASS", 0, "2099-12-31T23:59:59Z", "FRESH"),
        )
        .map_err(|e| format!("写入仓外证据失败: {e}"))?;
        let link_ev = ws2.root().join("link-evidence.json");
        std::os::unix::fs::symlink(&outside_ev, &link_ev)
            .map_err(|e| format!("创建证据软链失败: {e}"))?;
        let link_ev_str = link_ev
            .to_str()
            .ok_or_else(|| String::from("证据软链路径非 UTF-8"))?;
        let d2 = ws2.json(
            "validate",
            &["--checks", "evidence", "--evidence-file", link_ev_str],
            2,
        )?;
        expect_tool_error_envelope(&d2, Some("validate"))?;

        // 父目录软链：contracts 目录整体指向仓外。
        let (ws3, outer3) = TempWorkspace::nested("aidd-symlink-parent")?;
        let outside_contracts = outer3.join("outside-contracts");
        let real_contracts = ws3.root().join(CONTRACTS_REL);
        fs::rename(&real_contracts, &outside_contracts)
            .map_err(|e| format!("迁移契约目录失败: {e}"))?;
        std::os::unix::fs::symlink(&outside_contracts, &real_contracts)
            .map_err(|e| format!("创建父目录软链失败: {e}"))?;
        let d3 = ws3.json("validate", &[], 2)?;
        expect_tool_error_envelope(&d3, Some("validate"))?;
    }
    Ok(())
}

/// 2. 16 MiB 文件体积边界：`16 MiB - 1` 字节合法 JSON 放行（exit 0），`16 MiB + 1` 字节必须拒止（exit 2）。
#[test]
fn aidd_file_size_16mib_limit_boundary() -> Result<(), String> {
    let ws = TempWorkspace::new("aidd-size-16mib")?;
    let manifest = ws
        .root()
        .join(CONTRACTS_REL)
        .join("projection-manifest.json");
    let valid_prefix = r#"{"schema_version":1,"projections":[]}"#;

    write_padded_json(&manifest, valid_prefix, SIXTEEN_MIB - 1)?;
    let ok = ws.json("validate", &["--checks", "registry,contracts"], 0)?;
    expect_str(&ok, "status", "PASS")?;

    write_padded_json(&manifest, valid_prefix, SIXTEEN_MIB + 1)?;
    let rejected = ws.json("validate", &["--checks", "registry,contracts"], 2)?;
    expect_tool_error_envelope(&rejected, Some("validate"))
}

/// 3. Git 引用注入边界：短横线选项注入、空白/控制字符、多点范围与 reflog 语法全部返回 exit 2。
#[test]
fn aidd_git_ref_injection_boundaries_cli_and_engine() -> Result<(), String> {
    let ws = TempWorkspace::new("aidd-git-ref-injection")?;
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
        let base_doc = ws.json("impact", &["--base", bad], 2)?;
        expect_tool_error_envelope(&base_doc, Some("impact"))?;

        let head_doc = ws.json("impact", &["--head", bad], 2)?;
        expect_tool_error_envelope(&head_doc, Some("impact"))?;
    }

    // OS 命令行参数不可含 NUL 字节，直接向引擎校验 NUL 注入拦截。
    let nul_err = analyze_impact(ws.root(), Some("HEAD\0evil"), Some("HEAD"), None);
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
    let (ws, outer) = TempWorkspace::nested("aidd-exit-codes")?;
    let root = ws.root_str()?;

    // 退出码 0 边界：无参帮助、元开关、合法 validate、impact 与完整 release-check。
    let (empty_code, empty_out, _) = run_cli(&[])?;
    let (h_code, _, _) = run_cli(&["--help"])?;
    let (v_code, _, _) = run_cli(&["--version"])?;
    if empty_code != 0 || !empty_out.contains("validate") || h_code != 0 || v_code != 0 {
        return Err(format!(
            "无参/--help/--version 必须退出 0 并输出帮助，实际=({empty_code}, {h_code}, {v_code})"
        ));
    }
    expect_str(&ws.json("validate", &[], 0)?, "status", "PASS")?;
    let imp_ok = ws.json("impact", &["--files", "type/kernel/src/lib.rs"], 0)?;
    expect_str(&imp_ok, "status", "PASS")?;
    if summary_field(&imp_ok, "fallback_full").and_then(JsonValue::as_bool) != Some(false) {
        return Err(format!("合法内核路径影响分析不应全量回退，实际={imp_ok:?}"));
    }
    let rel_ok = ws.json("release-check", &[], 0)?;
    expect_release_contract(&rel_ok, "READY", false, 30, 0, 0)?;

    // 退出码 1 边界：未就绪矩阵在严格模式返回 1，在 advisory 模式返回 0。
    ws.write_contract("acceptance-matrix.json", &build_matrix("NOT_RUN"))?;
    let rel_nr = ws.json("release-check", &[], 1)?;
    expect_release_contract(&rel_nr, "NOT_READY", false, 30, 0, 0)?;
    let adv_doc = ws.json("release-check", &["--advisory"], 0)?;
    expect_release_contract(&adv_doc, "NOT_READY", true, 30, 0, 0)?;

    // 退出码 2 边界：参数错误、不存在根目录、重复 JSON 键与语法损坏 JSON。
    let missing_root = outer.join("does-not-exist");
    let missing_root_s = missing_root
        .to_str()
        .ok_or_else(|| String::from("缺失目录路径非 UTF-8"))?;
    let missing_doc = run_json(&["validate", "--root", missing_root_s, "--json"], 2)?;
    expect_tool_error_envelope(&missing_doc, Some("validate"))?;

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
        expect_tool_error_envelope(&doc, cmd)?;
    }

    ws.write_rel(
        "crates.lock.json",
        r#"{"schema_version":1,"schema_version":1,"repos":[]}"#,
    )?;
    expect_tool_error_envelope(
        &ws.json("validate", &["--checks", "ownership"], 2)?,
        Some("validate"),
    )?;

    ws.write_rel("crates.lock.json", "{broken_json")?;
    expect_tool_error_envelope(
        &ws.json("validate", &["--checks", "ownership"], 2)?,
        Some("validate"),
    )
}
