//! [INPUT]: 依赖 `guds_validator` 暴露的 `ALL_VALIDATE_CHECKS`、`ValidateOptions`、`ImpactOptions`、`ReleaseCheckOptions`、`run_validate`、`run_impact`、`run_release_check`、`ValidationReport`、`JsonValue`、`to_json_pretty`、`to_json_string`、`SCHEMA_VERSION`、`CHECKER_VERSION` 与 `std` 进程及标准流
//! [OUTPUT]: 提供 `guds-validator` 独立离线 CLI 二进制入口，支持 `validate`、`impact`、`release-check` 子命令、同构 JSON 信封（缺子命令 `command: null`）与 0/1/2 退出码契约
//! [POS]: `guds-validator` 仓的唯一二进制组合根，负责命令行参数解析、防重复与防注入校验、JSON 与人类可读输出渲染及退出码映射
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::dbg_macro
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use guds_validator::error::ValidationReport;
use guds_validator::json::{to_json_pretty, to_json_string, JsonValue};
use guds_validator::{
    run_impact, run_release_check, run_validate, ImpactOptions, ReleaseCheckOptions,
    ValidateOptions, ALL_VALIDATE_CHECKS, CHECKER_VERSION, SCHEMA_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    /// 普通非空参数值（路径、时间戳、检查项 CSV），禁止空串或以 `-` 开头以免误吞下一选项。
    NonEmpty,
    /// Git 引用参数（`--base` / `--head`），禁止空串、`-` 前缀、空白/控制字符及范围语法以防注入。
    GitRef,
    /// 变更文件 CSV（`--files`），禁止空串与误吞选项开关。
    CsvFiles,
}

#[derive(Debug)]
enum CliAction {
    Help,
    Version,
    Validate(ValidateOptions, OutputFormat),
    Impact(ImpactOptions, OutputFormat),
    ReleaseCheck(ReleaseCheckOptions, OutputFormat),
}

/// 有状态命令行选项解析器，统一保证去重、缺值拦截、空值拒绝与安全校验。
#[derive(Debug)]
struct ArgParser<'a> {
    args: &'a [String],
    idx: usize,
    seen: BTreeSet<String>,
}

impl<'a> ArgParser<'a> {
    fn new(args: &'a [String]) -> Self {
        Self {
            args,
            idx: 0,
            seen: BTreeSet::new(),
        }
    }

    fn next_flag(&mut self) -> Result<Option<(&'a str, Option<&'a str>)>, String> {
        let Some(arg) = self.args.get(self.idx) else {
            return Ok(None);
        };
        self.idx += 1;
        if !arg.starts_with('-') {
            return Err(invalid(format!("不支持多余的位置参数: {arg}")));
        }
        Ok(Some(
            arg.split_once('=')
                .map_or((arg.as_str(), None), |(name, val)| (name, Some(val))),
        ))
    }

    fn mark_seen(&mut self, flag: &str) -> Result<(), String> {
        if !self.seen.insert(flag.to_string()) {
            return Err(invalid(format!("选项 {flag} 不允许重复指定")));
        }
        Ok(())
    }

    fn flag(&mut self, flag: &str, inline_val: Option<&str>) -> Result<(), String> {
        self.mark_seen(flag)?;
        if let Some(val) = inline_val {
            return Err(invalid(format!("开关选项 {flag} 不接受赋值参数: {val}")));
        }
        Ok(())
    }

    fn value(
        &mut self,
        flag: &str,
        inline_val: Option<&str>,
        kind: ValueKind,
    ) -> Result<String, String> {
        self.mark_seen(flag)?;
        let raw = if let Some(val) = inline_val {
            val
        } else {
            let Some(next) = self.args.get(self.idx) else {
                return Err(invalid(format!("选项 {flag} 缺少参数值")));
            };
            self.idx += 1;
            next.as_str()
        };
        validate_value(flag, raw, kind)?;
        Ok(raw.to_string())
    }

    fn path(&mut self, flag: &str, val: Option<&str>) -> Result<PathBuf, String> {
        self.value(flag, val, ValueKind::NonEmpty)
            .map(PathBuf::from)
    }
}

fn invalid(msg: impl fmt::Display) -> String {
    format!("命令行参数非法：{msg}")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let format_hint = if args.iter().any(|arg| arg == "--json") {
        OutputFormat::Json
    } else {
        OutputFormat::Human
    };
    let command_hint = detect_command(&args);
    match execute(&args) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(1) => ExitCode::from(1),
        Ok(_) => ExitCode::from(2),
        Err(err) => {
            render_tool_error(command_hint, &err, format_hint);
            ExitCode::from(2)
        }
    }
}

fn detect_command(args: &[String]) -> Option<&str> {
    args.first()
        .map(String::as_str)
        .filter(|arg| !arg.is_empty() && !arg.starts_with('-'))
}

fn execute(args: &[String]) -> Result<i32, String> {
    match parse_cli(args)? {
        CliAction::Help => {
            write_stdout(&usage_text());
            Ok(0)
        }
        CliAction::Version => {
            write_stdout(CHECKER_VERSION);
            Ok(0)
        }
        CliAction::Validate(opts, fmt) => {
            let report = run_validate(&opts).map_err(|err| err.to_string())?;
            Ok(finish_report(&report, fmt))
        }
        CliAction::Impact(opts, fmt) => {
            let report = run_impact(&opts).map_err(|err| err.to_string())?;
            Ok(finish_report(&report, fmt))
        }
        CliAction::ReleaseCheck(opts, fmt) => {
            let report = run_release_check(&opts).map_err(|err| err.to_string())?;
            render_report(&report, fmt);
            let exit = if opts.advisory && report.status != "ERROR" {
                0
            } else {
                report.exit_code()
            };
            Ok(exit)
        }
    }
}

fn finish_report(report: &ValidationReport, format: OutputFormat) -> i32 {
    render_report(report, format);
    report.exit_code()
}

fn parse_cli(args: &[String]) -> Result<CliAction, String> {
    let Some(first) = args.first() else {
        return Err(invalid(
            "缺少子命令，请使用 validate、impact 或 release-check（可用 --help 查看用法）",
        ));
    };
    let rest = &args[1..];
    match first.as_str() {
        "-h" | "--help" if rest.is_empty() => Ok(CliAction::Help),
        "-V" | "--version" if rest.is_empty() => Ok(CliAction::Version),
        "-h" | "--help" | "-V" | "--version" => Err(invalid(format!(
            "选项 {first} 不接受额外参数: {}",
            rest.join(" ")
        ))),
        "validate" => parse_validate(rest),
        "impact" => parse_impact(rest),
        "release-check" => parse_release_check(rest),
        other => Err(invalid(format!(
            "未知子命令: {other}（仅支持 validate、impact、release-check）"
        ))),
    }
}

fn parse_validate(args: &[String]) -> Result<CliAction, String> {
    let mut p = ArgParser::new(args);
    let mut opts = ValidateOptions {
        root: default_root(),
        contracts_dir: None,
        ownership_file: None,
        lock_file: None,
        edge_roster: None,
        evidence_file: None,
        require_evidence: false,
        scan_cargo: false,
        now_utc: None,
        checks: Vec::new(),
    };
    let mut fmt = OutputFormat::Human;

    while let Some((flag, val)) = p.next_flag()? {
        match flag {
            "-h" | "--help" => {
                p.flag(flag, val)?;
                return Ok(CliAction::Help);
            }
            "--root" => opts.root = p.path(flag, val)?,
            "--contracts-dir" => opts.contracts_dir = Some(p.path(flag, val)?),
            "--ownership-file" => opts.ownership_file = Some(p.path(flag, val)?),
            "--lock-file" => opts.lock_file = Some(p.path(flag, val)?),
            "--edge-roster" => opts.edge_roster = Some(p.path(flag, val)?),
            "--evidence-file" => opts.evidence_file = Some(p.path(flag, val)?),
            "--require-evidence" => {
                p.flag(flag, val)?;
                opts.require_evidence = true;
            }
            "--scan-cargo" => {
                p.flag(flag, val)?;
                opts.scan_cargo = true;
            }
            "--checks" => {
                opts.checks = parse_checks_csv(&p.value(flag, val, ValueKind::NonEmpty)?)?;
            }
            "--now" => opts.now_utc = Some(p.value(flag, val, ValueKind::NonEmpty)?),
            "--json" => {
                p.flag(flag, val)?;
                fmt = OutputFormat::Json;
            }
            unknown => {
                return Err(invalid(format!(
                    "子命令 validate 不支持未知选项: {unknown}"
                )));
            }
        }
    }
    Ok(CliAction::Validate(opts, fmt))
}

fn parse_impact(args: &[String]) -> Result<CliAction, String> {
    let mut p = ArgParser::new(args);
    let mut opts = ImpactOptions {
        root: default_root(),
        base_ref: None,
        head_ref: None,
        explicit_files: None,
    };
    let mut fmt = OutputFormat::Human;

    while let Some((flag, val)) = p.next_flag()? {
        match flag {
            "-h" | "--help" => {
                p.flag(flag, val)?;
                return Ok(CliAction::Help);
            }
            "--root" => opts.root = p.path(flag, val)?,
            "--base" => opts.base_ref = Some(p.value(flag, val, ValueKind::GitRef)?),
            "--head" => opts.head_ref = Some(p.value(flag, val, ValueKind::GitRef)?),
            "--files" => {
                let raw = p.value(flag, val, ValueKind::CsvFiles)?;
                opts.explicit_files = Some(parse_files_csv(&raw)?);
            }
            "--json" => {
                p.flag(flag, val)?;
                fmt = OutputFormat::Json;
            }
            unknown => return Err(invalid(format!("子命令 impact 不支持未知选项: {unknown}"))),
        }
    }
    Ok(CliAction::Impact(opts, fmt))
}

fn parse_release_check(args: &[String]) -> Result<CliAction, String> {
    let mut p = ArgParser::new(args);
    let mut opts = ReleaseCheckOptions {
        root: default_root(),
        contracts_dir: None,
        advisory: false,
    };
    let mut fmt = OutputFormat::Human;

    while let Some((flag, val)) = p.next_flag()? {
        match flag {
            "-h" | "--help" => {
                p.flag(flag, val)?;
                return Ok(CliAction::Help);
            }
            "--root" => opts.root = p.path(flag, val)?,
            "--contracts-dir" => opts.contracts_dir = Some(p.path(flag, val)?),
            "--advisory" => {
                p.flag(flag, val)?;
                opts.advisory = true;
            }
            "--json" => {
                p.flag(flag, val)?;
                fmt = OutputFormat::Json;
            }
            unknown => {
                return Err(invalid(format!(
                    "子命令 release-check 不支持未知选项: {unknown}"
                )));
            }
        }
    }
    Ok(CliAction::ReleaseCheck(opts, fmt))
}

fn validate_value(flag: &str, raw: &str, kind: ValueKind) -> Result<(), String> {
    match kind {
        ValueKind::NonEmpty => {
            if raw.trim().is_empty() || raw.starts_with('-') {
                return Err(invalid(format!("选项 {flag} 缺少有效参数值: {raw}")));
            }
        }
        ValueKind::GitRef => {
            if raw.trim().is_empty() {
                return Err(invalid(format!("选项 {flag} 缺少有效的 Git 引用值")));
            }
            if raw.starts_with('-') {
                return Err(invalid(format!(
                    "选项 {flag} 参数非法，禁止以 '-' 开头以防参数注入: {raw}"
                )));
            }
            if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
                return Err(invalid(format!(
                    "选项 {flag} 包含非法空白或控制字符: {raw}"
                )));
            }
            if raw.contains("..") || raw.contains("@{") {
                return Err(invalid(format!(
                    "选项 {flag} 包含非法引用范围或语法片段: {raw}"
                )));
            }
        }
        ValueKind::CsvFiles => {
            if raw.trim().is_empty() || raw.starts_with("--") || matches!(raw, "-h" | "-V") {
                return Err(invalid(format!("选项 {flag} 缺少有效参数值: {raw}")));
            }
        }
    }
    Ok(())
}

fn parse_checks_csv(raw: &str) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    for seg in raw.split(',') {
        let name = seg.trim();
        if name.is_empty() {
            return Err(invalid(format!("选项 --checks 包含空检查项: {raw}")));
        }
        if !ALL_VALIDATE_CHECKS.contains(&name) {
            return Err(invalid(format!(
                "未知校验项: {name}（可选: {}）",
                ALL_VALIDATE_CHECKS.join(",")
            )));
        }
        if seen.insert(name.to_string()) {
            items.push(name.to_string());
        }
    }
    Ok(items)
}

fn parse_files_csv(raw: &str) -> Result<Vec<String>, String> {
    if raw.trim().is_empty() {
        return Err(invalid("选项 --files 不允许为空字符串"));
    }
    let mut files = Vec::new();
    for seg in raw.split(',') {
        let path = seg.trim();
        if path.is_empty() {
            return Err(invalid(format!("选项 --files 包含空路径段: {raw}")));
        }
        files.push(path.to_string());
    }
    Ok(files)
}

fn default_root() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn render_report(report: &ValidationReport, format: OutputFormat) {
    match format {
        OutputFormat::Json => write_stdout(&to_json_pretty(&report.to_json())),
        OutputFormat::Human => {
            write_stdout(&format!(
                "guds-validator {}: {} (findings={})",
                report.command,
                report.status,
                report.findings.len()
            ));
            for f in &report.findings {
                write_stdout(&format!(
                    "  [{}] {} {}: {}",
                    f.code, f.file, f.path, f.message
                ));
            }
            write_stdout(&format!("摘要: {}", to_json_string(&report.summary)));
        }
    }
}

fn build_tool_error_json(command: Option<&str>, err_msg: &str) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert(
        String::from("schema_version"),
        JsonValue::Int(i64::from(SCHEMA_VERSION)),
    );
    map.insert(
        String::from("checker_version"),
        JsonValue::str(CHECKER_VERSION),
    );
    map.insert(
        String::from("command"),
        command.map_or(JsonValue::Null, JsonValue::str),
    );
    map.insert(String::from("status"), JsonValue::str("ERROR"));
    map.insert(String::from("error"), JsonValue::str(err_msg));
    map.insert(String::from("findings"), JsonValue::Array(Vec::new()));
    map.insert(String::from("summary"), JsonValue::obj(BTreeMap::new()));
    JsonValue::obj(map)
}

fn render_tool_error(command: Option<&str>, err_msg: &str, format: OutputFormat) {
    match format {
        OutputFormat::Json => {
            write_stdout(&to_json_pretty(&build_tool_error_json(command, err_msg)));
        }
        OutputFormat::Human => write_stderr(&format!("工具错误: {err_msg}")),
    }
}

fn write_stdout(text: &str) {
    let mut stdout = io::stdout().lock();
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.write_all(b"\n");
}

fn write_stderr(text: &str) {
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(text.as_bytes());
    let _ = stderr.write_all(b"\n");
}

fn usage_text() -> String {
    format!(
        "{CHECKER_VERSION} - GUDS v1.0.0 独立离线 Rust 治理校验 CLI\n\n\
用法:\n\
  guds-validator validate [--root <dir>] [--contracts-dir <path>] [--ownership-file <path>]\n\
                          [--lock-file <path>] [--edge-roster <path>] [--evidence-file <path>]\n\
                          [--require-evidence] [--scan-cargo] [--checks <csv>] [--now <ISO>] [--json]\n\
  guds-validator impact [--root <dir>] [--base <ref>] [--head <ref>] [--files <csv>] [--json]\n\
  guds-validator release-check [--root <dir>] [--contracts-dir <path>] [--advisory] [--json]\n\
  guds-validator --help | -h | --version | -V\n\n\
退出码: 0 通过 | 1 内容发现（FAIL / NOT_READY） | 2 工具或参数错误（ERROR）"
    )
}

#[cfg(test)]
mod tests {
    use super::{
        build_tool_error_json, detect_command, parse_cli, CliAction, JsonValue, OutputFormat,
        CHECKER_VERSION,
    };

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parse_cli_accepts_valid_subcommands_and_help_after_options() -> Result<(), String> {
        let help_after = parse_cli(&s(&["validate", "--root", ".", "--help"]))?;
        if !matches!(help_after, CliAction::Help) {
            return Err(String::from("validate --root . --help 应返回 Help"));
        }

        let ver = parse_cli(&s(&["--version"]))?;
        if !matches!(ver, CliAction::Version) {
            return Err(String::from("--version 应返回 Version"));
        }

        let val = parse_cli(&s(&[
            "validate",
            "--root=.",
            "--checks=registry,ownership",
            "--scan-cargo",
            "--json",
        ]))?;
        match val {
            CliAction::Validate(opts, fmt) => {
                if opts.checks != ["registry", "ownership"] || !opts.scan_cargo {
                    return Err(format!("validate 解析结果异常: {opts:?}"));
                }
                if fmt != OutputFormat::Json {
                    return Err(String::from("应解析为 JSON 输出格式"));
                }
            }
            other => return Err(format!("期望 Validate 动作，实际={other:?}")),
        }
        Ok(())
    }

    #[test]
    fn parse_cli_rejects_duplicates_empty_values_and_injections() -> Result<(), String> {
        let invalid_cases: [&[&str]; 14] = [
            &[],
            &["unknown-cmd"],
            &["validate", "--unknown-flag"],
            &["validate", "--root", ".", "--root", "."],
            &["validate", "--json", "--json"],
            &["validate", "--root", ""],
            &["validate", "--root", "   "],
            &["validate", "--checks", ""],
            &["validate", "--checks", "registry,,ownership"],
            &["impact", "--files", ""],
            &["impact", "--files", "a,,b"],
            &["impact", "--base", "-rf"],
            &["impact", "--base", "HEAD..main"],
            &["impact", "--head", "main @{0}"],
        ];
        for case in invalid_cases {
            if parse_cli(&s(case)).is_ok() {
                return Err(format!("非法参数组合未被拒绝: {case:?}"));
            }
        }
        Ok(())
    }

    #[test]
    fn build_tool_error_json_matches_js_envelope_contract() -> Result<(), String> {
        let doc = build_tool_error_json(Some("validate"), "命令行参数非法：测试错误");
        if doc.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
            return Err(String::from("schema_version 必须为 1"));
        }
        if doc.get("checker_version").and_then(JsonValue::as_str) != Some(CHECKER_VERSION) {
            return Err(String::from("checker_version 不匹配"));
        }
        if doc.get("command").and_then(JsonValue::as_str) != Some("validate") {
            return Err(String::from("command 字段不匹配"));
        }
        if doc.get("status").and_then(JsonValue::as_str) != Some("ERROR") {
            return Err(String::from("ToolError status 必须为 ERROR"));
        }
        if doc.get("error").and_then(JsonValue::as_str) != Some("命令行参数非法：测试错误")
        {
            return Err(String::from("error 字段不匹配"));
        }
        let Some(findings) = doc.get("findings").and_then(JsonValue::as_array) else {
            return Err(String::from("ToolError 必须包含 findings 数组"));
        };
        if !findings.is_empty() {
            return Err(String::from("ToolError findings 必须为空数组"));
        }
        let null_doc = build_tool_error_json(None, "缺少子命令");
        if null_doc.get("command") != Some(&JsonValue::Null) {
            return Err(format!(
                "缺少子命令时 ToolError command 必须为 null，实际={:?}",
                null_doc.get("command")
            ));
        }
        if detect_command(&s(&["--json"])).is_some() || detect_command(&[]).is_some() {
            return Err(String::from("缺少子命令时 detect_command 应返回 None"));
        }
        if detect_command(&s(&["validate", "--json"])) != Some("validate") {
            return Err(String::from("存在子命令时 detect_command 应返回子命令名"));
        }
        Ok(())
    }
}
