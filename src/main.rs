//! [INPUT]: 依赖 guds_validator 暴露的 ValidateOptions、ImpactOptions、ReleaseCheckOptions、run_validate、run_impact、run_release_check、ToolError、ValidationReport、JsonValue、to_json_pretty、to_json_string、SCHEMA_VERSION、CHECKER_VERSION 与 std 进程及标准流
//! [OUTPUT]: 提供 guds-validator 独立离线 CLI 二进制入口，支持 validate、impact、release-check 子命令与 0/1/2 退出码契约
//! [POS]: guds-validator 仓的唯一二进制组合根，负责命令行参数解析、防重复与防注入校验、JSON 与人类可读输出渲染及退出码映射
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use guds_validator::error::{ToolError, ValidationReport};
use guds_validator::json::{to_json_pretty, to_json_string, JsonValue};
use guds_validator::{
    run_impact, run_release_check, run_validate, ImpactOptions, ReleaseCheckOptions,
    ValidateOptions, CHECKER_VERSION, SCHEMA_VERSION,
};

/// 允许通过 `--checks` 指定的合法校验项白名单。
const ALLOWED_CHECKS: [&str; 5] = [
    "registry",
    "ownership",
    "dependencies",
    "contracts",
    "evidence",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    /// 普通非空参数值（路径、时间戳、检查项 CSV），禁止以 `-` 开头以免误吞下一选项。
    NonEmpty,
    /// Git 引用参数（`--base` / `--head`），禁止以 `-` 开头或含空白/控制字符以防参数注入。
    GitRef,
    /// 变更文件 CSV（`--files`），允许空串表示空变更集，但禁止误吞选项开关。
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

/// 有状态命令行选项解析器，统一保证去重、缺值拦截与安全校验。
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

    fn next_flag(&mut self) -> Result<Option<(&'a str, Option<&'a str>)>, ToolError> {
        let Some(arg) = self.args.get(self.idx) else {
            return Ok(None);
        };
        self.idx += 1;
        if !arg.starts_with('-') {
            return Err(invalid(format!("不支持多余的位置参数: {arg}")));
        }
        Ok(Some(match arg.split_once('=') {
            Some((name, val)) => (name, Some(val)),
            None => (arg.as_str(), None),
        }))
    }

    fn mark_seen(&mut self, flag: &str) -> Result<(), ToolError> {
        if !self.seen.insert(flag.to_string()) {
            return Err(invalid(format!("选项 {flag} 不允许重复指定")));
        }
        Ok(())
    }

    fn flag(&mut self, flag: &str, inline_val: Option<&str>) -> Result<(), ToolError> {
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
    ) -> Result<String, ToolError> {
        self.mark_seen(flag)?;
        let raw = match inline_val {
            Some(val) => val,
            None => {
                let Some(next) = self.args.get(self.idx) else {
                    return Err(invalid(format!("选项 {flag} 缺少参数值")));
                };
                self.idx += 1;
                next.as_str()
            }
        };
        validate_value(flag, raw, kind)?;
        Ok(raw.to_string())
    }

    fn path(&mut self, flag: &str, val: Option<&str>) -> Result<PathBuf, ToolError> {
        self.value(flag, val, ValueKind::NonEmpty)
            .map(PathBuf::from)
    }
}

fn invalid(msg: impl Into<String>) -> ToolError {
    ToolError::InvalidArg(msg.into())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let format_hint = if args.iter().any(|arg| arg == "--json") {
        OutputFormat::Json
    } else {
        OutputFormat::Human
    };
    match execute(&args) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(1) => ExitCode::from(1),
        Ok(_) => ExitCode::from(2),
        Err(err) => {
            render_tool_error(&err, format_hint);
            ExitCode::from(2)
        }
    }
}

fn execute(args: &[String]) -> Result<i32, ToolError> {
    match parse_cli(args)? {
        CliAction::Help => {
            write_stdout(&usage_text());
            Ok(0)
        }
        CliAction::Version => {
            write_stdout(CHECKER_VERSION);
            Ok(0)
        }
        CliAction::Validate(opts, fmt) => Ok(finish_report(&run_validate(&opts)?, fmt)),
        CliAction::Impact(opts, fmt) => Ok(finish_report(&run_impact(&opts)?, fmt)),
        CliAction::ReleaseCheck(opts, fmt) => Ok(finish_report(&run_release_check(&opts)?, fmt)),
    }
}

fn finish_report(report: &ValidationReport, format: OutputFormat) -> i32 {
    render_report(report, format);
    report.exit_code()
}

fn parse_cli(args: &[String]) -> Result<CliAction, ToolError> {
    let Some(first) = args.first() else {
        return Err(invalid(
            "缺少子命令，请使用 validate、impact 或 release-check（可用 --help 查看用法）",
        ));
    };
    let rest = &args[1..];
    let is_help = rest.len() == 1 && matches!(rest[0].as_str(), "-h" | "--help");
    match first.as_str() {
        "-h" | "--help" if rest.is_empty() => Ok(CliAction::Help),
        "-V" | "--version" if rest.is_empty() => Ok(CliAction::Version),
        "-h" | "--help" | "-V" | "--version" => Err(invalid(format!(
            "选项 {first} 不接受额外参数: {}",
            rest.join(" ")
        ))),
        "validate" | "impact" | "release-check" if is_help => Ok(CliAction::Help),
        "validate" => parse_validate(rest),
        "impact" => parse_impact(rest),
        "release-check" => parse_release_check(rest),
        other => Err(invalid(format!(
            "未知子命令: {other}（仅支持 validate、impact、release-check）"
        ))),
    }
}

fn parse_validate(args: &[String]) -> Result<CliAction, ToolError> {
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
                opts.checks = parse_checks_csv(&p.value(flag, val, ValueKind::NonEmpty)?)?
            }
            "--now" => opts.now_utc = Some(p.value(flag, val, ValueKind::NonEmpty)?),
            "--json" => {
                p.flag(flag, val)?;
                fmt = OutputFormat::Json;
            }
            unknown => {
                return Err(invalid(format!(
                    "子命令 validate 不支持未知选项: {unknown}"
                )))
            }
        }
    }
    Ok(CliAction::Validate(opts, fmt))
}

fn parse_impact(args: &[String]) -> Result<CliAction, ToolError> {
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

fn parse_release_check(args: &[String]) -> Result<CliAction, ToolError> {
    let mut p = ArgParser::new(args);
    let mut opts = ReleaseCheckOptions {
        root: default_root(),
        contracts_dir: None,
        advisory: false,
    };
    let mut fmt = OutputFormat::Human;

    while let Some((flag, val)) = p.next_flag()? {
        match flag {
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

fn validate_value(flag: &str, raw: &str, kind: ValueKind) -> Result<(), ToolError> {
    match kind {
        ValueKind::NonEmpty if raw.is_empty() || raw.starts_with('-') => {
            Err(invalid(format!("选项 {flag} 缺少有效参数值: {raw}")))
        }
        ValueKind::GitRef if raw.is_empty() => {
            Err(invalid(format!("选项 {flag} 缺少有效的 Git 引用值")))
        }
        ValueKind::GitRef if raw.starts_with('-') => Err(invalid(format!(
            "选项 {flag} 参数非法，禁止以 '-' 开头以防参数注入: {raw}"
        ))),
        ValueKind::GitRef
            if raw
                .chars()
                .any(|ch| ch.is_ascii_whitespace() || ch.is_control()) =>
        {
            Err(invalid(format!(
                "选项 {flag} 包含非法空白或控制字符: {raw}"
            )))
        }
        ValueKind::CsvFiles if raw.starts_with("--") || matches!(raw, "-h" | "-V") => {
            Err(invalid(format!("选项 {flag} 缺少有效参数值: {raw}")))
        }
        _ => Ok(()),
    }
}

fn parse_checks_csv(raw: &str) -> Result<Vec<String>, ToolError> {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    for seg in raw.split(',') {
        let name = seg.trim();
        if name.is_empty() {
            return Err(invalid(format!("选项 --checks 包含空检查项: {raw}")));
        }
        if !ALLOWED_CHECKS.contains(&name) {
            return Err(invalid(format!(
                "未知校验项: {name}（可选: {}）",
                ALLOWED_CHECKS.join(",")
            )));
        }
        if seen.insert(name.to_string()) {
            items.push(name.to_string());
        }
    }
    Ok(items)
}

fn parse_files_csv(raw: &str) -> Result<Vec<String>, ToolError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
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

fn render_tool_error(err: &ToolError, format: OutputFormat) {
    match format {
        OutputFormat::Json => {
            let mut map = BTreeMap::new();
            map.insert(
                String::from("schema_version"),
                JsonValue::Int(i64::from(SCHEMA_VERSION)),
            );
            map.insert(
                String::from("checker_version"),
                JsonValue::str(CHECKER_VERSION),
            );
            map.insert(String::from("status"), JsonValue::str("TOOL_ERROR"));
            map.insert(String::from("error"), JsonValue::str(err.to_string()));
            write_stdout(&to_json_pretty(&JsonValue::obj(map)));
        }
        OutputFormat::Human => {
            let _ = writeln!(io::stderr().lock(), "工具错误: {err}");
        }
    }
}

fn write_stdout(text: &str) {
    let _ = writeln!(io::stdout().lock(), "{text}");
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
退出码: 0 通过 | 1 内容发现（FAIL / NOT_READY） | 2 工具或参数错误（ToolError）"
    )
}
