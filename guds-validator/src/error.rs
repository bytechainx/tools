// [INPUT]: 依赖标准库 std::collections::BTreeMap、std::error::Error、std::fmt、crate::json::JsonValue 与 crate::{CHECKER_VERSION, SCHEMA_VERSION}
// [OUTPUT]: 提供 #[non_exhaustive] ToolError（含 code 与同构 JSON 错误信封）、Finding、ValidationReport 及其确定性 JSON 序列化与退出码映射
// [POS]: guds-validator 核心底座的统一错误与报告契约层，供全部校验模块与 CLI 入口共用
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! 错误类型、治理发现项与校验报告模型。

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::json::JsonValue;

/// 工具执行期错误（对应 CLI 退出码 `2`）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ToolError {
    /// 命令行参数或调用选项非法。
    InvalidArg(String),
    /// 文件系统读取失败或路径安全校验失败（如拒绝符号链接、路径越界或文件超限）。
    Io {
        /// 目标文件路径。
        path: String,
        /// 具体失败原因。
        detail: String,
    },
    /// JSON 或契约文档语法解析失败。
    Parse {
        /// 目标文件路径。
        path: String,
        /// 具体解析错误。
        detail: String,
    },
    /// Git 子进程调用或引用解析失败。
    Git(String),
}

impl ToolError {
    /// 返回工具级错误的稳定机器可读错误码。
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArg(_) => "INVALID_ARG",
            Self::Io { .. } => "IO_ERROR",
            Self::Parse { .. } => "PARSE_ERROR",
            Self::Git(_) => "GIT_ERROR",
        }
    }

    /// 按显式版本与子命令信息构造与 JS 校验器完全同构的 `ToolError` JSON 错误信封。
    ///
    /// 信封固定包含：`schema_version`、`checker_version`、`command`、`status`（`"ERROR"`）、
    /// `error`、`summary`（`{}`）、`findings`（`[]`）。
    pub fn to_json_envelope(
        &self,
        schema_version: u32,
        checker_version: &str,
        command: Option<&str>,
    ) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            String::from("schema_version"),
            JsonValue::Int(i64::from(schema_version)),
        );
        map.insert(
            String::from("checker_version"),
            JsonValue::Str(checker_version.to_string()),
        );
        map.insert(
            String::from("command"),
            command.map_or(JsonValue::Null, |cmd| JsonValue::Str(cmd.to_string())),
        );
        map.insert(
            String::from("status"),
            JsonValue::Str(String::from("ERROR")),
        );
        map.insert(String::from("error"), JsonValue::Str(self.to_string()));
        map.insert(String::from("summary"), JsonValue::Object(BTreeMap::new()));
        map.insert(String::from("findings"), JsonValue::Array(Vec::new()));
        JsonValue::Object(map)
    }

    /// 使用默认 `SCHEMA_VERSION` 与 `CHECKER_VERSION` 构造与 JS 同构的 `ToolError` JSON 信封。
    pub fn to_json(&self, command: Option<&str>) -> JsonValue {
        self.to_json_envelope(crate::SCHEMA_VERSION, crate::CHECKER_VERSION, command)
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArg(msg) => write!(f, "命令行参数非法：{msg}"),
            Self::Io { path, detail } => write!(f, "文件读取失败（{path}）：{detail}"),
            Self::Parse { path, detail } => write!(f, "文件解析失败（{path}）：{detail}"),
            Self::Git(msg) => write!(f, "Git 执行失败：{msg}"),
        }
    }
}

// EXCEPTION(R-ERR-004): ToolError 需实现 Clone + PartialEq + Eq 以保持跨模块确定性契约与测试断言兼容，底层 I/O 与解析错误均在中文 detail 字段中保留完整路径与失败原因上下文。
impl Error for ToolError {}

/// 单条治理校验发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// 稳定规则错误码（如 `GUDS.OWNERSHIP.DUPLICATE`）。
    pub code: String,
    /// 触发问题的相对或规范文件路径。
    pub file: String,
    /// 文档内定位路径（如 JSONPath `$.[0]` 或 TOML 节名）。
    pub path: String,
    /// 面向人类的简体中文诊断说明。
    pub message: String,
}

impl Finding {
    /// 构造一条治理校验发现项。
    pub fn new(
        code: impl Into<String>,
        file: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            file: file.into(),
            path: path.into(),
            message: message.into(),
        }
    }

    /// 将发现项转换为确定性 `JsonValue` 对象。
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(String::from("code"), JsonValue::Str(self.code.clone()));
        map.insert(String::from("file"), JsonValue::Str(self.file.clone()));
        map.insert(String::from("path"), JsonValue::Str(self.path.clone()));
        map.insert(
            String::from("message"),
            JsonValue::Str(self.message.clone()),
        );
        JsonValue::Object(map)
    }
}

/// 治理校验或影响分析的统一结构化报告。
#[derive(Debug, Clone, PartialEq)]
pub struct ValidationReport {
    /// 报告 schema 版本号。
    pub schema_version: u32,
    /// 校验器标识与版本号。
    pub checker_version: String,
    /// 本次执行的子命令名称（如 `validate`、`impact`、`release-check`）。
    pub command: String,
    /// 报告状态（`"PASS"` / `"READY"` 表示通过，`"FAIL"` / `"NOT_READY"` 映射为 `1`，`"ERROR"` 映射为 `2`）。
    pub status: String,
    /// 按确定性顺序排列的发现项列表。
    pub findings: Vec<Finding>,
    /// 子命令专属摘要对象。
    pub summary: JsonValue,
}

impl ValidationReport {
    /// 根据报告状态与只读观测模式计算标准 CLI 退出码：
    /// - `"PASS"` 或 `"READY"` 返回 `0`；
    /// - `release-check` 在 `summary.advisory == true` 时返回 `0`；
    /// - `"ERROR"` 返回 `2`；
    /// - 其余治理发现状态（`"FAIL"` / `"NOT_READY"` 等）返回 `1`。
    pub fn exit_code(&self) -> i32 {
        if self.status == "PASS" || self.status == "READY" {
            return 0;
        }
        if self.status == "ERROR" {
            return 2;
        }
        if self.command == "release-check"
            && self.summary.get("advisory").and_then(JsonValue::as_bool) == Some(true)
        {
            return 0;
        }
        1
    }

    /// 将完整报告转换为与 JS 校验器同构的确定性 `JsonValue` 对象。
    ///
    /// 固定包含：`schema_version`、`checker_version`、`command`、`status`、`summary`、`findings`；
    /// 当 `command == "impact"` 时额外在顶层展开与 JS 同构的 `changed_files`、`affected_checks`、
    /// `affected_subrepos`、`unknown_files`、`fallback_full`、`fallback_reasons`、`base_ref`、`head_ref`、
    /// `matched_rules`、`affected_gates` 与 `all_checks`；当 `command == "release-check"` 时在顶层展开
    /// `readiness` 与 `advisory`，同时完整保留 `summary` 兼容。
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            String::from("schema_version"),
            JsonValue::Int(i64::from(self.schema_version)),
        );
        map.insert(
            String::from("checker_version"),
            JsonValue::Str(self.checker_version.clone()),
        );
        map.insert(
            String::from("command"),
            JsonValue::Str(self.command.clone()),
        );
        map.insert(String::from("status"), JsonValue::Str(self.status.clone()));
        if self.command == "impact" {
            if let Some(summary_map) = self.summary.as_object() {
                for key in [
                    "base_ref",
                    "head_ref",
                    "changed_files",
                    "matched_rules",
                    "affected_checks",
                    "affected_subrepos",
                    "affected_gates",
                    "fallback_full",
                    "fallback_reasons",
                    "unknown_files",
                ] {
                    if let Some(val) = summary_map.get(key) {
                        map.insert(key.to_string(), val.clone());
                    }
                }
            }
            map.entry(String::from("fallback_reasons"))
                .or_insert_with(|| JsonValue::Array(Vec::new()));
            map.insert(
                String::from("all_checks"),
                JsonValue::Array(
                    crate::ALL_VALIDATE_CHECKS
                        .iter()
                        .map(|&name| JsonValue::Str(name.to_string()))
                        .collect(),
                ),
            );
        } else if self.command == "release-check" {
            let readiness = self
                .summary
                .get("readiness")
                .cloned()
                .unwrap_or_else(|| JsonValue::Str(self.status.clone()));
            let advisory = self
                .summary
                .get("advisory")
                .cloned()
                .unwrap_or(JsonValue::Bool(false));
            map.insert(String::from("readiness"), readiness);
            map.insert(String::from("advisory"), advisory);
        }
        map.insert(String::from("summary"), self.summary.clone());
        map.insert(
            String::from("findings"),
            JsonValue::Array(self.findings.iter().map(Finding::to_json).collect()),
        );
        JsonValue::Object(map)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Finding, ToolError, ValidationReport};
    use crate::json::JsonValue;

    #[test]
    fn tool_error_display_code_and_json_envelope() {
        let arg_err = ToolError::InvalidArg(String::from("缺少 --root 参数"));
        assert_eq!(arg_err.to_string(), "命令行参数非法：缺少 --root 参数");
        assert_eq!(arg_err.code(), "INVALID_ARG");

        let io_err = ToolError::Io {
            path: String::from("crates.lock.json"),
            detail: String::from("文件不存在"),
        };
        assert_eq!(
            io_err.to_string(),
            "文件读取失败（crates.lock.json）：文件不存在"
        );
        assert_eq!(io_err.code(), "IO_ERROR");

        let parse_err = ToolError::Parse {
            path: String::from("a.json"),
            detail: String::from("重复键"),
        };
        assert_eq!(parse_err.to_string(), "文件解析失败（a.json）：重复键");
        assert_eq!(parse_err.code(), "PARSE_ERROR");

        let git_err = ToolError::Git(String::from("无法解析基准引用"));
        assert_eq!(git_err.to_string(), "Git 执行失败：无法解析基准引用");
        assert_eq!(git_err.code(), "GIT_ERROR");

        let env = arg_err.to_json(Some("validate"));
        assert_eq!(
            env.get("schema_version").and_then(JsonValue::as_i64),
            Some(1)
        );
        assert_eq!(
            env.get("checker_version").and_then(JsonValue::as_str),
            Some(crate::CHECKER_VERSION)
        );
        assert_eq!(
            env.get("command").and_then(JsonValue::as_str),
            Some("validate")
        );
        assert_eq!(env.get("status").and_then(JsonValue::as_str), Some("ERROR"));
        assert_eq!(
            env.get("error").and_then(JsonValue::as_str),
            Some("命令行参数非法：缺少 --root 参数")
        );
        assert_eq!(
            env.get("summary")
                .and_then(JsonValue::as_object)
                .map(BTreeMap::len),
            Some(0)
        );
        assert_eq!(
            env.get("findings")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(0)
        );

        let null_cmd_env = git_err.to_json(None);
        assert_eq!(null_cmd_env.get("command"), Some(&JsonValue::Null));
    }

    #[test]
    fn finding_new_and_to_json() {
        let f = Finding::new(
            "GUDS.OWNERSHIP.DUPLICATE",
            "registries/type-ownership.json",
            "$[1]",
            "类型 Decimal 存在重复所有者",
        );
        let json = f.to_json();
        assert_eq!(
            json.get("code").and_then(JsonValue::as_str),
            Some("GUDS.OWNERSHIP.DUPLICATE")
        );
        assert_eq!(
            json.get("file").and_then(JsonValue::as_str),
            Some("registries/type-ownership.json")
        );
        assert_eq!(json.get("path").and_then(JsonValue::as_str), Some("$[1]"));
        assert_eq!(
            json.get("message").and_then(JsonValue::as_str),
            Some("类型 Decimal 存在重复所有者")
        );
    }

    #[test]
    fn validation_report_exit_code_and_to_json() {
        let mut summary = BTreeMap::new();
        summary.insert(String::from("total_findings"), JsonValue::Int(0));

        let pass_report = ValidationReport {
            schema_version: 1,
            checker_version: String::from(crate::CHECKER_VERSION),
            command: String::from("validate"),
            status: String::from("PASS"),
            findings: Vec::new(),
            summary: JsonValue::obj(summary),
        };
        assert_eq!(pass_report.exit_code(), 0);

        let json = pass_report.to_json();
        assert_eq!(
            json.get("schema_version").and_then(JsonValue::as_i64),
            Some(1)
        );
        assert_eq!(
            json.get("checker_version").and_then(JsonValue::as_str),
            Some(crate::CHECKER_VERSION)
        );
        assert_eq!(
            json.get("command").and_then(JsonValue::as_str),
            Some("validate")
        );
        assert_eq!(json.get("status").and_then(JsonValue::as_str), Some("PASS"));
        assert!(json.get("summary").is_some());
        assert_eq!(
            json.get("findings")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(0)
        );

        let fail_report = ValidationReport {
            status: String::from("FAIL"),
            findings: vec![Finding::new("C1", "f", "$", "异常")],
            ..pass_report.clone()
        };
        assert_eq!(fail_report.exit_code(), 1);

        let ready_report = ValidationReport {
            command: String::from("release-check"),
            status: String::from("READY"),
            ..pass_report.clone()
        };
        assert_eq!(ready_report.exit_code(), 0);

        let mut adv_summary = BTreeMap::new();
        adv_summary.insert(String::from("readiness"), JsonValue::str("NOT_READY"));
        adv_summary.insert(String::from("advisory"), JsonValue::Bool(true));
        let advisory_report = ValidationReport {
            command: String::from("release-check"),
            status: String::from("NOT_READY"),
            summary: JsonValue::obj(adv_summary),
            ..pass_report.clone()
        };
        assert_eq!(advisory_report.exit_code(), 0);
        let adv_json = advisory_report.to_json();
        assert_eq!(
            adv_json.get("readiness").and_then(JsonValue::as_str),
            Some("NOT_READY"),
            "release-check 顶层必须展开 readiness"
        );
        assert_eq!(
            adv_json.get("advisory").and_then(JsonValue::as_bool),
            Some(true),
            "release-check 顶层必须展开 advisory"
        );

        let err_report = ValidationReport {
            status: String::from("ERROR"),
            ..pass_report
        };
        assert_eq!(err_report.exit_code(), 2);

        let mut impact_summary = BTreeMap::new();
        impact_summary.insert(
            String::from("changed_files"),
            JsonValue::Array(vec![JsonValue::str("type/kernel/src/lib.rs")]),
        );
        impact_summary.insert(
            String::from("affected_checks"),
            JsonValue::Array(vec![JsonValue::str("ownership")]),
        );
        impact_summary.insert(
            String::from("affected_subrepos"),
            JsonValue::Array(vec![JsonValue::str("kernel")]),
        );
        impact_summary.insert(String::from("unknown_files"), JsonValue::Array(Vec::new()));
        impact_summary.insert(String::from("fallback_full"), JsonValue::Bool(false));
        let impact_report = ValidationReport {
            schema_version: 1,
            checker_version: String::from(crate::CHECKER_VERSION),
            command: String::from("impact"),
            status: String::from("PASS"),
            findings: Vec::new(),
            summary: JsonValue::obj(impact_summary),
        };
        let impact_json = impact_report.to_json();
        assert_eq!(
            impact_json
                .get("fallback_full")
                .and_then(JsonValue::as_bool),
            Some(false)
        );
        assert!(impact_json.get("changed_files").is_some());
        assert!(impact_json.get("affected_checks").is_some());
        assert!(impact_json.get("affected_subrepos").is_some());
        assert!(
            impact_json.get("fallback_reasons").is_some(),
            "impact 顶层必须展开 fallback_reasons"
        );
        assert!(impact_json.get("unknown_files").is_some());
        assert!(impact_json.get("all_checks").is_some());
        assert!(impact_json
            .get("summary")
            .and_then(|s| s.get("fallback_full"))
            .is_some());
    }
}
