// [INPUT]: 依赖标准库 std::collections::BTreeMap、std::error::Error、std::fmt 与 crate::json::JsonValue
// [OUTPUT]: 提供 ToolError、Finding、ValidationReport 及其确定性 JSON 序列化与退出码映射
// [POS]: guds-validator 核心底座的统一错误与报告契约层，供全部校验模块与 CLI 入口共用
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! 错误类型、治理发现项与校验报告模型。

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::json::JsonValue;

/// 工具执行期错误（对应 CLI 退出码 `2`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolError {
    /// 命令行参数或调用选项非法。
    InvalidArg(String),
    /// 文件系统读取失败或路径安全校验失败（如拒绝符号链接）。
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
        map.insert("code".to_string(), JsonValue::Str(self.code.clone()));
        map.insert("file".to_string(), JsonValue::Str(self.file.clone()));
        map.insert("path".to_string(), JsonValue::Str(self.path.clone()));
        map.insert("message".to_string(), JsonValue::Str(self.message.clone()));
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
    /// 报告状态（`"PASS"` 表示通过，其余状态如 `"FAIL"` / `"NOT_READY"` 映射为非零退出码）。
    pub status: String,
    /// 按确定性顺序排列的发现项列表。
    pub findings: Vec<Finding>,
    /// 子命令专属摘要对象。
    pub summary: JsonValue,
}

impl ValidationReport {
    /// 根据报告状态计算标准 CLI 退出码：`"PASS"` 返回 `0`，其余状态返回 `1`。
    pub fn exit_code(&self) -> i32 {
        if self.status == "PASS" {
            0
        } else {
            1
        }
    }

    /// 将完整报告转换为确定性 `JsonValue` 对象。
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_string(),
            JsonValue::Int(i64::from(self.schema_version)),
        );
        map.insert(
            "checker_version".to_string(),
            JsonValue::Str(self.checker_version.clone()),
        );
        map.insert("command".to_string(), JsonValue::Str(self.command.clone()));
        map.insert("status".to_string(), JsonValue::Str(self.status.clone()));
        map.insert(
            "findings".to_string(),
            JsonValue::Array(self.findings.iter().map(Finding::to_json).collect()),
        );
        map.insert("summary".to_string(), self.summary.clone());
        JsonValue::Object(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_error_display_is_chinese() {
        let arg_err = ToolError::InvalidArg("缺少 --root 参数".to_string());
        assert_eq!(arg_err.to_string(), "命令行参数非法：缺少 --root 参数");

        let io_err = ToolError::Io {
            path: "crates.lock.json".to_string(),
            detail: "文件不存在".to_string(),
        };
        assert_eq!(
            io_err.to_string(),
            "文件读取失败（crates.lock.json）：文件不存在"
        );

        let parse_err = ToolError::Parse {
            path: "a.json".to_string(),
            detail: "重复键".to_string(),
        };
        assert_eq!(parse_err.to_string(), "文件解析失败（a.json）：重复键");

        let git_err = ToolError::Git("无法解析基准引用".to_string());
        assert_eq!(git_err.to_string(), "Git 执行失败：无法解析基准引用");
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
        summary.insert("total_findings".to_string(), JsonValue::Int(0));

        let pass_report = ValidationReport {
            schema_version: 1,
            checker_version: "guds-validator-rs/0.1.0".to_string(),
            command: "validate".to_string(),
            status: "PASS".to_string(),
            findings: Vec::new(),
            summary: JsonValue::obj(summary),
        };
        assert_eq!(pass_report.exit_code(), 0);

        let json = pass_report.to_json();
        assert_eq!(
            json.get("schema_version").and_then(JsonValue::as_i64),
            Some(1)
        );
        assert_eq!(json.get("status").and_then(JsonValue::as_str), Some("PASS"));
        assert_eq!(
            json.get("findings")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(0)
        );

        let fail_report = ValidationReport {
            status: "FAIL".to_string(),
            findings: vec![Finding::new("C1", "f", "$", "异常")],
            ..pass_report
        };
        assert_eq!(fail_report.exit_code(), 1);
    }
}
