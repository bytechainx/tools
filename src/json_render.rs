// [INPUT]: 仅依赖标准库 `std::collections::BTreeMap` 与 `std::fmt::Write`。
// [OUTPUT]: 提供 `JsonValue` 通用值树及其访问器方法，以及紧凑/缩进确定性序列化函数 `to_json_string` 与 `to_json_pretty`。
// [POS]: `guds-validator` 的 JSON 值模型与确定性渲染底层，零内部 crate 依赖，由 `crate::json` 单向依赖并对外重导出。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! 零依赖 JSON 值树模型与确定性紧凑/缩进序列化渲染子模块。

use std::collections::BTreeMap;
use std::fmt::Write;

/// JSON 通用值树，对象采用 `BTreeMap` 保证键顺序确定。
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum JsonValue {
    /// JSON `null` 值。
    Null,
    /// JSON 布尔值。
    Bool(bool),
    /// 64 位有符号整数。
    Int(i64),
    /// 64 位有限浮点数（超出 `i64` 范围的整数亦以有限 `f64` 存储）。
    Float(f64),
    /// UTF-8 字符串。
    Str(String),
    /// 有序 JSON 数组。
    Array(Vec<JsonValue>),
    /// 键按字典序排列的 JSON 对象。
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// 便捷构造字符串值。
    pub fn str(value: impl Into<String>) -> Self {
        Self::Str(value.into())
    }

    /// 便捷构造对象值。
    pub fn obj(map: BTreeMap<String, JsonValue>) -> Self {
        Self::Object(map)
    }

    /// 若当前值为字符串，返回其 `&str` 借用。
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// 若当前值为布尔值，返回其 `bool`。
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// 若当前值为 `i64` 整数，返回其值（超出 `i64` 范围降级为 `Float` 的数值返回 `None`）。
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// 若当前值为数组，返回其切片借用。
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// 若当前值为对象，返回其 `BTreeMap` 借用。
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// 若当前值为对象且包含指定键，返回对应值的引用。
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }
}

/// 将 `JsonValue` 序列化为紧凑的单行 JSON 字符串。
pub fn to_json_string(val: &JsonValue) -> String {
    let mut out = String::new();
    write_json(val, &mut out, None);
    out
}

/// 将 `JsonValue` 序列化为 2 空格缩进的可读 JSON 字符串。
pub fn to_json_pretty(val: &JsonValue) -> String {
    let mut out = String::new();
    write_json(val, &mut out, Some(0));
    out
}

fn write_json(val: &JsonValue, out: &mut String, indent: Option<usize>) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Int(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::Float(f) if !f.is_finite() => out.push_str("null"),
        JsonValue::Float(f) => {
            let s = f.to_string();
            out.push_str(&s);
            if !s.contains(['.', 'e', 'E']) {
                out.push_str(".0");
            }
        }
        JsonValue::Str(s) => write_escaped_str(s, out),
        JsonValue::Array(items) => {
            write_seq(out, '[', ']', indent, items.iter(), |buf, item, next| {
                write_json(item, buf, next);
            });
        }
        JsonValue::Object(map) => {
            write_seq(out, '{', '}', indent, map.iter(), |buf, (k, v), next| {
                write_escaped_str(k, buf);
                buf.push_str(if next.is_some() { ": " } else { ":" });
                write_json(v, buf, next);
            });
        }
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_nl_indent(out: &mut String, level: usize) {
    out.push('\n');
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_seq<T, I, F>(
    out: &mut String,
    open: char,
    close: char,
    indent: Option<usize>,
    iter: I,
    mut render: F,
) where
    I: ExactSizeIterator<Item = T>,
    F: FnMut(&mut String, T, Option<usize>),
{
    out.push(open);
    if iter.len() == 0 {
        out.push(close);
        return;
    }
    let next = indent.map(|lvl| lvl + 1);
    for (idx, item) in iter.enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if let Some(lvl) = next {
            push_nl_indent(out, lvl);
        }
        render(out, item, next);
    }
    if let Some(lvl) = indent {
        push_nl_indent(out, lvl);
    }
    out.push(close);
}
