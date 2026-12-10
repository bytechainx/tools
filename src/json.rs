// [INPUT]: 仅依赖标准库 std::collections::BTreeMap 与 std::fmt::Write
// [OUTPUT]: 提供 JsonValue、严格解析函数 parse_json、紧凑/格式化序列化函数 to_json_string / to_json_pretty 及类型访问辅助方法
// [POS]: guds-validator 的纯 std JSON 数据底座，保障离线确定性解析、拒绝重复键与防深度递归爆栈
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! 零依赖 RFC 8259 严格 JSON 解析器与确定性序列化器。

use std::collections::BTreeMap;
use std::fmt::Write;

/// 允许的最大嵌套层级（数组或对象），防止深层嵌套导致调用栈溢出。
const MAX_DEPTH: usize = 128;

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

/// 按 RFC 8259 严格解析 JSON 文本。
///
/// 支持 UTF-8、标准转义与 UTF-16 代理对（`\uXXXX`）、整数/浮点/科学计数法；
/// 拒绝重复对象键（前置拦截避免解析重复键子树）、尾随垃圾字符、未转义控制字符、前导零及超过 128 层的嵌套结构。
/// 超过 `i64` 范围的整数字面量在有限范围内以 `JsonValue::Float` 存储，超出有限浮点范围则报错。
///
/// # Errors
///
/// 当输入不符合 RFC 8259、存在重复键、数值溢出或超过最大嵌套深度时返回简体中文错误说明。
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("JSON 值后存在尾随非法字符"));
    }
    Ok(value)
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

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat_digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    /// 构造带行号、Unicode 标量列号与字节偏移的中文诊断消息。
    fn err(&self, detail: impl std::fmt::Display) -> String {
        let (line, col) = match self.src.get(..self.pos) {
            Some(prefix) => prefix.chars().fold((1usize, 1usize), |(l, c), ch| {
                if ch == '\n' {
                    (l + 1, 1)
                } else {
                    (l, c + 1)
                }
            }),
            None => self.bytes.get(..self.pos).unwrap_or(&[]).iter().fold(
                (1usize, 1usize),
                |(l, c), &b| {
                    if b == b'\n' {
                        (l + 1, 1)
                    } else {
                        (l, c + 1)
                    }
                },
            ),
        };
        format!("第 {line} 行第 {col} 列（字节偏移 {}）：{detail}", self.pos)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(self.err(format!("遇到非法起始字节 0x{b:02X}"))),
            None => Err(self.err("意外到达输入末尾，期望 JSON 值")),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, String> {
        let end = self.pos.saturating_add(expected.len());
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(value)
        } else {
            let text = std::str::from_utf8(expected).unwrap_or("literal");
            Err(self.err(format!("非法字面量，期望 {text}")))
        }
    }

    fn enter_container(&mut self, depth: usize) -> Result<usize, String> {
        let next = depth + 1;
        if next > MAX_DEPTH {
            return Err(self.err(format!("JSON 嵌套深度超过上限 {MAX_DEPTH}")));
        }
        self.pos += 1;
        self.skip_ws();
        Ok(next)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        let next_depth = self.enter_container(depth)?;
        if self.consume_byte(b']') {
            return Ok(JsonValue::Array(Vec::new()));
        }
        let mut items = Vec::new();
        loop {
            items.push(self.parse_value(next_depth)?);
            self.skip_ws();
            if self.consume_byte(b',') {
                continue;
            }
            if self.consume_byte(b']') {
                return Ok(JsonValue::Array(items));
            }
            return Err(self.err(if self.peek().is_some() {
                "数组元素后期望 ',' 或 ']'"
            } else {
                "数组未闭合，意外到达输入末尾"
            }));
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        let next_depth = self.enter_container(depth)?;
        if self.consume_byte(b'}') {
            return Ok(JsonValue::Object(BTreeMap::new()));
        }
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("对象键必须为字符串"));
            }
            let key_pos = self.pos;
            let key = self.parse_string()?;
            self.skip_ws();
            if !self.consume_byte(b':') {
                return Err(self.err("对象键后期望 ':'"));
            }
            // 在解析值子树之前先行拒绝重复键，避免大子树无谓解析。
            if map.contains_key(&key) {
                self.pos = key_pos;
                return Err(self.err(format!("对象存在重复键 \"{key}\"")));
            }
            let val = self.parse_value(next_depth)?;
            map.insert(key, val);
            self.skip_ws();
            if self.consume_byte(b',') {
                continue;
            }
            if self.consume_byte(b'}') {
                return Ok(JsonValue::Object(map));
            }
            return Err(self.err(if self.peek().is_some() {
                "对象成员后期望 ',' 或 '}'"
            } else {
                "对象未闭合，意外到达输入末尾"
            }));
        }
    }

    fn consume_byte(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    out.push_str(self.slice_str(chunk_start, self.pos)?);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(self.slice_str(chunk_start, self.pos)?);
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                    chunk_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(self.err(format!("字符串包含未转义控制字符 0x{b:02X}")));
                }
                _ => self.pos += 1,
            }
        }
        Err(self.err("字符串未闭合，意外到达输入末尾"))
    }

    fn slice_str(&self, start: usize, end: usize) -> Result<&'a str, String> {
        self.src
            .get(start..end)
            .ok_or_else(|| self.err("UTF-8 字符串切片边界非法"))
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), String> {
        let Some(esc) = self.peek() else {
            return Err(self.err("字符串转义未完成，意外到达输入末尾"));
        };
        self.pos += 1;
        let ch = match esc {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{0008}',
            b'f' => '\u{000C}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.parse_hex4()?;
                self.decode_unicode_escape(first)?
            }
            other => return Err(self.err(format!("不支持的转义字符 0x{other:02X}"))),
        };
        out.push(ch);
        Ok(())
    }

    fn decode_unicode_escape(&mut self, first: u16) -> Result<char, String> {
        match first {
            0xD800..=0xDBFF => {
                let end = self.pos.saturating_add(2);
                if self.bytes.get(self.pos..end) != Some(b"\\u") {
                    return Err(self.err("UTF-16 高代理项后缺少低代理项 \\uXXXX"));
                }
                self.pos = end;
                let second = self.parse_hex4()?;
                if !(0xDC00..=0xDFFF).contains(&second) {
                    return Err(self.err("UTF-16 高代理项后不是合法低代理项"));
                }
                let cp =
                    0x10000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(second) - 0xDC00);
                char::from_u32(cp).ok_or_else(|| self.err("UTF-16 代理对解码失败"))
            }
            0xDC00..=0xDFFF => Err(self.err("出现孤立的 UTF-16 低代理项")),
            scalar => {
                char::from_u32(u32::from(scalar)).ok_or_else(|| self.err("非法的 Unicode 标量值"))
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self.pos.saturating_add(4);
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err(self.err("\\u 转义长度不足 4 位十六进制数字"));
        };
        let mut value: u16 = 0;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.err("\\u 转义包含非十六进制字符")),
            };
            value = (value << 4) | digit;
        }
        self.pos = end;
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        let _ = self.consume_byte(b'-');
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("数字不允许包含前导零"));
                }
            }
            Some(b'1'..=b'9') => {
                self.eat_digits();
            }
            _ => return Err(self.err("数字缺少有效整数部分")),
        }

        let mut is_float = false;
        if self.consume_byte(b'.') {
            is_float = true;
            if self.eat_digits() == 0 {
                return Err(self.err("小数点后缺少数字"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            let _ = self.consume_byte(b'+') || self.consume_byte(b'-');
            if self.eat_digits() == 0 {
                return Err(self.err("科学计数指数部分缺少数字"));
            }
        }

        let slice = self.slice_str(start, self.pos)?;
        if !is_float {
            if let Ok(int_val) = slice.parse::<i64>() {
                return Ok(JsonValue::Int(int_val));
            }
        }
        let float_val = slice
            .parse::<f64>()
            .map_err(|_| self.err(format!("数字解析失败：{slice}")))?;
        if !float_val.is_finite() {
            return Err(self.err(format!("数字超出有限浮点数范围：{slice}")));
        }
        Ok(JsonValue::Float(float_val))
    }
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

#[cfg(test)]
mod tests {
    use super::{parse_json, to_json_pretty, to_json_string, JsonValue};

    #[test]
    fn parse_primitives_escapes_and_surrogates() {
        let src = r#"{"n":null,"t":true,"f":false,"i":-42,"fl":3.5e-2,"s":"你好\n\t\"\\\/\b\f\u0001\u0041\uD83D\uDE00","a":[1,2.0,{"k":"v"}]}"#;
        let parsed = parse_json(src);
        assert!(parsed.is_ok(), "合法 JSON 应解析成功：{parsed:?}");
        if let Ok(val) = parsed {
            assert_eq!(val.get("n"), Some(&JsonValue::Null));
            assert_eq!(val.get("t").and_then(JsonValue::as_bool), Some(true));
            assert_eq!(val.get("f").and_then(JsonValue::as_bool), Some(false));
            assert_eq!(val.get("i").and_then(JsonValue::as_i64), Some(-42));
            assert_eq!(val.get("fl"), Some(&JsonValue::Float(0.035)));
            assert_eq!(
                val.get("s").and_then(JsonValue::as_str),
                Some("你好\n\t\"\\/\u{0008}\u{000C}\u{0001}A😀")
            );
            let compact = to_json_string(&val);
            assert!(compact.contains("\\u0001"));
            assert_eq!(parse_json(&compact), Ok(val.clone()));
            assert_eq!(parse_json(&to_json_pretty(&val)), Ok(val));
        }
    }

    #[test]
    fn reject_duplicate_keys_trailing_garbage_and_bad_syntax() {
        assert!(parse_json(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json(r#"{"a":1,"a":invalid_value}"#).is_err());
        assert!(parse_json(r#"{"a":1} extra"#).is_err());
        assert!(parse_json("[1,2,]").is_err(), "尾随逗号须被拒绝");
        assert!(parse_json(r#"{"a":01}"#).is_err());
        assert!(parse_json(r#"{"a":"\uD83D"}"#).is_err());
        assert!(parse_json(r#"{"a":"\uDE00"}"#).is_err());
        assert!(parse_json("{\"a\":\"x\ny\"}").is_err());
        assert!(parse_json("1e400").is_err());

        let cn_err = parse_json("{\"中文\": @}");
        assert!(cn_err.is_err());
        if let Err(msg) = cn_err {
            assert!(msg.contains("第 1 行第 8 列"), "中文列号统计异常：{msg}");
        }
    }

    #[test]
    fn enforce_max_nesting_depth_128() {
        let ok_128 = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(parse_json(&ok_128).is_ok());
        let err_129 = format!("{}{}", "[".repeat(129), "]".repeat(129));
        assert!(parse_json(&err_129).is_err());
    }
}
