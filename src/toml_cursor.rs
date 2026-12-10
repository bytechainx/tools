// [INPUT]: 接收 TOML UTF-8 源码切片，依赖 `std::collections::BTreeMap` 与 `crate::error::ToolError`。
// [OUTPUT]: 导出 `MAX_NESTING_DEPTH`、`TVal`（含迭代 `Drop` 与内联表封口标记）、`Cursor`、`toml_parse_err` 与 `err_key`，提供返回 `Result<_, ToolError>` 的纯迭代 TOML 词法、值解析与内联表不可变性校验方法。
// [POS]: `guds-validator` 的 TOML 词法游标与值容器底层，被 `crate::cargo_toml`（词法/值解析）与 `crate::toml_schema`（错误构造）单向消费，零反向依赖。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! Cargo.toml 词法游标与字符串转义解码子模块。

use std::collections::BTreeMap;

use crate::error::ToolError;

/// TOML 数组与内联表允许的最大嵌套深度（超限即 fail-closed 返回解析错误）。
pub(crate) const MAX_NESTING_DEPTH: usize = 64;

pub(crate) enum TVal {
    Str(String),
    Arr(Vec<TVal>),
    Tbl {
        map: BTreeMap<String, TVal>,
        inline_sealed: bool,
    },
    Other,
}

impl Drop for TVal {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        let drain = |val: &mut TVal, work: &mut Vec<TVal>| match val {
            Self::Arr(items) => work.append(items),
            Self::Tbl { map, .. } => work.extend(std::mem::take(map).into_values()),
            Self::Str(_) | Self::Other => {}
        };
        drain(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain(&mut node, &mut stack);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StrKind {
    Single,
    Multi,
}

enum Frame {
    Array(Vec<TVal>),
    Inline {
        map: BTreeMap<String, TVal>,
        keys: Vec<String>,
        seen_comma: bool,
    },
}

pub(crate) struct Cursor<'a> {
    pub(crate) src: &'a str,
    pub(crate) b: &'a [u8],
    pub(crate) p: usize,
}

pub(crate) fn toml_parse_err(detail: impl Into<String>) -> ToolError {
    ToolError::Parse {
        path: String::from("Cargo.toml"),
        detail: detail.into(),
    }
}

pub(crate) fn err_key(msg: &str, keys: &[String]) -> ToolError {
    toml_parse_err(format!("{msg}：{}", keys.join(".")))
}

impl<'a> Cursor<'a> {
    pub(crate) fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }

    pub(crate) fn starts(&self, pat: &str) -> bool {
        self.src.get(self.p..).is_some_and(|s| s.starts_with(pat))
    }

    pub(crate) fn eat(&mut self, exp: u8) -> bool {
        let hit = self.peek() == Some(exp);
        if hit {
            self.p += 1;
        }
        hit
    }

    pub(crate) fn skip_hws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.p += 1;
        }
    }

    pub(crate) fn skip_line(&mut self) {
        while let Some(ch) = self.peek() {
            self.p += 1;
            if ch == b'\n' {
                break;
            }
        }
    }

    pub(crate) fn skip_ws(&mut self) {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.p += 1;
            }
            if self.peek() == Some(b'#') {
                self.skip_line();
            } else {
                break;
            }
        }
    }

    fn slice(&self, start: usize, end: usize) -> Result<&'a str, ToolError> {
        self.src
            .get(start..end)
            .ok_or_else(|| toml_parse_err("Cargo.toml UTF-8 字符边界非法"))
    }

    pub(crate) fn expect_line_end(&mut self) -> Result<(), ToolError> {
        self.skip_hws();
        match self.peek() {
            None => Ok(()),
            Some(b'#') => {
                self.skip_line();
                Ok(())
            }
            Some(b'\n') => {
                self.p += 1;
                Ok(())
            }
            Some(b'\r') => {
                self.p += 1;
                if self.eat(b'\n') {
                    Ok(())
                } else {
                    Err(toml_parse_err("Cargo.toml 行尾包含孤立回车符 '\\r'"))
                }
            }
            Some(_) => Err(toml_parse_err("Cargo.toml 语句行尾存在非法多余字符")),
        }
    }

    pub(crate) fn read_keys(&mut self) -> Result<Vec<String>, ToolError> {
        let mut out = Vec::new();
        loop {
            self.skip_hws();
            let seg = match self.peek() {
                Some(b'"' | b'\'') => {
                    if self.starts("\"\"\"") || self.starts("'''") {
                        return Err(toml_parse_err("Cargo.toml 键名不允许使用多行字符串"));
                    }
                    Some(self.read_str()?)
                }
                Some(_) => {
                    let start = self.p;
                    while matches!(
                        self.peek(),
                        Some(b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')
                    ) {
                        self.p += 1;
                    }
                    (self.p > start)
                        .then(|| self.slice(start, self.p).map(ToString::to_string))
                        .transpose()?
                }
                None => None,
            };
            let Some(key) = seg else {
                if !out.is_empty() {
                    return Err(toml_parse_err("Cargo.toml 键路径 '.' 后缺少合法键名"));
                }
                break;
            };
            if out.len() >= MAX_NESTING_DEPTH {
                return Err(toml_parse_err(format!(
                    "Cargo.toml 键路径段数超过上限 {MAX_NESTING_DEPTH}"
                )));
            }
            out.push(key);
            self.skip_hws();
            if !self.eat(b'.') {
                break;
            }
        }
        Ok(out)
    }

    /// 纯迭代解析 TOML 属性值（支持嵌套数组与内联表），深度超过 64 立即 fail-closed。
    pub(crate) fn read_val(&mut self) -> Result<TVal, ToolError> {
        let mut stack: Vec<Frame> = Vec::new();
        let mut ready: Option<TVal> = None;
        loop {
            if let Some(val) = ready.take() {
                if stack.is_empty() {
                    return Ok(val);
                }
                ready = self.commit_val(&mut stack, val)?;
                continue;
            }
            if let Some(closed) = self.prepare_slot(&mut stack)? {
                ready = Some(closed);
                continue;
            }
            ready = self.read_atom_or_open(&mut stack)?;
        }
    }

    fn skip_container_ws(&mut self, is_array: bool) {
        if is_array {
            self.skip_ws();
        } else {
            self.skip_hws();
        }
    }

    fn prepare_slot(&mut self, stack: &mut Vec<Frame>) -> Result<Option<TVal>, ToolError> {
        let Some(is_array) = stack.last().map(|f| matches!(f, Frame::Array(_))) else {
            self.skip_hws();
            return Ok(None);
        };
        self.skip_container_ws(is_array);
        if self.p >= self.b.len() {
            return Err(toml_parse_err("Cargo.toml 数组或内联表未闭合"));
        }
        if is_array {
            return self.eat(b']').then(|| pop_frame(stack)).transpose();
        }
        if self.eat(b'}') {
            if matches!(
                stack.last(),
                Some(Frame::Inline {
                    seen_comma: true,
                    ..
                })
            ) {
                return Err(toml_parse_err("内联表不允许尾随逗号"));
            }
            return Ok(Some(pop_frame(stack)?));
        }
        let entry_keys = self.read_keys()?;
        self.skip_hws();
        if entry_keys.is_empty() || !self.eat(b'=') {
            return Err(toml_parse_err(
                "Cargo.toml 内联表键值对语法无效，缺少键名或 '='",
            ));
        }
        let parent_depth = stack_depth(&stack[..stack.len().saturating_sub(1)]);
        if parent_depth.saturating_add(entry_keys.len()) > MAX_NESTING_DEPTH {
            return Err(toml_parse_err(format!(
                "Cargo.toml 内联表点号键累计嵌套深度超过上限 {MAX_NESTING_DEPTH}"
            )));
        }
        self.skip_hws();
        if let Some(Frame::Inline {
            keys, seen_comma, ..
        }) = stack.last_mut()
        {
            *keys = entry_keys;
            *seen_comma = false;
        }
        Ok(None)
    }

    fn push_frame(
        &mut self,
        stack: &mut Vec<Frame>,
        frame: Frame,
    ) -> Result<Option<TVal>, ToolError> {
        if stack_depth(stack) >= MAX_NESTING_DEPTH {
            return Err(toml_parse_err(format!(
                "Cargo.toml 嵌套深度超过上限 {MAX_NESTING_DEPTH}"
            )));
        }
        self.p += 1;
        stack.push(frame);
        Ok(None)
    }

    fn read_atom_or_open(&mut self, stack: &mut Vec<Frame>) -> Result<Option<TVal>, ToolError> {
        match self.peek() {
            Some(b'[') => self.push_frame(stack, Frame::Array(Vec::new())),
            Some(b'{') => self.push_frame(
                stack,
                Frame::Inline {
                    map: BTreeMap::new(),
                    keys: Vec::new(),
                    seen_comma: false,
                },
            ),
            Some(b'"' | b'\'') => Ok(Some(TVal::Str(self.read_str()?))),
            _ => {
                let start = self.p;
                while self
                    .peek()
                    .is_some_and(|ch| !b"\n\r#,}]\"'[{=".contains(&ch))
                {
                    self.p += 1;
                }
                if self.slice(start, self.p)?.trim().is_empty() {
                    return Err(toml_parse_err("Cargo.toml 缺少合法的属性值"));
                }
                Ok(Some(TVal::Other))
            }
        }
    }

    fn commit_val(&mut self, stack: &mut Vec<Frame>, val: TVal) -> Result<Option<TVal>, ToolError> {
        let Some(frame) = stack.last_mut() else {
            return Ok(Some(val));
        };
        let (is_array, close_ch, err_msg) = match frame {
            Frame::Array(items) => {
                items.push(val);
                (true, b']', "Cargo.toml 数组元素后缺少 ',' 或未闭合 ']'")
            }
            Frame::Inline { map, keys, .. } => {
                let entry_keys = std::mem::take(keys);
                insert_dotted(map, &entry_keys, val)?;
                (false, b'}', "Cargo.toml 内联表条目后缺少 ',' 或未闭合 '}'")
            }
        };
        self.skip_container_ws(is_array);
        if self.eat(b',') {
            if let Some(Frame::Inline { seen_comma, .. }) = stack.last_mut() {
                *seen_comma = true;
            }
            Ok(None)
        } else if self.eat(close_ch) {
            Ok(Some(pop_frame(stack)?))
        } else {
            Err(toml_parse_err(err_msg))
        }
    }

    fn skip_first_newline(&mut self) {
        if self.starts("\r\n") {
            self.p += 2;
        } else {
            let _ = self.eat(b'\n');
        }
    }

    fn finish_multi_quote(&mut self, q: u8, err: &str) -> Result<Option<usize>, ToolError> {
        let mut run = 1;
        while self.b.get(self.p.saturating_add(run)) == Some(&q) {
            run += 1;
        }
        if run < 3 {
            self.p += run;
            return Ok(None);
        }
        if run <= 5 {
            return Ok(Some(run - 3));
        }
        Err(toml_parse_err(err))
    }

    pub(crate) fn read_str(&mut self) -> Result<String, ToolError> {
        if self.starts("\"\"\"") {
            self.p += 3;
            return self.read_basic(StrKind::Multi);
        }
        if self.starts("'''") {
            self.p += 3;
            return self.read_literal(StrKind::Multi);
        }
        if self.eat(b'"') {
            return self.read_basic(StrKind::Single);
        }
        if self.eat(b'\'') {
            return self.read_literal(StrKind::Single);
        }
        Err(toml_parse_err("Cargo.toml 期望字符串起始引号"))
    }

    fn read_literal(&mut self, kind: StrKind) -> Result<String, ToolError> {
        if kind == StrKind::Multi {
            self.skip_first_newline();
        }
        let start = self.p;
        while let Some(ch) = self.peek() {
            if kind == StrKind::Multi && ch == b'\'' {
                let err = "Cargo.toml 多行字面量字符串结尾连续引号超过 5 个";
                if let Some(extra) = self.finish_multi_quote(b'\'', err)? {
                    let out = self.slice(start, self.p + extra)?.to_string();
                    self.p += extra + 3;
                    return Ok(out);
                }
                continue;
            }
            if kind == StrKind::Single && ch == b'\'' {
                let out = self.slice(start, self.p)?.to_string();
                self.p += 1;
                return Ok(out);
            }
            if kind == StrKind::Single && matches!(ch, b'\n' | b'\r') {
                return Err(toml_parse_err("Cargo.toml 单行字面量字符串未闭合"));
            }
            self.p += 1;
        }
        Err(toml_parse_err(if kind == StrKind::Multi {
            "Cargo.toml 多行字面量字符串未闭合，缺少结束 '''"
        } else {
            "Cargo.toml 单行字面量字符串未闭合，缺少结束 '\''"
        }))
    }

    fn read_basic(&mut self, kind: StrKind) -> Result<String, ToolError> {
        if kind == StrKind::Multi {
            self.skip_first_newline();
        }
        let (mut out, mut chunk) = (String::new(), self.p);
        while let Some(ch) = self.peek() {
            if kind == StrKind::Multi && ch == b'"' {
                let err = "Cargo.toml 多行基本字符串结尾连续引号超过 5 个";
                if let Some(extra) = self.finish_multi_quote(b'"', err)? {
                    out.push_str(self.slice(chunk, self.p + extra)?);
                    self.p += extra + 3;
                    return Ok(out);
                }
                continue;
            }
            match ch {
                b'"' if kind == StrKind::Single => {
                    out.push_str(self.slice(chunk, self.p)?);
                    self.p += 1;
                    return Ok(out);
                }
                b'\n' | b'\r' if kind == StrKind::Single => {
                    return Err(toml_parse_err("Cargo.toml 单行基本字符串未闭合"));
                }
                b'\\' => {
                    out.push_str(self.slice(chunk, self.p)?);
                    self.p += 1;
                    self.decode_esc(&mut out, kind)?;
                    chunk = self.p;
                }
                _ => self.p += 1,
            }
        }
        Err(toml_parse_err(if kind == StrKind::Multi {
            "Cargo.toml 多行基本字符串未闭合，缺少结束 \"\"\""
        } else {
            "Cargo.toml 单行基本字符串未闭合，缺少结束 '\"'"
        }))
    }

    fn decode_esc(&mut self, out: &mut String, kind: StrKind) -> Result<(), ToolError> {
        let Some(esc) = self.peek() else {
            return Err(toml_parse_err(
                "Cargo.toml 字符串末尾存在未完成的转义符 '\\'",
            ));
        };
        if kind == StrKind::Multi && matches!(esc, b' ' | b'\t' | b'\r' | b'\n') {
            self.skip_hws();
            if !(self.eat(b'\n') || (self.eat(b'\r') && self.eat(b'\n'))) {
                return Err(toml_parse_err(
                    "Cargo.toml 多行字符串续行反斜杠后必须紧跟换行",
                ));
            }
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.p += 1;
            }
            return Ok(());
        }
        if let Some(ch) = match esc {
            b'b' => Some('\u{0008}'),
            b't' => Some('\t'),
            b'n' => Some('\n'),
            b'f' => Some('\u{000C}'),
            b'r' => Some('\r'),
            b'"' => Some('"'),
            b'\\' => Some('\\'),
            _ => None,
        } {
            self.p += 1;
            out.push(ch);
            return Ok(());
        }
        if matches!(esc, b'u' | b'U') {
            self.p += 1;
            let end = self.p.saturating_add(if esc == b'u' { 4 } else { 8 });
            let hex = self.src.get(self.p..end).ok_or_else(|| {
                toml_parse_err(format!(
                    "Cargo.toml Unicode 转义 \\{} 位数不足",
                    char::from(esc)
                ))
            })?;
            let ch = hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
                .then(|| u32::from_str_radix(hex, 16).ok().and_then(char::from_u32))
                .flatten()
                .ok_or_else(|| {
                    toml_parse_err(format!(
                        "Cargo.toml 非法 Unicode 转义 \\{}{hex}",
                        char::from(esc)
                    ))
                })?;
            out.push(ch);
            self.p = end;
            return Ok(());
        }
        let bad = self
            .src
            .get(self.p..)
            .and_then(|s| s.chars().next())
            .map_or_else(|| format!("0x{esc:02X}"), |ch| ch.to_string());
        Err(toml_parse_err(format!(
            "Cargo.toml 字符串包含非法转义序列：\\{bad}"
        )))
    }
}

fn pop_frame(stack: &mut Vec<Frame>) -> Result<TVal, ToolError> {
    match stack.pop() {
        Some(Frame::Array(items)) => Ok(TVal::Arr(items)),
        Some(Frame::Inline { map, .. }) => Ok(TVal::Tbl {
            map,
            inline_sealed: true,
        }),
        None => Err(toml_parse_err("Cargo.toml 容器解析栈状态异常")),
    }
}

fn stack_depth(stack: &[Frame]) -> usize {
    stack
        .iter()
        .map(|f| match f {
            Frame::Array(_) => 1,
            Frame::Inline { keys, .. } => keys.len().max(1),
        })
        .sum()
}

fn insert_dotted(
    mut map: &mut BTreeMap<String, TVal>,
    keys: &[String],
    val: TVal,
) -> Result<(), ToolError> {
    let Some((last, prefix)) = keys.split_last() else {
        return Ok(());
    };
    for seg in prefix {
        let entry = map.entry(seg.clone()).or_insert_with(|| TVal::Tbl {
            map: BTreeMap::new(),
            inline_sealed: false,
        });
        let TVal::Tbl {
            map: next,
            inline_sealed,
        } = entry
        else {
            return Err(err_key("Cargo.toml 存在重复键或标量与子表冲突", keys));
        };
        if *inline_sealed {
            return Err(err_key("Cargo.toml 禁止向已闭合内联表追加子键", keys));
        }
        map = next;
    }
    if map.contains_key(last) {
        return Err(err_key("Cargo.toml 存在重复键", keys));
    }
    map.insert(last.clone(), val);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{insert_dotted, TVal};
    use crate::error::ToolError;

    #[test]
    fn insert_dotted_rejects_duplicate_conflict_and_sealed_inline() -> Result<(), String> {
        let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let err = |e: ToolError| e.to_string();
        let mut tbl = BTreeMap::new();
        let put =
            |m: &mut BTreeMap<String, TVal>, ks: &[&str], v: TVal| insert_dotted(m, &sv(ks), v);
        put(&mut tbl, &["foo", "path"], TVal::Str("../a".into())).map_err(err)?;
        put(&mut tbl, &["foo", "version"], TVal::Str("0.1".into())).map_err(err)?;
        let sealed = TVal::Tbl {
            map: BTreeMap::from([(String::from("b"), TVal::Str("1".into()))]),
            inline_sealed: true,
        };
        put(&mut tbl, &["sealed"], sealed).map_err(err)?;
        for bad in [
            put(&mut tbl, &["foo", "path"], TVal::Str("../b".into())),
            put(&mut tbl, &["foo"], TVal::Str("1".into())),
            put(&mut tbl, &["foo", "path", "x"], TVal::Str("1".into())),
            put(&mut tbl, &["sealed", "c"], TVal::Str("2".into())),
        ] {
            if !matches!(bad, Err(ToolError::Parse { .. })) {
                return Err(String::from("insert_dotted 须拒绝重复、冲突与封口扩展"));
            }
        }
        Ok(())
    }
}
