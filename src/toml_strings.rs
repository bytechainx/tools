// [INPUT]: 接收 TOML UTF-8 源码切片与字节游标偏移，依赖 `crate::error::ToolError`。
// [OUTPUT]: 导出 `pub(crate) fn read_toml_str`，提供单行/多行基本字符串与字面量字符串解析、连续引号收敛、续行裁剪与 Unicode 转义解码能力。
// [POS]: `guds-validator` 的 TOML 字符串词法解码底层，仅单向依赖 `crate::error`，供 `crate::toml_cursor` 消费，零反向依赖。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! TOML 单行与多行字符串词法读取及转义序列解码子模块。

use crate::error::ToolError;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StrKind {
    Single,
    Multi,
}

struct StrScanner<'a> {
    src: &'a str,
    b: &'a [u8],
    p: usize,
}

fn parse_err(detail: impl Into<String>) -> ToolError {
    ToolError::Parse {
        path: String::from("Cargo.toml"),
        detail: detail.into(),
    }
}

/// 从给定字节偏移 `pos` 起解码单行/多行 TOML 基本字符串或字面量字符串，并同步推进 `pos`。
pub(crate) fn read_toml_str(src: &str, pos: &mut usize) -> Result<String, ToolError> {
    let mut scanner = StrScanner {
        src,
        b: src.as_bytes(),
        p: *pos,
    };
    let result = scanner.read_str();
    *pos = scanner.p;
    result
}

impl<'a> StrScanner<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }

    fn starts(&self, pat: &str) -> bool {
        self.src.get(self.p..).is_some_and(|s| s.starts_with(pat))
    }

    fn eat(&mut self, exp: u8) -> bool {
        let hit = self.peek() == Some(exp);
        if hit {
            self.p += 1;
        }
        hit
    }

    fn skip_hws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.p += 1;
        }
    }

    fn slice(&self, start: usize, end: usize) -> Result<&'a str, ToolError> {
        self.src
            .get(start..end)
            .ok_or_else(|| parse_err("Cargo.toml UTF-8 字符边界非法"))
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
        Err(parse_err(err))
    }

    fn read_str(&mut self) -> Result<String, ToolError> {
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
        Err(parse_err("Cargo.toml 期望字符串起始引号"))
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
                return Err(parse_err("Cargo.toml 单行字面量字符串未闭合"));
            }
            self.p += 1;
        }
        Err(parse_err(if kind == StrKind::Multi {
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
                    return Err(parse_err("Cargo.toml 单行基本字符串未闭合"));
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
        Err(parse_err(if kind == StrKind::Multi {
            "Cargo.toml 多行基本字符串未闭合，缺少结束 \"\"\""
        } else {
            "Cargo.toml 单行基本字符串未闭合，缺少结束 '\"'"
        }))
    }

    fn decode_esc(&mut self, out: &mut String, kind: StrKind) -> Result<(), ToolError> {
        let Some(esc) = self.peek() else {
            return Err(parse_err("Cargo.toml 字符串末尾存在未完成的转义符 '\\'"));
        };
        if kind == StrKind::Multi && matches!(esc, b' ' | b'\t' | b'\r' | b'\n') {
            self.skip_hws();
            if !(self.eat(b'\n') || (self.eat(b'\r') && self.eat(b'\n'))) {
                return Err(parse_err("Cargo.toml 多行字符串续行反斜杠后必须紧跟换行"));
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
                parse_err(format!(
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
                    parse_err(format!(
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
        Err(parse_err(format!(
            "Cargo.toml 字符串包含非法转义序列：\\{bad}"
        )))
    }
}
