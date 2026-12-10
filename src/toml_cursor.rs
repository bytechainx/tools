//! Cargo.toml 词法游标与字符串转义解码子模块。
//!
//! [INPUT]: 接收 TOML UTF-8 源码切片。
//! [OUTPUT]: 导出 `Cursor` 及 `TVal` 解析所需的词法扫描方法。
//! [POS]: `guds-validator` 的 TOML 词法底层，仅由 `crate::cargo_toml` 消费。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::BTreeMap;

use crate::cargo_toml::{insert_dotted, TVal};

#[derive(Clone, Copy, PartialEq, Eq)]
enum StrKind {
    Single,
    Multi,
}

pub(crate) struct Cursor<'a> {
    pub(crate) src: &'a str,
    pub(crate) b: &'a [u8],
    pub(crate) p: usize,
}

impl Cursor<'_> {
    pub(crate) fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }
    pub(crate) fn starts(&self, pat: &str) -> bool {
        self.src.get(self.p..).is_some_and(|s| s.starts_with(pat))
    }
    pub(crate) fn eat(&mut self, exp: u8) -> bool {
        if self.peek() == Some(exp) {
            self.p += 1;
            true
        } else {
            false
        }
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
    pub(crate) fn read_keys(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            self.skip_hws();
            let key = match self.peek() {
                Some(b'"' | b'\'') => self.read_str(),
                Some(_) => {
                    let s = self.p;
                    while matches!(
                        self.peek(),
                        Some(b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')
                    ) {
                        self.p += 1;
                    }
                    (self.p > s).then(|| self.src[s..self.p].to_string())
                }
                None => None,
            };
            let Some(seg) = key else { break };
            out.push(seg);
            self.skip_hws();
            if !self.eat(b'.') {
                break;
            }
        }
        out
    }
    pub(crate) fn read_val(&mut self) -> TVal {
        self.read_val_inner(0)
    }
    pub(crate) fn read_val_inner(&mut self, depth: usize) -> TVal {
        self.skip_hws();
        match self.peek() {
            Some(b'"' | b'\'') => self.read_str().map_or(TVal::Other, TVal::Str),
            Some(b'{') => TVal::Tbl(self.read_inline(depth)),
            Some(b'[') => TVal::Arr(self.read_array(depth)),
            _ => {
                while !matches!(
                    self.peek(),
                    None | Some(b'\n' | b'\r' | b'#' | b',' | b'}' | b']')
                ) {
                    self.p += 1;
                }
                TVal::Other
            }
        }
    }
    pub(crate) fn read_array(&mut self, depth: usize) -> Vec<TVal> {
        let mut items = Vec::new();
        if depth > 32 {
            self.skip_pair(b'[', b']', 0);
            return items;
        }
        let _ = self.eat(b'[');
        loop {
            self.skip_ws();
            if self.p >= self.b.len() || self.eat(b']') {
                break;
            }
            let before = self.p;
            items.push(self.read_val_inner(depth + 1));
            self.skip_ws();
            if self.eat(b',') {
                continue;
            }
            if self.eat(b']') {
                break;
            }
            if self.p == before {
                self.p = self.p.saturating_add(1).min(self.b.len());
            }
        }
        items
    }
    pub(crate) fn read_inline(&mut self, depth: usize) -> BTreeMap<String, TVal> {
        let mut map = BTreeMap::new();
        if depth > 32 {
            self.skip_pair(b'{', b'}', 0);
            return map;
        }
        let _ = self.eat(b'{');
        loop {
            self.skip_ws();
            if self.p >= self.b.len() || self.eat(b'}') {
                break;
            }
            let keys = self.read_keys();
            self.skip_hws();
            if keys.is_empty() || !self.eat(b'=') {
                self.p = self.p.saturating_add(1).min(self.b.len());
                continue;
            }
            self.skip_hws();
            let val = self.read_val_inner(depth + 1);
            insert_dotted(&mut map, &keys, val);
            self.skip_ws();
            let _ = self.eat(b',');
        }
        map
    }
    pub(crate) fn skip_pair(&mut self, open: u8, close: u8, depth: usize) {
        if depth > 64 {
            return;
        }
        let _ = self.eat(open);
        while self.p < self.b.len() {
            self.skip_ws();
            match self.peek() {
                Some(ch) if ch == close => {
                    self.p += 1;
                    break;
                }
                Some(b'"' | b'\'') => {
                    let _ = self.read_str();
                }
                Some(b'[') => self.skip_pair(b'[', b']', depth + 1),
                Some(b'{') => self.skip_pair(b'{', b'}', depth + 1),
                Some(_) => self.p += 1,
                None => break,
            }
        }
    }
    pub(crate) fn read_str(&mut self) -> Option<String> {
        if self.starts("\"\"\"") {
            self.p += 3;
            return Some(self.read_basic(StrKind::Multi));
        }
        if self.starts("'''") {
            self.p += 3;
            return Some(self.read_literal(StrKind::Multi));
        }
        if self.eat(b'"') {
            return Some(self.read_basic(StrKind::Single));
        }
        if self.eat(b'\'') {
            return Some(self.read_literal(StrKind::Single));
        }
        None
    }
    fn read_literal(&mut self, kind: StrKind) -> String {
        if kind == StrKind::Multi {
            let _ = self.eat(b'\r');
            let _ = self.eat(b'\n');
        }
        let start = self.p;
        while self.p < self.b.len() {
            if kind == StrKind::Multi {
                if self.starts("'''") && self.b.get(self.p + 3) != Some(&b'\'') {
                    let out = self.src.get(start..self.p).unwrap_or("").to_string();
                    self.p += 3;
                    return out;
                }
            } else if self.peek() == Some(b'\'') {
                let out = self.src.get(start..self.p).unwrap_or("").to_string();
                self.p += 1;
                return out;
            } else if self.peek() == Some(b'\n') {
                break;
            }
            self.p += 1;
        }
        self.src.get(start..self.p).unwrap_or("").to_string()
    }
    fn read_basic(&mut self, kind: StrKind) -> String {
        if kind == StrKind::Multi {
            let _ = self.eat(b'\r');
            let _ = self.eat(b'\n');
        }
        let (mut out, mut chunk) = (String::new(), self.p);
        while self.p < self.b.len() {
            if kind == StrKind::Multi
                && self.starts("\"\"\"")
                && self.b.get(self.p + 3) != Some(&b'"')
            {
                out.push_str(self.src.get(chunk..self.p).unwrap_or(""));
                self.p += 3;
                return out;
            }
            match self.peek() {
                Some(b'"') if kind == StrKind::Single => {
                    out.push_str(self.src.get(chunk..self.p).unwrap_or(""));
                    self.p += 1;
                    return out;
                }
                Some(b'\n') if kind == StrKind::Single => break,
                Some(b'\\') => {
                    out.push_str(self.src.get(chunk..self.p).unwrap_or(""));
                    self.p += 1;
                    self.decode_esc(&mut out, kind);
                    chunk = self.p;
                }
                _ => self.p += 1,
            }
        }
        out.push_str(self.src.get(chunk..self.p).unwrap_or(""));
        out
    }
    fn decode_esc(&mut self, out: &mut String, kind: StrKind) {
        let Some(esc) = self.peek() else { return };
        if kind == StrKind::Multi && matches!(esc, b' ' | b'\t' | b'\r' | b'\n') {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.p += 1;
            }
            return;
        }
        self.p += 1;
        match esc {
            b'b' => out.push('\u{0008}'),
            b't' => out.push('\t'),
            b'n' => out.push('\n'),
            b'f' => out.push('\u{000C}'),
            b'r' => out.push('\r'),
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'u' | b'U' => {
                let end = self.p.saturating_add(if esc == b'u' { 4 } else { 8 });
                if let Some(ch) = self
                    .src
                    .get(self.p..end)
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .and_then(char::from_u32)
                {
                    out.push(ch);
                    self.p = end;
                }
            }
            other => out.push(char::from(other)),
        }
    }
}
