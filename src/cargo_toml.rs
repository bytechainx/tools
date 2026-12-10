//! Cargo.toml 依赖清单轻量扫描器（纯 std 零外部依赖）。
//!
//! [INPUT]: 接收 Cargo.toml UTF-8 原文字符串。
//! [OUTPUT]: 导出 `CargoManifest`、`CargoDep` 与 `parse_cargo_manifest`，提取 `[package].name` 与各类依赖声明。
//! [POS]: `guds-validator` 的 TOML 依赖解析子模块，仅由 `crate::deps` 消费。
//! [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

use std::collections::BTreeMap;

pub(crate) struct CargoManifest {
    pub(crate) pkg_name: Option<String>,
    pub(crate) deps: Vec<CargoDep>,
}

pub(crate) struct CargoDep {
    pub(crate) pkg: String,
    pub(crate) path: Option<String>,
    pub(crate) is_dev: bool,
}

impl CargoDep {
    pub(crate) fn is_dot_path(&self) -> bool {
        self.path.as_deref().is_some_and(|raw| {
            let n = raw.trim().replace('\\', "/");
            let s = n.trim_end_matches('/');
            s == "." || s == "./."
        })
    }
}

#[derive(Default)]
struct RawDep {
    pkg_override: Option<String>,
    pub(crate) path: Option<String>,
}

#[derive(Clone, Copy)]
enum Sec {
    Other,
    Pkg,
    Deps { dev: bool },
    Sub { dev: bool },
}

enum TVal {
    Str(String),
    Tbl(BTreeMap<String, String>),
    Other,
}

pub(crate) fn parse_cargo_manifest(src: &str) -> CargoManifest {
    let mut c = Cursor {
        src,
        b: src.as_bytes(),
        p: 0,
    };
    let (mut sec, mut sub_dep, mut pkg_name, mut seq) = (Sec::Other, None, None, 0usize);
    let mut recs: BTreeMap<(bool, usize, String), RawDep> = BTreeMap::new();
    while c.p < c.b.len() {
        c.skip_ws();
        if c.p >= c.b.len() {
            break;
        }
        if c.peek() == Some(b'[') {
            seq += 1;
            (sec, sub_dep) = parse_header(&mut c);
            if let (Sec::Sub { dev }, Some(ref k)) = (sec, &sub_dep) {
                recs.entry((dev, seq, k.clone())).or_default();
            }
            continue;
        }
        let keys = c.read_keys();
        c.skip_hws();
        if keys.is_empty() || !c.eat(b'=') {
            c.skip_line();
            continue;
        }
        c.skip_hws();
        let val = c.read_val();
        match sec {
            Sec::Pkg if keys.len() == 1 && keys[0] == "name" => {
                if let TVal::Str(s) = val {
                    if !s.trim().is_empty() {
                        pkg_name = Some(s.trim().to_string());
                    }
                }
            }
            Sec::Deps { dev } if !keys[0].trim().is_empty() => {
                let rec = recs
                    .entry((dev, seq, keys[0].trim().to_string()))
                    .or_default();
                apply_kv(rec, &keys[1..], val);
            }
            Sec::Sub { dev } => {
                if let Some(ref alias) = sub_dep {
                    let rec = recs.entry((dev, seq, alias.clone())).or_default();
                    apply_kv(rec, &keys, val);
                }
            }
            _ => {}
        }
    }
    let deps = recs
        .into_iter()
        .filter_map(|((is_dev, _, alias), rec)| {
            let real = rec
                .pkg_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(alias.as_str())
                .to_string();
            (!real.is_empty()).then_some(CargoDep {
                pkg: real,
                path: rec.path,
                is_dev,
            })
        })
        .collect();
    CargoManifest { pkg_name, deps }
}

fn apply_kv(rec: &mut RawDep, sub: &[String], val: TVal) {
    match (sub, val) {
        ([], TVal::Tbl(m)) => {
            if let Some(p) = m.get("package") {
                rec.pkg_override = Some(p.clone());
            }
            if let Some(p) = m.get("path") {
                rec.path = Some(p.clone());
            }
        }
        ([k], TVal::Str(s)) if k == "package" => rec.pkg_override = Some(s),
        ([k], TVal::Str(s)) if k == "path" => rec.path = Some(s),
        _ => {}
    }
}

fn parse_header(c: &mut Cursor<'_>) -> (Sec, Option<String>) {
    let arr = c.starts("[[");
    c.p = c.p.saturating_add(if arr { 2 } else { 1 }).min(c.b.len());
    let keys = c.read_keys();
    c.skip_hws();
    if arr {
        let _ = c.eat(b']');
    }
    let _ = c.eat(b']');
    c.skip_line();
    if arr || keys.is_empty() {
        return (Sec::Other, None);
    }
    if keys.len() == 1 && keys[0] == "package" {
        return (Sec::Pkg, None);
    }
    if keys[0] == "workspace" && keys.get(1).map(String::as_str) == Some("dependencies") {
        return match keys.get(2) {
            None => (Sec::Deps { dev: false }, None),
            Some(d) => (Sec::Sub { dev: false }, Some(d.clone())),
        };
    }
    let (idx, bucket) = if keys[0] == "target" && keys.len() >= 3 {
        (2, dep_bucket(&keys[2]))
    } else {
        (0, dep_bucket(&keys[0]))
    };
    match bucket {
        Some(dev) => match keys.get(idx + 1) {
            None => (Sec::Deps { dev }, None),
            Some(d) => (Sec::Sub { dev }, Some(d.clone())),
        },
        None => (Sec::Other, None),
    }
}

fn dep_bucket(name: &str) -> Option<bool> {
    match name {
        "dependencies" | "build-dependencies" => Some(false),
        "dev-dependencies" => Some(true),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StrKind {
    Single,
    Multi,
}

struct Cursor<'a> {
    src: &'a str,
    b: &'a [u8],
    p: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }
    fn starts(&self, pat: &str) -> bool {
        self.src.get(self.p..).is_some_and(|s| s.starts_with(pat))
    }
    fn eat(&mut self, exp: u8) -> bool {
        if self.peek() == Some(exp) {
            self.p += 1;
            true
        } else {
            false
        }
    }
    fn skip_hws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.p += 1;
        }
    }
    fn skip_line(&mut self) {
        while let Some(ch) = self.peek() {
            self.p += 1;
            if ch == b'\n' {
                break;
            }
        }
    }
    fn skip_ws(&mut self) {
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
    fn read_keys(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            self.skip_hws();
            let k = match self.peek() {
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
            let Some(seg) = k else { break };
            out.push(seg);
            self.skip_hws();
            if !self.eat(b'.') {
                break;
            }
        }
        out
    }
    fn read_val(&mut self) -> TVal {
        self.skip_hws();
        match self.peek() {
            Some(b'"' | b'\'') => self.read_str().map_or(TVal::Other, TVal::Str),
            Some(b'{') => TVal::Tbl(self.read_inline(0)),
            Some(b'[') => {
                self.skip_pair(b'[', b']', 0);
                TVal::Other
            }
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
    fn read_inline(&mut self, depth: usize) -> BTreeMap<String, String> {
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
            let val = match self.peek() {
                Some(b'"' | b'\'') => self.read_str().map_or(TVal::Other, TVal::Str),
                Some(b'{') => {
                    let _ = self.read_inline(depth + 1);
                    TVal::Other
                }
                Some(b'[') => {
                    self.skip_pair(b'[', b']', depth + 1);
                    TVal::Other
                }
                _ => self.read_val(),
            };
            if keys.len() == 1 {
                if let TVal::Str(s) = val {
                    map.insert(keys[0].clone(), s);
                }
            }
            self.skip_ws();
            let _ = self.eat(b',');
        }
        map
    }
    fn skip_pair(&mut self, open: u8, close: u8, depth: usize) {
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
    fn read_str(&mut self) -> Option<String> {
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
