// [INPUT]: 接收 TOML UTF-8 源码切片，依赖 `crate::cargo_toml::TVal` 与 `crate::error::ToolError`。
// [OUTPUT]: 导出 `MAX_NESTING_DEPTH`、`toml_parse_err`、`HeaderKind`、`TomlSchema`、`Cursor` 及返回 `Result<_, ToolError>` 的纯迭代 TOML 词法、值解析、表数组隔离、内联表不可变性与标准表/键唯一性校验方法。
// [POS]: `guds-validator` 的 TOML 词法与结构唯一性校验底层，仅由 `crate::cargo_toml` 消费，强制 64 层累计嵌套上限、内联表禁换行/注释/尾随逗号与封口、多行键拒止、标准表重复键/重开拦截与 UTF-8 转义边界 fail-closed 安全。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! Cargo.toml 词法游标与字符串转义解码子模块。

use std::collections::BTreeMap;

use crate::cargo_toml::TVal;
use crate::error::ToolError;

/// TOML 数组与内联表允许的最大嵌套深度（超限即 fail-closed 返回解析错误）。
pub(crate) const MAX_NESTING_DEPTH: usize = 64;

/// TOML 表头类别（区分标准 `[table]` 与表数组 `[[array]]`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderKind {
    Table,
    Array,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TableState {
    Implicit,
    Dotted,
    Explicit,
}

enum Slot {
    Scalar,
    Table {
        state: TableState,
        children: BTreeMap<String, usize>,
    },
    Array(Vec<usize>),
}

/// 纯迭代 arena 形式的 TOML 1.0 表与键唯一性追踪器。
pub(crate) struct TomlSchema {
    slots: Vec<Slot>,
    current: usize,
}

impl TomlSchema {
    pub(crate) fn new() -> Self {
        Self {
            slots: vec![Slot::Table {
                state: TableState::Explicit,
                children: BTreeMap::new(),
            }],
            current: 0,
        }
    }

    fn alloc(&mut self, slot: Slot) -> usize {
        let idx = self.slots.len();
        self.slots.push(slot);
        idx
    }

    fn alloc_table(&mut self, state: TableState) -> usize {
        self.alloc(Slot::Table {
            state,
            children: BTreeMap::new(),
        })
    }

    fn get_child(&self, node: usize, key: &str) -> Option<usize> {
        match self.slots.get(node) {
            Some(Slot::Table { children, .. }) => children.get(key).copied(),
            _ => None,
        }
    }

    fn attach_child(&mut self, node: usize, key: String, child: usize) -> Result<(), ToolError> {
        match self.slots.get_mut(node) {
            Some(Slot::Table { children, .. }) => {
                children.insert(key, child);
                Ok(())
            }
            _ => Err(toml_parse_err("Cargo.toml 内部表槽位状态异常")),
        }
    }

    /// 校验并切换至 `[table]` 或 `[[array]]` 表头对应的活动表槽位，返回是否处于表数组作用域内。
    pub(crate) fn open_table(
        &mut self,
        keys: &[String],
        kind: HeaderKind,
    ) -> Result<bool, ToolError> {
        let Some((last, prefix)) = keys.split_last() else {
            return Err(toml_parse_err("Cargo.toml 表头不能为空"));
        };
        let mut node = 0usize;
        let mut in_array_table = kind == HeaderKind::Array;
        for seg in prefix {
            if let Some(child) = self.get_child(node, seg) {
                node = match self.slots.get(child) {
                    Some(Slot::Table { .. }) => child,
                    Some(Slot::Array(items)) => {
                        in_array_table = true;
                        items
                            .last()
                            .copied()
                            .ok_or_else(|| toml_parse_err("Cargo.toml 表数组状态异常"))?
                    }
                    _ => return Err(err_key("Cargo.toml 表头与已有标量或内联表冲突", keys)),
                };
            } else {
                let fresh = self.alloc_table(TableState::Implicit);
                self.attach_child(node, seg.clone(), fresh)?;
                node = fresh;
            }
        }
        match kind {
            HeaderKind::Table => self.open_std_table(node, last, keys)?,
            HeaderKind::Array => self.open_array_table(node, last, keys)?,
        }
        Ok(in_array_table)
    }

    fn open_std_table(
        &mut self,
        parent: usize,
        last: &str,
        full: &[String],
    ) -> Result<(), ToolError> {
        if let Some(child) = self.get_child(parent, last) {
            match self.slots.get_mut(child) {
                Some(Slot::Table { state, .. }) if *state == TableState::Implicit => {
                    *state = TableState::Explicit;
                    self.current = child;
                    Ok(())
                }
                Some(Slot::Table { .. }) => Err(err_key("Cargo.toml 重复声明标准表段", full)),
                _ => Err(err_key("Cargo.toml 标准表段与已有键或表数组冲突", full)),
            }
        } else {
            let fresh = self.alloc_table(TableState::Explicit);
            self.attach_child(parent, last.to_string(), fresh)?;
            self.current = fresh;
            Ok(())
        }
    }

    fn open_array_table(
        &mut self,
        parent: usize,
        last: &str,
        full: &[String],
    ) -> Result<(), ToolError> {
        if let Some(child) = self.get_child(parent, last) {
            if matches!(self.slots.get(child), Some(Slot::Array(_))) {
                let elem = self.alloc_table(TableState::Explicit);
                if let Some(Slot::Array(items)) = self.slots.get_mut(child) {
                    items.push(elem);
                }
                self.current = elem;
                Ok(())
            } else {
                Err(err_key("Cargo.toml 表数组与已有表段或键冲突", full))
            }
        } else {
            let elem = self.alloc_table(TableState::Explicit);
            let arr = self.alloc(Slot::Array(vec![elem]));
            self.attach_child(parent, last.to_string(), arr)?;
            self.current = elem;
            Ok(())
        }
    }

    /// 在当前活动表槽位登记键路径（支持点号键），拦截同表重复键及标量/子表冲突。
    pub(crate) fn insert_key(&mut self, keys: &[String]) -> Result<(), ToolError> {
        let Some((last, prefix)) = keys.split_last() else {
            return Err(toml_parse_err("Cargo.toml 键路径不能为空"));
        };
        let mut node = self.current;
        for seg in prefix {
            if let Some(child) = self.get_child(node, seg) {
                match self.slots.get_mut(child) {
                    Some(Slot::Table { state, .. })
                        if matches!(*state, TableState::Dotted | TableState::Implicit) =>
                    {
                        *state = TableState::Dotted;
                        node = child;
                    }
                    _ => return Err(err_key("Cargo.toml 存在重复键或标量与子表冲突", keys)),
                }
            } else {
                let fresh = self.alloc_table(TableState::Dotted);
                self.attach_child(node, seg.clone(), fresh)?;
                node = fresh;
            }
        }
        if self.get_child(node, last).is_some() {
            return Err(err_key("Cargo.toml 存在重复键", keys));
        }
        let leaf = self.alloc(Slot::Scalar);
        self.attach_child(node, last.clone(), leaf)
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

fn err_key(msg: &str, keys: &[String]) -> ToolError {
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

    use super::{insert_dotted, HeaderKind, TomlSchema};
    use crate::cargo_toml::TVal;
    use crate::error::ToolError;

    #[test]
    fn insert_dotted_and_schema_reject_sealed_inline_and_array_scope() -> Result<(), String> {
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
        let mut schema = TomlSchema::new();
        let in_arr = schema
            .open_table(&sv(&["dependencies"]), HeaderKind::Array)
            .map_err(err)?;
        let sub = schema
            .open_table(&sv(&["dependencies", "decimalx"]), HeaderKind::Table)
            .map_err(err)?;
        if !in_arr || !sub {
            return Err(String::from("表数组及其子表必须标记 in_array_table = true"));
        }
        Ok(())
    }
}
