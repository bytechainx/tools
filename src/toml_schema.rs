// [INPUT]: 依赖 `crate::error::ToolError` 与 `crate::toml_cursor::{err_key, toml_parse_err}`，接收表头路径与键路径切片。
// [OUTPUT]: 导出 `HeaderKind` 与 `TomlSchema`（含 `new`、`open_table`、`insert_key`），提供纯迭代 arena 形式的 TOML 1.0 标准表、表数组作用域隔离与点号键唯一性校验。
// [POS]: `guds-validator` 的 TOML 表结构与键唯一性校验模块，单向依赖 `crate::toml_cursor` 错误辅助并直接被 `crate::cargo_toml` 消费。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! TOML 1.0 表头与键路径唯一性校验子模块（纯 std 零外部依赖）。

use std::collections::BTreeMap;

use crate::error::ToolError;
use crate::toml_cursor::{err_key, toml_parse_err};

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

#[cfg(test)]
mod tests {
    use super::{HeaderKind, TomlSchema};
    use crate::error::ToolError;

    #[test]
    fn schema_tracks_array_scope_and_rejects_duplicate_tables_or_keys() -> Result<(), String> {
        let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let err = |e: ToolError| e.to_string();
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
        schema.insert_key(&sv(&["path"])).map_err(err)?;
        for bad in [
            schema.insert_key(&sv(&["path"])),
            schema.insert_key(&sv(&["path", "sub"])),
        ] {
            if !matches!(bad, Err(ToolError::Parse { .. })) {
                return Err(String::from("TomlSchema 须拒绝重复键与标量/子表冲突"));
            }
        }
        for bad in [
            schema.open_table(&sv(&["dependencies", "decimalx"]), HeaderKind::Table),
            schema.open_table(&sv(&["dependencies"]), HeaderKind::Table),
        ] {
            if !matches!(bad, Err(ToolError::Parse { .. })) {
                return Err(String::from("TomlSchema 须拒绝重开标准表与表数组冲突"));
            }
        }
        Ok(())
    }
}
