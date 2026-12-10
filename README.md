# guds-validator

GUDS v1.0.0 独立离线 Rust 治理校验器与影响分析 CLI。

## 项目定位

遵循工作区 `constitution.md` 原则 II（元仓 `ZoneCNH/workspace` 不包含 Rust 代码），本仓库作为独立于元仓的 Rust CLI 治理工具仓建设，负责在离线、无外部 crate 依赖的确定性环境下对 GUDS v1.0.0 规范包、注册表、类型所有权、跨仓依赖图、证据回执与发布就绪度执行机器校验。

本仓库仅通过 Git 独立检出或本地工作区编译使用，不发布到 crates.io。

## 核心能力（6 大检查与分析域）

| 能力域 | 对应入口 | 核心职责 |
|---|---|---|
| 注册表校验 | `validate --checks registry` | 校验标准索引、注册表清单与引用完整性 |
| 类型唯一所有权校验 | `validate --checks ownership` | 校验每个领域类型仅归属唯一受管仓库，并与 `crates.lock.json` 对齐 |
| 跨仓依赖 DAG 校验 | `validate --checks dependencies` | 校验跨仓依赖有向无环、受控白名单与可选 `Cargo.toml` 声明扫描 |
| 契约一致性校验 | `validate --checks contracts` | 校验契约目录与关键规范文件结构完整性 |
| 影响分析 | `impact` | 基于 Git 差异或显式文件清单识别受影响的 GUDS 规则、契约与受管仓范围 |
| 证据预检与发布门禁 | `validate --checks evidence` / `release-check` | 校验证据回执完整性、有效期与发布就绪条件 |

## 必拒反例（4 类强制阻断场景）

依据 GUDS v1.0.0 实施规范（`implementation.md` §20.1），校验器必须确定性识别并拒绝以下四类反例：

1. **缺失引用**：注册表、契约清单或所有权条目引用了不存在的目标文件、标准项或受管仓库。
2. **重复所有者**：同一 GUDS 核心领域类型（如 `Decimal`、`EntityId`、`AssetId`）在所有权注册表中被多个仓库重复声明。
3. **依赖循环与越权边**：跨仓依赖图存在环路，或出现未登记于白名单的跨仓依赖边。
4. **缺证与证据失效**：在强制证据模式或发布检查中缺失必选证据回执、关键摘要不匹配或证据已过期（`STALE`）。

## 退出码约定

| 退出码 | 含义 | 典型场景 |
|---|---|---|
| `0` | 校验通过或观测放行（`status` 为 `"PASS"` / `"READY"`，或 `release-check --advisory`） | 全部已启用检查项无违规发现，或发布预检处于只读观测模式 |
| `1` | 存在治理发现项（`status` 为 `"FAIL"` / `"NOT_READY"`） | 命中任一违规规则、发现缺证或发布状态未就绪 |
| `2` | 工具级错误（`ToolError`，JSON 模式下 `status == "ERROR"`） | 命令行参数非法、文件不存在、命中符号链接或越界路径、超大文件超限、JSON 语法/重复键错误、Git 执行失败 |

## JSON 报告与错误信封契约

`--json` 模式下，全部子命令输出与工作区 JS 校验器完全同构的确定性 JSON 信封：

- **常规报告（`ValidationReport`）**：固定包含 `schema_version`（`1`）、`checker_version`、`command`、`status`、`summary`、`findings`。
- **工具错误（`ToolError`，退出码 `2`）**：固定包含 `schema_version`（`1`）、`checker_version`、`command`、`status`（`"ERROR"`）、`error`、`summary`（`{}`）、`findings`（`[]`）。

## 技术约束与安全基线

- **零外部依赖**：`Cargo.toml` 中 `[dependencies]` 为空，纯 Rust `std` 实现（`edition = "2021"`，`rust-version = "1.74"`），确保 100% 离线确定性编译。
- **内存与崩溃安全**：`Cargo.toml` 启用组织 P0 `[lints.rust]` / `[lints.clippy]`，并在库入口同步声明 `#![forbid(unsafe_code)]` 与 `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::todo, clippy::unimplemented, clippy::dbg_macro)]`；`ToolError` 标注 `#[non_exhaustive]` 并暴露稳定错误码 `ToolError::code()`。
- **防符号链接与路径穿越**：文件读取统一经 `read_utf8_no_symlink`（逐段校验从根到目标文件的完整祖先链，拒绝任意层级软链）或 `read_contained_utf8_no_symlink`（拒绝绝对路径、`..`、`.`、空段、反斜杠、NUL 与任意软链，确保严格位于基目录内），并强制单文件读取上限 `MAX_FILE_BYTES = 16 MiB` 防止 OOM。
- **严格 RFC 8259 JSON 解析**：拒绝重复对象键（前置拦截避免解析大子树）、尾随垃圾字符、未转义控制字符，按 Unicode 标量报告行列号，并限制最大嵌套深度为 `128`。

## 离线编译、门禁与测试命令

在已检出的仓库根目录执行以下离线验证命令：

```bash
# 格式校验
cargo fmt --all -- --check

# Clippy 静态检查（零警告门禁）
cargo clippy --all-targets --all-features -- -D warnings

# 单元测试与集成测试
cargo test --all-features

# 文档测试
cargo test --doc

# 离线构建发布版二进制
cargo build --release --offline

# 离线打包校验（不上传）
cargo package --no-verify --offline
```

## 常用 CLI 调用示例

```bash
# 对目标工作区执行全量 GUDS 治理校验
guds-validator validate --root /path/to/workspace --json

# 仅执行所有权与依赖校验，并开启 Cargo.toml 扫描
guds-validator validate --root /path/to/workspace --checks ownership,dependencies --scan-cargo

# 基于 Git 差异执行影响分析
guds-validator impact --root /path/to/workspace --base main --head HEAD --json

# 基于显式文件清单执行影响分析
guds-validator impact --root /path/to/workspace --files specs/features/042-global-unified-data-standard/contracts/type-ownership-registry.json --json

# 执行发布就绪门禁检查（默认未就绪时返回退出码 1；--advisory 仅只读观测并返回 0）
guds-validator release-check --root /path/to/workspace --json
guds-validator release-check --root /path/to/workspace --advisory --json
```
