project: guds-validator - GUDS v1.0.0 独立离线 Rust 治理校验器与变更影响分析 CLI
stack: Rust 2021 (MSRV 1.74) + 纯 std 零外部依赖
directory:
  src/: 库编排门面、独立 CLI 组合根与 22 个纯 std 子模块（含目录模块 impact_graph/{mod.rs,tests.rs}）：cargo_toml/cargo_workspace/deps/deps_cargo/error/evidence/evidence_checks/fs_safe/impact/impact_git/impact_graph/json/json_render/ownership/ownership_rules/registry/registry_parse/release/time_parse/toml_cursor/toml_schema/toml_strings
  tests/: 独立集成测试套件（cli_conformance/tdd_contracts/sdd_spec/sdd_parity_regressions/aidd_boundary）与共享测试基座 tests/common/mod.rs
  scripts/: 确定性发布打包与解包冒烟脚本（package-release.sh）
  .github/workflows/: GitHub Actions 跨架构构建、校验合并与标签发布流水线（release.yml）
config:
  Cargo.toml: Crate 清单、MSRV 1.74 与组织 P0 Rust/Clippy lint 基线
  Cargo.lock: 构建依赖锁文件
  clippy.toml: Clippy 静态检查配置
  .gitlab-ci.yml: 离线静态检查、MSRV/跨架构检查、卫生门禁与 rust-release-bundle 发布打包流水线
  README.md: 用法说明与 0/1/2 退出码契约
