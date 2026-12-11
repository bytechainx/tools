module: tools/guds-validator/
level: L2
parent: ../../CLAUDE.md
members:
  Cargo.toml: Crate 清单、MSRV 1.74 与组织 P0 Rust/Clippy lint 基线
  clippy.toml: Crate 打包随附 Clippy 静态检查配置
  LICENSE-APACHE: Apache-2.0 许可证副本（cargo package 自包含随附）
  LICENSE-MIT: MIT 许可证副本（cargo package 自包含随附）
  README.md: guds-validator 用法说明与 0/1/2 退出码契约
  src/: 库编排门面、独立 CLI 组合根与 22 个纯 std 子模块（含目录模块 impact_graph/{mod.rs,tests.rs}）
  tests/: 独立集成测试套件（cli_conformance/tdd_contracts/sdd_spec/sdd_parity_regressions/aidd_boundary）与共享基座 tests/common/mod.rs
  scripts/: 确定性发布打包与解包冒烟脚本（package-release.sh）
protocol: 变更时更新此头部，然后检查 CLAUDE.md
