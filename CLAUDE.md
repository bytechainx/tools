project: tools - BytechainX 工程与治理 CLI 工具集 Monorepo（GitHub bytechainx/tools ↔ GitLab xhyperium/tools）
stack: Rust 2021 Cargo Workspace (MSRV 1.74) + 纯 std 零外部依赖
directory:
  guds-validator/: GUDS v1.0.0 独立离线 Rust 治理校验器与变更影响分析 CLI（src/ + tests/ + scripts/）
  .github/workflows/: GitHub Actions 跨架构构建、校验合并与标签发布流水线（release.yml）
config:
  Cargo.toml: Cargo workspace 根清单（声明 members = ["guds-validator"]）
  Cargo.lock: Workspace 统一构建依赖锁文件
  clippy.toml: 组织 Clippy 静态检查配置
  .gitlab-ci.yml: 离线静态检查、MSRV/跨架构检查、全仓卫生门禁与 rust-release-bundle 发布打包流水线
  README.md: Monorepo 工具目录与构建入口说明
