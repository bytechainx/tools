# bytechainx/tools

BytechainX 工程与治理 CLI 工具集 Monorepo（GitHub 权威仓：`https://github.com/bytechainx/tools`，GitLab 镜像仓：`https://git.xhyperium.com/xhyperium/tools`）。

## 工具清单

| 路径 | Crate / CLI | 定位 | 详情 |
| --- | --- | --- | --- |
| `tools/guds-validator/` | `guds-validator` | GUDS v1.0.0 独立离线 Rust 治理校验器与变更影响分析 CLI（纯 `std` 零外部依赖，MSRV 1.74） | [tools/guds-validator/README.md](tools/guds-validator/README.md) |

## 快速构建与验证

```bash
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-features
cargo build --locked --release -p guds-validator
```

## 许可证

双许可协议：`MIT OR Apache-2.0`（见 [LICENSE-MIT](LICENSE-MIT) 与 [LICENSE-APACHE](LICENSE-APACHE)）。
