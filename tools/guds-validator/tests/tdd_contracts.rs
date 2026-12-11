// [INPUT]: 依赖 `guds_validator::json::{parse_json, to_json_pretty, to_json_string, JsonValue}`、`guds_validator::deps::{detect_cycles, parse_cargo_deps, parse_cargo_deps_strict}` 与 `guds_validator::error::ToolError`
// [OUTPUT]: 提供覆盖严格 JSON 解析/序列化、显式栈 Johnson 判环与 `Cargo.toml` 依赖扫描（含标准表/内联表重复键、重开表头、内联表不可变、禁换行/注释/尾随逗号、64/65 层深度边界、多行键拒止与表数组子表隔离）的 TDD 核心契约边界测试套件
// [POS]: `tests/` 下对应 `rust-v2.1.yml` `SCORED` 规范的 TDD 单元契约集成测试，确保核心纯函数不变量零回归
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! GUDS 校验器 TDD 契约集成测试。

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use guds_validator::deps::{detect_cycles, parse_cargo_deps, parse_cargo_deps_strict};
use guds_validator::error::ToolError;
use guds_validator::json::{parse_json, to_json_pretty, to_json_string, JsonValue};

fn build_adj(edges: &[(&str, &str)]) -> BTreeMap<String, BTreeSet<String>> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for &(from, to) in edges {
        adj.entry(from.to_string())
            .or_default()
            .insert(to.to_string());
    }
    adj
}

fn vec_strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// 1. `parse_json` 基本类型、转义序列、UTF-16 代理对与确定性键序往返契约。
#[test]
fn tdd_parse_json_primitives_escapes_surrogates_and_roundtrip() -> Result<(), String> {
    let src = r#"{"z":null,"b":true,"a":false,"min":-9223372036854775808,"max":9223372036854775807,"fl":1.25e-2,"txt":"中文\n\t\"\\\/\b\f\u0041\uD83D\uDE80","arr":[0,-7,{"k":"v"}]}"#;
    let val = parse_json(src).map_err(|e| format!("合法 JSON 解析失败: {e}"))?;

    if val.get("z") != Some(&JsonValue::Null) {
        return Err(String::from("字段 z 必须解析为 Null"));
    }
    if val.get("b").and_then(JsonValue::as_bool) != Some(true)
        || val.get("a").and_then(JsonValue::as_bool) != Some(false)
    {
        return Err(String::from("布尔字段解析异常"));
    }
    if val.get("min").and_then(JsonValue::as_i64) != Some(i64::MIN)
        || val.get("max").and_then(JsonValue::as_i64) != Some(i64::MAX)
    {
        return Err(String::from("i64 极值边界解析异常"));
    }
    if val.get("fl") != Some(&JsonValue::Float(0.0125)) {
        return Err(format!("科学计数浮点解析异常: {:?}", val.get("fl")));
    }
    if val.get("txt").and_then(JsonValue::as_str) != Some("中文\n\t\"\\/\u{0008}\u{000C}A🚀") {
        return Err(format!("转义与代理对解码异常: {:?}", val.get("txt")));
    }

    let ordered =
        parse_json(r#"{"z":3,"a":1,"b":2}"#).map_err(|e| format!("排序测试 JSON 解析失败: {e}"))?;
    let compact = to_json_string(&ordered);
    if compact != r#"{"a":1,"b":2,"z":3}"# {
        return Err(format!("序列化键序非字典序确定输出: {compact}"));
    }

    let rt_compact =
        parse_json(&to_json_string(&val)).map_err(|e| format!("紧凑往返解析失败: {e}"))?;
    let rt_pretty =
        parse_json(&to_json_pretty(&val)).map_err(|e| format!("缩进往返解析失败: {e}"))?;
    if rt_compact != val || rt_pretty != val {
        return Err(String::from("JSON 往返序列化后值树不一致"));
    }
    Ok(())
}

/// 2. `parse_json` 必须严格拒绝重复键、尾随垃圾、非法数字、孤立代理对与未转义控制字符。
#[test]
fn tdd_parse_json_rejects_duplicate_keys_trailing_and_malformed_inputs() -> Result<(), String> {
    let invalid_cases = [
        "",
        "   ",
        r#"{"a":1,"a":2}"#,
        r#"{"outer":{"dup":1,"dup":2}}"#,
        r#"{"a":1} trailing"#,
        "[1,2,]",
        r#"{"a":1,}"#,
        r#"{"n":01}"#,
        r#"{"n":-01}"#,
        r#"{"n":1.}"#,
        r#"{"n":1e+}"#,
        "1e400",
        r#"{"s":"\uD83D"}"#,
        r#"{"s":"\uDC00"}"#,
        r#"{"s":"\uD83D\u0041"}"#,
        "{\"s\":\"line1\nline2\"}",
        "{\"s\":\"zero\0byte\"}",
    ];
    for raw in invalid_cases {
        if parse_json(raw).is_ok() {
            return Err(format!("非法 JSON 输入未被拒绝: {raw:?}"));
        }
    }
    Ok(())
}

/// 3. `parse_json` 最大嵌套深度边界：128 层数组/对象允许，129 层必须拒绝以防爆栈。
#[test]
fn tdd_parse_json_nesting_depth_boundary_128_accepts_129_rejects() -> Result<(), String> {
    let arr_128 = format!("{}{}", "[".repeat(128), "]".repeat(128));
    if parse_json(&arr_128).is_err() {
        return Err(String::from("128 层数组应合法通过"));
    }
    let arr_129 = format!("{}{}", "[".repeat(129), "]".repeat(129));
    if parse_json(&arr_129).is_ok() {
        return Err(String::from("129 层数组必须被深度上限拒绝"));
    }

    let obj_128 = format!("{}{}{}", "{\"a\":".repeat(128), "1", "}".repeat(128));
    if parse_json(&obj_128).is_err() {
        return Err(String::from("128 层对象应合法通过"));
    }
    let obj_129 = format!("{}{}{}", "{\"a\":".repeat(129), "1", "}".repeat(129));
    if parse_json(&obj_129).is_ok() {
        return Err(String::from("129 层对象必须被深度上限拒绝"));
    }
    Ok(())
}

/// 4. `detect_cycles` 在空图与菱形 DAG 中必须返回空集合。
#[test]
fn tdd_detect_cycles_empty_and_diamond_dag_return_empty() -> Result<(), String> {
    let empty = BTreeMap::new();
    if !detect_cycles(&empty).is_empty() {
        return Err(String::from("空图不应检出任何循环"));
    }
    let dag = build_adj(&[
        ("app", "domainx"),
        ("app", "temporal"),
        ("domainx", "decimalx"),
        ("domainx", "temporal"),
        ("decimalx", "kernel"),
        ("temporal", "kernel"),
    ]);
    let cycles = detect_cycles(&dag);
    if !cycles.is_empty() {
        return Err(format!("合法菱形 DAG 不应检出循环，实际={cycles:?}"));
    }
    Ok(())
}

/// 5. `detect_cycles` 正确识别自环、二节点环与三节点环，并按字典序最小起点规范化输出。
#[test]
fn tdd_detect_cycles_self_loop_and_multi_node_canonical_order() -> Result<(), String> {
    let adj = build_adj(&[
        ("gamma", "alpha"),
        ("alpha", "beta"),
        ("beta", "gamma"),
        ("alpha", "leaf"),
        ("solo", "solo"),
        ("y", "x"),
        ("x", "y"),
    ]);
    let cycles = detect_cycles(&adj);
    let expected = [
        vec_strings(&["alpha", "beta", "gamma", "alpha"]),
        vec_strings(&["solo", "solo"]),
        vec_strings(&["x", "y", "x"]),
    ];
    if cycles.as_slice() != expected.as_slice() {
        return Err(format!(
            "规范化环集合不匹配：期望={expected:?}，实际={cycles:?}"
        ));
    }
    Ok(())
}

/// 6. `detect_cycles` 在共享顶点的 8 字形重叠环图中完整检出全部简单环且无遗漏。
#[test]
fn tdd_detect_cycles_overlapping_figure_eight_finds_all_simple_cycles() -> Result<(), String> {
    let adj = build_adj(&[("a", "m"), ("m", "a"), ("m", "z"), ("z", "m"), ("z", "a")]);
    let cycles = detect_cycles(&adj);
    let expected = [
        vec_strings(&["a", "m", "a"]),
        vec_strings(&["a", "m", "z", "a"]),
        vec_strings(&["m", "z", "m"]),
    ];
    if cycles.as_slice() != expected.as_slice() {
        return Err(format!(
            "8 字形重叠环结果不匹配：期望={expected:?}，实际={cycles:?}"
        ));
    }
    Ok(())
}

/// 7. `parse_cargo_deps` 提取标准依赖段、目标平台段、子表与 `package = "..."` 重命名依赖，并忽略注释与数组等非依赖字段。
#[test]
fn tdd_parse_cargo_deps_extracts_standard_target_subtable_and_alias() -> Result<(), String> {
    let toml = r#"
[package]
name = "sample-crate"
version = "0.1.0"
edition = "2021"

[dependencies]
# ghost_comment = "0.1"
kernel = "0.1"
dec_alias = { package = "decimalx", path = "../decimalx", features = ["serde"] }

[dependencies.temporal]
path = "../temporal"

[dev-dependencies]
domainx = { path = "../domainx" }

[build-dependencies]
cc_tool = "1.0"

[target.'cfg(unix)'.dependencies]
redisx = { path = "../../infra/redisx" }
"#;
    let deps: BTreeSet<String> = parse_cargo_deps(toml).into_iter().collect();
    for required in [
        "kernel", "decimalx", "temporal", "domainx", "cc_tool", "redisx",
    ] {
        if !deps.contains(required) {
            return Err(format!("缺失预期依赖 {required}，实际={deps:?}"));
        }
    }
    for forbidden in [
        "ghost_comment",
        "path",
        "features",
        "version",
        "edition",
        "sample-crate",
    ] {
        if deps.contains(forbidden) {
            return Err(format!(
                "误将非依赖键 {forbidden} 提取为依赖，实际={deps:?}"
            ));
        }
    }
    Ok(())
}

/// 8. `parse_cargo_deps` 识别 `[workspace.dependencies]` 并忽略 `[features]` 等非依赖段。
#[test]
fn tdd_parse_cargo_deps_extracts_workspace_dependencies_and_ignores_features() -> Result<(), String>
{
    let toml = r#"
[workspace]
members = ["crates/*"]

[workspace.dependencies]
clickhousex = { path = "../../infra/clickhousex" }
postgresx = "0.2"

[features]
default = ["std"]
extra = ["serde"]
"#;
    let deps: BTreeSet<String> = parse_cargo_deps(toml).into_iter().collect();
    for required in ["clickhousex", "postgresx"] {
        if !deps.contains(required) {
            return Err(format!(
                "[workspace.dependencies] 缺失预期依赖 {required}，实际={deps:?}"
            ));
        }
    }
    for forbidden in ["members", "default", "extra"] {
        if deps.contains(forbidden) {
            return Err(format!(
                "误将非依赖段键 {forbidden} 提取为依赖，实际={deps:?}"
            ));
        }
    }
    Ok(())
}

/// 9. `parse_cargo_deps` 对深层嵌套 `[`×100+`]`×100、非法多字节转义 `"\中decimalx"` 与未闭合 `"""` 必须在毫秒级安全返回且不泄漏伪依赖。
#[test]
fn tdd_parse_cargo_deps_deep_nesting_and_malformed_strings_do_not_hang() -> Result<(), String> {
    let deep = format!(
        "[package]\nname = \"k\"\nnest = {}{}\n",
        "[".repeat(100),
        "]".repeat(100)
    );
    let cases = [
        ("深层嵌套数组", deep.as_str()),
        (
            "非法多字节转义",
            "[package]\nname = \"k\"\ndesc = \"\\中decimalx\"\n",
        ),
        (
            "未闭合多行字符串",
            "[package]\nname = \"k\"\ndesc = \"\"\"unclosed\n",
        ),
    ];
    for (label, raw) in cases {
        let started = Instant::now();
        let deps = parse_cargo_deps(raw);
        let elapsed = started.elapsed();
        if elapsed > Duration::from_secs(2) {
            return Err(format!("{label} 解析耗时异常过长: {elapsed:?}"));
        }
        if !deps.is_empty() {
            return Err(format!("{label} 不应提取出任何伪依赖，实际={deps:?}"));
        }
    }
    Ok(())
}

/// 10. `parse_cargo_deps_strict` 必须对重复键、重开表头、内联表不可变、8KB 深度放大、多行键与词法违规直接返回 `Err(ToolError::Parse)`，且隔离表数组子表与放行合法 3 段依赖子表。
#[test]
fn tdd_parse_cargo_deps_rejects_duplicate_table_keys_headers_and_inline_dups() -> Result<(), String>
{
    let amp_8kb = format!(
        "k = {}\"1\"{}\n",
        "{ a.b.c.d.e.f.g.h = ".repeat(400),
        " }".repeat(400)
    );
    let invalid_cases = [
        (
            "[dependencies] 重复键覆盖攻击",
            "[dependencies]\ndecimalx = { path = \"../decimalx\" }\ndecimalx = \"0.1\"\n",
        ),
        (
            "[dependencies] 点号键重复",
            "[dependencies]\ndecimalx.path = \"../decimalx\"\ndecimalx.path = \"../other\"\n",
        ),
        (
            "[dependencies] 标量与点号子表冲突",
            "[dependencies]\ndecimalx = \"0.1\"\ndecimalx.path = \"../decimalx\"\n",
        ),
        (
            "重复声明 [dependencies] 表头",
            "[dependencies]\nkernel = \"0.1\"\n[dependencies]\ndecimalx = \"0.1\"\n",
        ),
        (
            "重复声明 [dependencies] 并覆盖已有键",
            "[dependencies]\ndecimalx = { path = \"../decimalx\" }\n[dependencies]\ndecimalx = \"0.1\"\n",
        ),
        (
            "内联表重复键",
            "[dependencies]\ndecimalx = { path = \"../a\", path = \"../b\" }\n",
        ),
        (
            "内联表标量与点号键冲突",
            "[dependencies]\ndecimalx = { path = \"../a\", path.extra = \"1\" }\n",
        ),
        (
            "内联表不可变性违背",
            "dependencies = { k = { package = \"kernel\" }, k.path = \"../kernel\" }\n",
        ),
        ("8KB 内联表点号深度放大防爆栈", amp_8kb.as_str()),
        ("多行基本字符串作键名", "[dependencies]\n\"\"\"decimalx\"\"\" = \"0.1\"\n"),
        ("多行字面量字符串作键名", "[dependencies]\n'''decimalx''' = \"0.1\"\n"),
        ("标量后粘连赋值", "[dependencies]\nfoo = 1 bar = \"decimalx\"\n"),
        ("多行基本串六连引号", "[package]\ndesc = \"\"\"hello\"\"\"\"\"\"\n"),
        ("多行字面量六连引号", "[package]\ndesc = '''hello''''''\n"),
        (
            "内联表换行（TOML 1.0 禁止）",
            "[dependencies]\ndec_alias = {\n  package = \"decimalx\",\n  path = \"../decimalx\"\n}\n",
        ),
        (
            "内联表闭合前换行（TOML 1.0 禁止）",
            "[dependencies]\ndec_alias = { package = \"decimalx\"\n}\n",
        ),
        (
            "内联表逗号后 # 注释（TOML 1.0 禁止）",
            "[dependencies]\ndec_alias = { package = \"decimalx\", # cmt\n  path = \"../decimalx\" }\n",
        ),
        (
            "内联表值后 # 注释（TOML 1.0 禁止）",
            "[dependencies]\ndec_alias = { package = \"decimalx\" # cmt\n}\n",
        ),
    ];
    for (label, raw) in invalid_cases {
        let strict = parse_cargo_deps_strict(raw);
        if !matches!(strict, Err(ToolError::Parse { .. })) {
            return Err(format!(
                "{label} 必须直接返回 Err(ToolError::Parse)，实际={strict:?}"
            ));
        }
        let deps = parse_cargo_deps(raw);
        if !deps.is_empty() {
            return Err(format!("{label} 降级扫描不得返回伪依赖，实际={deps:?}"));
        }
    }
    let legal = concat!(
        "[dependencies.temporal]\npath = \"../temporal\"\n",
        "[dependencies.decimalx.extra]\nfoo = \"bar\"\n",
        "[dependencies]\nclickhousex = \"0.2\"\n",
        "[[bin]]\nname = \"a\"\n[[bin]]\nname = \"b\"\n",
    );
    let ok_deps = parse_cargo_deps_strict(legal).map_err(|e| format!("合法清单应通过: {e}"))?;
    if ok_deps != vec!["clickhousex", "decimalx", "temporal"] {
        return Err(format!(
            "合法隐式父表、3 段子表与 [[bin]] 解析不符，实际={ok_deps:?}"
        ));
    }
    let arr_iso = concat!(
        "[[dependencies]]\nname = \"a\"\n[dependencies.decimalx]\npath = \"../decimalx\"\n",
        "[[target]]\nname = \"t\"\n[target.x.dependencies]\nkernel = \"0.1\"\n",
    );
    let iso_deps =
        parse_cargo_deps_strict(arr_iso).map_err(|e| format!("表数组子表应合法: {e}"))?;
    if !iso_deps.is_empty() {
        return Err(format!(
            "[[dependencies]]/[[target]] 子表不得误提为依赖，实际={iso_deps:?}"
        ));
    }
    Ok(())
}

/// 11. `parse_cargo_deps_strict` 内联表与点号键累计嵌套深度边界精确对齐 TOML 64 层通过、65 层拒止。
#[test]
fn tdd_parse_cargo_deps_inline_depth_boundary_64_pass_65_reject() -> Result<(), String> {
    let nested_inline = |depth: usize| {
        format!(
            "[package]\nname = \"k\"\nk = {}\"1\"{}\n",
            "{ a = ".repeat(depth),
            " }".repeat(depth)
        )
    };
    let dotted_inline = |segs: usize| {
        let key = (0..segs).map(|_| "a").collect::<Vec<_>>().join(".");
        format!("[package]\nname = \"k\"\nk = {{ {key} = \"1\" }}\n")
    };
    let mixed_inline = |segs: usize| {
        let key = (0..segs).map(|_| "b").collect::<Vec<_>>().join(".");
        format!("[package]\nname = \"k\"\nk = {{ a = {{ {key} = \"1\" }} }}\n")
    };

    for (label, raw) in [
        ("64 层嵌套内联表", nested_inline(64)),
        ("单内联表 64 段点号键", dotted_inline(64)),
        ("2 层内联表+63 段点号键（累计 64）", mixed_inline(63)),
    ] {
        parse_cargo_deps_strict(&raw)
            .map_err(|e| format!("{label} 必须通过（深度=64），实际失败: {e}"))?;
    }
    for (label, raw) in [
        ("65 层嵌套内联表", nested_inline(65)),
        ("单内联表 65 段点号键", dotted_inline(65)),
        ("2 层内联表+64 段点号键（累计 65）", mixed_inline(64)),
    ] {
        let res = parse_cargo_deps_strict(&raw);
        if !matches!(res, Err(ToolError::Parse { .. })) {
            return Err(format!(
                "{label} 必须返回 Err(ToolError::Parse)（深度=65），实际={res:?}"
            ));
        }
    }
    Ok(())
}

/// 12. `parse_cargo_deps_strict` 严格按 TOML 1.0 拒止内联表尾随逗号，并继续放行空内联表与数组尾随逗号。
#[test]
fn tdd_parse_cargo_deps_rejects_inline_table_trailing_comma() -> Result<(), String> {
    let invalid_cases = [
        (
            "单条目内联表尾随逗号",
            "[dependencies]\ndecimalx = { path = \"../decimalx\", }\n",
        ),
        (
            "多条目内联表尾随逗号",
            "[dependencies]\ndec_alias = { package = \"decimalx\", path = \"../decimalx\", }\n",
        ),
        (
            "嵌套内层内联表尾随逗号",
            "[package]\nname = \"k\"\nk = { a = { b = \"1\", } }\n",
        ),
        (
            "嵌套外层内联表尾随逗号",
            "[package]\nname = \"k\"\nk = { a = { b = \"1\" }, }\n",
        ),
    ];
    for (label, raw) in invalid_cases {
        let res = parse_cargo_deps_strict(raw);
        if !matches!(res, Err(ToolError::Parse { ref detail, .. }) if detail.contains("尾随逗号"))
        {
            return Err(format!("{label} 必须返回尾随逗号 Parse 错误，实际={res:?}"));
        }
    }
    let legal = concat!(
        "[package]\nname = \"k\"\nempty = {}\n",
        "[workspace]\nmembers = [\"crates/a\",]\n",
        "[dependencies]\nkernel = { path = \"../kernel\" }\n",
    );
    let ok_deps =
        parse_cargo_deps_strict(legal).map_err(|e| format!("空内联表与数组尾逗号应通过: {e}"))?;
    if ok_deps != vec!["kernel"] {
        return Err(format!("合法清单依赖提取异常，实际={ok_deps:?}"));
    }
    Ok(())
}
