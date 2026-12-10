// [INPUT]: 依赖 `crate::error::ToolError` 与 `std::time::{SystemTime, UNIX_EPOCH}`，接收 RFC 3339 字符串与系统 UTC 时钟。
// [OUTPUT]: 提供 `parse_rfc3339_ns`、`parse_now_arg`、`current_utc_ns` 与 `rfc3339_instants_equal`，执行零浮点、零 `as` 转换的公历闰年校验与 UTC 纳秒换算。
// [POS]: `src/evidence.rs` 的时间解析与窗口比较子模块，为证据回执新鲜度与过期窗口校验提供统一 UTC 纳秒基准。
// [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md

//! RFC 3339 时间戳严格解析、UTC 纪元纳秒换算与时间比较工具。

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::ToolError;

/// 每秒对应的纳秒数。
const NANOS_PER_SEC: i128 = 1_000_000_000;

/// 解析 CLI `--now` 参数为 UTC 纪元纳秒。
///
/// # Errors
///
/// 当 `raw` 去除首尾空白后不是合法 RFC 3339 时间戳（须含 `Z` 或 `±HH:MM` 偏移）时返回 `ToolError::InvalidArg`。
pub(crate) fn parse_now_arg(raw: &str) -> Result<i128, ToolError> {
    parse_rfc3339_ns(raw.trim()).ok_or_else(|| {
        ToolError::InvalidArg(format!(
            "--now 必须为合法 RFC 3339 时间戳（含 Z 或 ±HH:MM 偏移），收到：{raw}"
        ))
    })
}

/// 获取当前系统 UTC 时间的纪元纳秒。
///
/// # Errors
///
/// 当系统时钟早于 UNIX 纪元（1970-01-01T00:00:00Z）时返回 `ToolError::InvalidArg`。
pub(crate) fn current_utc_ns() -> Result<i128, ToolError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| ToolError::InvalidArg(format!("系统时钟早于 UNIX 纪元：{err}")))?;
    Ok(i128::from(dur.as_secs()) * NANOS_PER_SEC + i128::from(dur.subsec_nanos()))
}

/// 比较两个 RFC 3339 时间戳是否表示同一 UTC 时刻；若任一无法解析则回退到字面相等比较。
pub(crate) fn rfc3339_instants_equal(lhs: &str, rhs: &str) -> bool {
    match (parse_rfc3339_ns(lhs), parse_rfc3339_ns(rhs)) {
        (Some(a), Some(b)) => a == b,
        _ => lhs == rhs,
    }
}

/// 严格解析 RFC 3339 时间戳为统一 UTC 纪元纳秒，支持 `Z`/`z` 与 `+HH:MM`/`-HH:MM` 偏移及闰年校验。
pub(crate) fn parse_rfc3339_ns(ts: &str) -> Option<i128> {
    let b = ts.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (
        parse_u32_digits(&b[0..4])?,
        parse_u32_digits(&b[5..7])?,
        parse_u32_digits(&b[8..10])?,
    );
    let (hour, minute, second) = (
        parse_u32_digits(&b[11..13])?,
        parse_u32_digits(&b[14..16])?,
        parse_u32_digits(&b[17..19])?,
    );
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let (mut pos, mut nanos) = (19usize, 0i128);
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let mut scale = 100_000_000i128;
        while let Some(&ch) = b.get(pos) {
            if !ch.is_ascii_digit() {
                break;
            }
            if scale == 0 {
                return None;
            }
            nanos += i128::from(ch - b'0') * scale;
            scale /= 10;
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }
    let offset_secs = match b.get(pos..)? {
        [b'Z' | b'z'] => 0i128,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let (tz_h, tz_m) = (
                parse_u32_digits(&[*h1, *h2])?,
                parse_u32_digits(&[*m1, *m2])?,
            );
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            let total = i128::from(tz_h) * 3600 + i128::from(tz_m) * 60;
            if *sign == b'+' {
                total
            } else {
                -total
            }
        }
        _ => return None,
    };
    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let local_secs = i128::from(days) * 86_400
        + i128::from(hour) * 3600
        + i128::from(minute) * 60
        + i128::from(second);
    Some((local_secs - offset_secs) * NANOS_PER_SEC + nanos)
}

fn parse_u32_digits(slice: &[u8]) -> Option<u32> {
    let mut acc = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    (!slice.is_empty()).then_some(acc)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant 公历转 UNIX 纪元天数纯整数算法（零浮点、零 `as` 转换）。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rfc3339_handles_offsets_millis_and_leap_years() {
        assert_eq!(
            parse_rfc3339_ns("1970-01-01T00:00:00Z"),
            Some(0),
            "UNIX 纪元原点必须解析为 0 ns"
        );
        assert_eq!(
            parse_rfc3339_ns("1970-01-01T00:00:00.123456789Z"),
            Some(123_456_789),
            "9 位纳秒小数秒应精确解析"
        );
        assert_eq!(
            parse_rfc3339_ns("2026-12-10T00:00:00Z"),
            parse_rfc3339_ns("2026-12-10T00:00:00.000Z"),
            "同 UTC 时刻应相等"
        );
        assert_eq!(
            parse_rfc3339_ns("2026-12-10T01:00:00+08:00"),
            parse_rfc3339_ns("2026-12-09T17:00:00Z"),
            "+08:00 偏移换算异常"
        );
        assert_eq!(
            parse_rfc3339_ns("2026-12-09T12:00:00-05:00"),
            parse_rfc3339_ns("2026-12-09T17:00:00Z"),
            "-05:00 偏移换算异常"
        );
        assert!(
            parse_rfc3339_ns("2026-02-29T00:00:00Z").is_none(),
            "非闰年 2 月 29 日须拒绝"
        );
        assert!(
            parse_rfc3339_ns("2024-02-29T00:00:00Z").is_some(),
            "闰年 2 月 29 日应合法"
        );
        assert!(
            parse_rfc3339_ns("2100-02-29T00:00:00Z").is_none(),
            "整百年非 400 倍数 2 月 29 日须拒绝"
        );
        assert!(
            parse_rfc3339_ns("2000-02-29T00:00:00Z").is_some(),
            "400 倍数闰年 2 月 29 日应合法"
        );
    }

    #[test]
    fn parse_rfc3339_rejects_malformed_inputs_and_compares_instants() {
        for bad in [
            "",
            "2026-12-10",
            "2026-12-10T00:00:00",
            "2026-12-10T00:00:00.Z",
            "2026-12-10T00:00:00.1234567890Z",
            "2026-13-01T00:00:00Z",
            "2026-12-10T24:00:00Z",
            "2026-12-10T00:00:00+24:00",
            "2026-12-10T00:00:00+08:60",
        ] {
            assert!(
                parse_rfc3339_ns(bad).is_none(),
                "非法 RFC 3339 字符串 {bad} 必须被拒绝"
            );
        }
        assert!(
            parse_now_arg(" 2026-12-10T00:00:00Z ").is_ok(),
            "合法 --now 应解析成功"
        );
        assert!(
            matches!(
                parse_now_arg("not-a-timestamp"),
                Err(ToolError::InvalidArg(_))
            ),
            "非法 --now 须返回 ToolError::InvalidArg"
        );
        assert!(
            rfc3339_instants_equal("2026-12-10T01:00:00+08:00", "2026-12-09T17:00:00.000Z"),
            "跨时区同一 UTC 时刻应判定相等"
        );
        assert!(
            !rfc3339_instants_equal("2026-12-10T00:00:00Z", "2026-12-10T00:00:01Z"),
            "不同 UTC 时刻应判定不等"
        );
    }
}
