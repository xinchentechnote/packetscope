//! 捕获时间戳。
//!
//! 统一换算为「自 Unix 纪元起的纳秒数」。u64 纳秒上限为公元 2554 年，
//! 覆盖 pcap 时间戳（秒字段为 u32，上限 2106 年）的全部范围。
//! `resolution` 保留来源精度，用于展示（避免把秒级精度显示成纳秒级）。

use std::fmt;
use std::time::Duration;

/// 时间戳的来源精度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimestampResolution {
    /// 秒级。
    Seconds,
    /// 毫秒级。
    Millis,
    /// 微秒级（经典 pcap 文件的默认精度）。
    Micros,
    /// 纳秒级（pcap 的纳秒魔数变体 / pcapng 高精度块）。
    Nanos,
    /// 未知精度，按微秒处理。
    Unknown,
}

/// 自 Unix 纪元（1970-01-01T00:00:00Z）起的纳秒数 + 来源精度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    nanos: u64,
    resolution: TimestampResolution,
}

impl Timestamp {
    /// Unix 纪元。
    pub const UNIX_EPOCH: Self = Self {
        nanos: 0,
        resolution: TimestampResolution::Unknown,
    };

    /// 由整秒构造。
    pub const fn from_unix_secs(sec: u64) -> Self {
        Self {
            nanos: sec.saturating_mul(1_000_000_000),
            resolution: TimestampResolution::Seconds,
        }
    }

    /// 由整毫秒构造。
    pub const fn from_unix_millis(millis: u64) -> Self {
        Self {
            nanos: millis.saturating_mul(1_000_000),
            resolution: TimestampResolution::Millis,
        }
    }

    /// 由整微秒构造。
    pub const fn from_unix_micros(micros: u64) -> Self {
        Self {
            nanos: micros.saturating_mul(1_000),
            resolution: TimestampResolution::Micros,
        }
    }

    /// 由整纳秒构造。
    pub const fn from_unix_nanos(nanos: u64) -> Self {
        Self {
            nanos,
            resolution: TimestampResolution::Nanos,
        }
    }

    /// 由 pcap 风格的 `ts_sec + ts_frac` 构造，`frac` 的单位由 `resolution` 决定。
    ///
    /// 任意输入都不 panic：溢出时饱和到 `u64::MAX`。
    pub fn from_unix_parts(sec: u64, frac: u64, resolution: TimestampResolution) -> Self {
        let frac_nanos = match resolution {
            TimestampResolution::Seconds => frac.saturating_mul(1_000_000_000),
            TimestampResolution::Millis => frac.saturating_mul(1_000_000),
            TimestampResolution::Micros | TimestampResolution::Unknown => {
                frac.saturating_mul(1_000)
            }
            TimestampResolution::Nanos => frac,
        };
        let total = sec as u128 * 1_000_000_000 + frac_nanos as u128;
        Self {
            nanos: u64::try_from(total).unwrap_or(u64::MAX),
            resolution,
        }
    }

    /// 总纳秒数。
    pub const fn as_nanos(&self) -> u64 {
        self.nanos
    }

    /// 来源精度。
    pub const fn resolution(&self) -> TimestampResolution {
        self.resolution
    }

    /// 距另一时间戳的时长（有符号语义，自身在后则为正）。
    pub fn duration_since(&self, earlier: Self) -> Duration {
        Duration::from_nanos(self.nanos.saturating_sub(earlier.nanos))
    }

    /// 分解为公历日期时间，用于 GUI 时间列与 [`std::fmt::Display`]。
    pub fn to_civil(&self) -> CivilTime {
        let secs = (self.nanos / 1_000_000_000) as i64;
        let subsec_nanos = (self.nanos % 1_000_000_000) as u32;
        let days = secs.div_euclid(86_400);
        let secs_of_day = secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        CivilTime {
            year,
            month,
            day,
            hour: (secs_of_day / 3600) as u32,
            minute: (secs_of_day % 3600 / 60) as u32,
            second: (secs_of_day % 60) as u32,
            subsec_nanos,
        }
    }
}

/// 公历日期时间分解结果（UTC）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CivilTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub subsec_nanos: u32,
}

/// 公民历算法：自 1970-01-01 的天数 → (年, 月, 日)。
/// Howard Hinnant 的公版算法（`days_from_civil` 的逆），精确覆盖整个公历。
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = self.to_civil();
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            c.year, c.month, c.day, c.hour, c.minute, c.second
        )?;
        let subsec_digits = match self.resolution {
            TimestampResolution::Seconds => 0,
            TimestampResolution::Millis => 3,
            TimestampResolution::Micros | TimestampResolution::Unknown => 6,
            TimestampResolution::Nanos => 9,
        };
        if subsec_digits > 0 {
            let scale = 10_u64.pow(9 - subsec_digits as u32);
            let scaled = (self.nanos % 1_000_000_000) / scale;
            write!(f, ".{scaled:0width$}", width = subsec_digits as usize)?;
        }
        f.write_str("Z")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_displays_correctly() {
        assert_eq!(
            Timestamp::from_unix_secs(0).to_string(),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(Timestamp::UNIX_EPOCH.as_nanos(), 0);
    }

    #[test]
    fn known_dates_decompose_correctly() {
        // 2000-01-01T00:00:00Z = 946684800（常用基准值）
        assert_eq!(
            Timestamp::from_unix_secs(946_684_800).to_civil(),
            CivilTime {
                year: 2000,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
                subsec_nanos: 0
            }
        );
        // 2000-02-29（闰年边界）= 2000-01-01 + 31d + 28d
        let feb29 = 946_684_800 + (31 + 28) * 86_400;
        let c = Timestamp::from_unix_secs(feb29).to_civil();
        assert_eq!((c.year, c.month, c.day), (2000, 2, 29));
        // 2000-03-01 紧随其后（平年 2 月只有 28 天）
        let mar1 = feb29 + 86_400;
        let c = Timestamp::from_unix_secs(mar1).to_civil();
        assert_eq!((c.year, c.month, c.day), (2000, 3, 1));
    }

    #[test]
    fn parts_and_precision_are_consistent() {
        let a = Timestamp::from_unix_micros(1_500_000);
        let b = Timestamp::from_unix_parts(1, 500_000, TimestampResolution::Micros);
        assert_eq!(a, b);
        assert_eq!(a.to_string(), "1970-01-01T00:00:01.500000Z");
        assert_eq!(b.as_nanos(), 1_500_000_000);

        // 毫秒精度显示 3 位
        let ms = Timestamp::from_unix_millis(1_500);
        assert_eq!(ms.to_string(), "1970-01-01T00:00:01.500Z");

        // 跨精度比较：比较语义只看纳秒数
        let later = Timestamp::from_unix_secs(2);
        assert!(later > a);
        assert_eq!(a.duration_since(Timestamp::UNIX_EPOCH).as_millis(), 1_500);
    }

    #[test]
    fn malicious_parts_saturate_instead_of_panicking() {
        let t = Timestamp::from_unix_parts(u64::MAX, u64::MAX, TimestampResolution::Nanos);
        assert_eq!(t.as_nanos(), u64::MAX);
        // 饱和后仍可显示（不 panic）
        let _ = t.to_string();
    }
}
