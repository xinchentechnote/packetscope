//! TCP 序列号数学。
//!
//! 所有序列号比较都基于 wrapping 差值按 `i32` 解释，
//! 序列号回绕（wrap-around）由此自动正确处理。
//!
//! 前提（RFC 1323 同源）：任一时刻未确认窗口 < 2³¹ 字节。
//! 实际抓包环境中远达不到该窗口；超大窗口场景由
//! [`crate::ReassemblyConfig::pending_limit_bytes`] 上限兜底。

/// `a` 相对 `b` 的有符号偏移（字节）。
///
/// - `0`：`a` 恰好是期待的下一个序列号（顺序数据）；
/// - `> 0`：`a` 在前方（乱序 / gap 之后）；
/// - `< 0`：`a` 已过去（重传 / 重叠）。
#[must_use]
pub const fn seq_delta(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_segment_has_zero_delta() {
        assert_eq!(seq_delta(100, 100), 0);
    }

    #[test]
    fn ahead_and_behind() {
        // a 在 b 前方 5 字节
        assert_eq!(seq_delta(105, 100), 5);
        // a 落后 b 5 字节（重传场景）
        assert_eq!(seq_delta(100, 105), -5);
    }

    #[test]
    fn wraparound_forward_and_backward() {
        // 0xFFFFFFF0 → 0x10：跨越 2³² 边界前进 32 字节
        assert_eq!(seq_delta(0x10, 0xFFFF_FFF0), 32);
        // 反向：回绕后退 32 字节
        assert_eq!(seq_delta(0xFFFF_FFF0, 0x10), -32);
        // 从最大值 +1 步进
        assert_eq!(seq_delta(0, u32::MAX), 1);
        assert_eq!(seq_delta(1, u32::MAX), 2);
        assert_eq!(seq_delta(u32::MAX, 0), -1);
    }

    #[test]
    fn midpoint_of_window_is_positive() {
        // 窗口一半（2³⁰ 字节）以内视为"前方"
        assert_eq!(seq_delta(0x4000_0000, 0), 0x4000_0000);
        // 超过窗口一半即歧义区间：按 i32 语义落到负值
        assert_eq!(seq_delta(0x8000_0000, 0), i32::MIN);
    }
}
