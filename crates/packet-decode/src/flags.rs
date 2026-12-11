//! TCP 标志位。

use std::fmt;

/// TCP 头部 flags 字段（8 位）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
}

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;

    /// 由 flags 字节构造。
    pub const fn from_bits(bits: u8) -> Self {
        Self {
            fin: bits & Self::FIN != 0,
            syn: bits & Self::SYN != 0,
            rst: bits & Self::RST != 0,
            psh: bits & Self::PSH != 0,
            ack: bits & Self::ACK != 0,
            urg: bits & Self::URG != 0,
            ece: bits & Self::ECE != 0,
            cwr: bits & Self::CWR != 0,
        }
    }

    /// 还原为 flags 字节。
    pub const fn bits(self) -> u8 {
        let mut bits = 0u8;
        if self.fin {
            bits |= Self::FIN;
        }
        if self.syn {
            bits |= Self::SYN;
        }
        if self.rst {
            bits |= Self::RST;
        }
        if self.psh {
            bits |= Self::PSH;
        }
        if self.ack {
            bits |= Self::ACK;
        }
        if self.urg {
            bits |= Self::URG;
        }
        if self.ece {
            bits |= Self::ECE;
        }
        if self.cwr {
            bits |= Self::CWR;
        }
        bits
    }

    /// 是否 SYN（无 ACK）。
    pub const fn is_syn(self) -> bool {
        self.syn && !self.ack
    }

    /// 是否 SYN+ACK（握手第二包）。
    pub const fn is_syn_ack(self) -> bool {
        self.syn && self.ack
    }

    /// 是否纯 ACK（无 SYN/FIN/RST）。
    pub const fn is_pure_ack(self) -> bool {
        self.ack && !self.syn && !self.fin && !self.rst
    }
}

impl fmt::Display for TcpFlags {
    /// Wireshark 风格：按 F S R P A U E C 顺序，未置位显示 `.`。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (set, ch) in [
            (self.fin, 'F'),
            (self.syn, 'S'),
            (self.rst, 'R'),
            (self.psh, 'P'),
            (self.ack, 'A'),
            (self.urg, 'U'),
            (self.ece, 'E'),
            (self.cwr, 'C'),
        ] {
            if set {
                f.write_fmt(format_args!("{ch}"))?;
            } else {
                f.write_str(".")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_parsing_and_roundtrip() {
        // SYN+ACK = 0x12
        let flags = TcpFlags::from_bits(0x12);
        assert!(flags.syn && flags.ack);
        assert!(flags.is_syn_ack());
        assert!(!flags.is_syn());
        assert_eq!(flags.to_string(), ".S..A...");
        assert_eq!(flags.bits(), 0x12);

        // 全零 → 纯零
        assert_eq!(TcpFlags::from_bits(0x00).to_string(), "........");

        // PSH+ACK = 0x18
        let flags = TcpFlags::from_bits(0x18);
        assert_eq!(flags.to_string(), "...PA...");
        assert_eq!(flags.bits(), 0x18);

        // 纯 ACK
        assert!(TcpFlags::from_bits(0x10).is_pure_ack());
        assert!(!TcpFlags::from_bits(0x11).is_pure_ack()); // FIN+ACK
    }
}
