//! 六种 Framer 实现（docs/architecture.md §7.2 / psl-spec §4）。
//!
//! 每种 Framer 消费 [`StreamAssembler`] 的连续流数据，识别消息边界：
//! - [`LengthPrefixFramer`]：前缀（具名字段）声明帧长；includes_header 语义
//!   按 psl-spec §4；畸形长度触发逐字节重同步（防内存放大）；
//! - [`FixedFramer`]：定长切帧；
//! - [`DelimiterFramer`]：尾部定界（keep 语义）；
//! - [`HeaderCalcFramer`]：静态头 + 表达式求值（`LenExpr` 字段引用按
//!   header 内静态偏移读取）；
//! - [`PerDatagramFramer`]：一数据报一消息（UDP）；
//! - 自定义 Framing：`CustomFramer` 由注册表构造（P6 插件接口）。

use bytes::Bytes;

use packet_model::{Endian, PacketSpan};

use crate::assembler::StreamAssembler;
use crate::framer::{FramedMessage, GapSpan, IncompleteFrame, MessageFramer, ResyncAction};
use crate::spec::{FramingError, FramingSpec, LenExpr, LenWidth};

/// 逐字节重同步的扫描上限（防 CPU 放大）。
const RESYNC_SCAN_LIMIT: usize = 1 << 20;

/// 长度前缀 Framer。
pub struct LengthPrefixFramer {
    asm: StreamAssembler,
    prefix_offset: u32,
    len_bytes: LenWidth,
    endian: Endian,
    includes_header: bool,
    min_len: u32,
}

impl LengthPrefixFramer {
    pub fn new(
        prefix_offset: u32,
        len_bytes: LenWidth,
        endian: Endian,
        includes_header: bool,
        min_len: u32,
        max_len: u32,
    ) -> Self {
        Self {
            asm: StreamAssembler::new(max_len),
            prefix_offset,
            len_bytes,
            endian,
            includes_header,
            min_len: min_len.max(prefix_offset + len_bytes.bytes() as u32),
        }
    }

    /// 从缓冲读前缀值。
    fn read_prefix(&self, buf: &[u8]) -> Option<u64> {
        let start = self.prefix_offset as usize;
        let width = self.len_bytes.bytes() as usize;
        if buf.len() < start + width {
            return None;
        }
        let slice = &buf[start..start + width];
        let v = match self.len_bytes {
            LenWidth::U8 => u64::from(slice[0]),
            LenWidth::U16 => {
                let a = [slice[0], slice[1]];
                match self.endian {
                    Endian::Big => u64::from(u16::from_be_bytes(a)),
                    Endian::Little => u64::from(u16::from_le_bytes(a)),
                }
            }
            LenWidth::U32 => {
                let a = [slice[0], slice[1], slice[2], slice[3]];
                match self.endian {
                    Endian::Big => u64::from(u32::from_be_bytes(a)),
                    Endian::Little => u64::from(u32::from_le_bytes(a)),
                }
            }
            LenWidth::U64 => {
                let mut a = [0u8; 8];
                a.copy_from_slice(slice);
                match self.endian {
                    Endian::Big => u64::from_be_bytes(a),
                    Endian::Little => u64::from_le_bytes(a),
                }
            }
        };
        Some(v)
    }

    /// 当前可切出的帧长（含卫兵判定）。
    /// `Err(())` = 畸形前缀（长度越界 / 卫兵失败）→ 重同步。
    fn next_frame_len(&self, buf: &[u8]) -> Option<Result<usize, ()>> {
        let prefix = self.read_prefix(buf)?;
        let total = if self.includes_header {
            prefix
        } else {
            // 前缀值 = 前缀之外的长度：帧长 = 前缀偏移 + 前缀宽 + 值
            prefix
                .saturating_add(u64::from(self.prefix_offset))
                .saturating_add(u64::from(self.len_bytes.bytes()))
        };
        if total < u64::from(self.min_len) || total > u64::from(self.asm.max_frame_len) {
            return Some(Err(()));
        }
        Some(Ok(usize::try_from(total).unwrap_or(usize::MAX)))
    }
}

impl MessageFramer for LengthPrefixFramer {
    fn on_data_at(
        &mut self,
        data: &Bytes,
        at: u64,
        span: PacketSpan,
        origin: Option<packet_model::PacketOrigin>,
        out: &mut Vec<FramedMessage>,
    ) {
        if !self.asm.push_at(at, data, span, origin) {
            return;
        }
        loop {
            let buf = self.asm.buffered();
            match self.next_frame_len(buf) {
                None => break, // 前缀未齐
                Some(Err(())) => {
                    // 畸形前缀：丢 1 字节重同步（扫描上限防 CPU 放大）
                    if buf.len() > RESYNC_SCAN_LIMIT {
                        self.asm.discard(buf.len());
                        break;
                    }
                    self.asm.discard(1);
                }
                Some(Ok(total)) => {
                    if buf.len() < total {
                        break; // 帧体未齐
                    }
                    let frame = self.asm.emit_frame(total);
                    out.push(frame);
                }
            }
        }
    }

    fn incomplete(&self) -> Option<IncompleteFrame> {
        self.asm.incomplete(
            self.next_frame_len(self.asm.buffered())
                .and_then(Result::ok),
        )
    }

    fn finish(&mut self) -> Option<IncompleteFrame> {
        let tail = self.incomplete();
        self.asm.reset();
        tail
    }

    fn buffer_usage(&self) -> packet_model::BufferUsage {
        self.asm.buffer_usage()
    }

    fn take_discarded(&mut self) -> usize {
        self.asm.take_discarded()
    }

    fn on_gap(&mut self, gap: GapSpan, abandoned: bool) -> ResyncAction {
        if !abandoned {
            return ResyncAction::Wait;
        }
        let boundary = self
            .incomplete()
            .and_then(|frame| frame.stream_offset.checked_add(frame.expected? as u64));
        if let Some(at) = boundary.filter(|&at| at >= gap.to) {
            self.asm.reset_at(at);
            ResyncAction::SkipTo { at }
        } else {
            self.asm.reset_at(gap.to);
            ResyncAction::Stop
        }
    }
}

/// 定长 Framer。
pub struct FixedFramer {
    asm: StreamAssembler,
    len: u32,
}

impl FixedFramer {
    pub fn new(len: u32) -> Self {
        Self {
            asm: StreamAssembler::new(len.max(1)),
            len: len.max(1),
        }
    }

    /// 装配缓冲字节数（测试用）。
    pub fn buffered_len(&self) -> usize {
        self.asm.buffered_len()
    }
}

impl MessageFramer for FixedFramer {
    fn on_data_at(
        &mut self,
        data: &Bytes,
        at: u64,
        span: PacketSpan,
        origin: Option<packet_model::PacketOrigin>,
        out: &mut Vec<FramedMessage>,
    ) {
        if self.asm.push_at(at, data, span, origin) {
            while self.asm.buffered_len() >= self.len as usize {
                let frame = self.asm.emit_frame(self.len as usize);
                out.push(frame);
            }
        }
    }

    fn incomplete(&self) -> Option<IncompleteFrame> {
        self.asm.incomplete(Some(self.len as usize))
    }

    fn finish(&mut self) -> Option<IncompleteFrame> {
        let tail = self.incomplete();
        self.asm.reset();
        tail
    }

    fn buffer_usage(&self) -> packet_model::BufferUsage {
        self.asm.buffer_usage()
    }

    fn take_discarded(&mut self) -> usize {
        self.asm.take_discarded()
    }

    fn on_gap(&mut self, gap: GapSpan, abandoned: bool) -> ResyncAction {
        if !abandoned {
            return ResyncAction::Wait;
        }
        let width = u64::from(self.len);
        let at = gap.to.div_ceil(width).saturating_mul(width);
        self.asm.reset_at(at);
        ResyncAction::SkipTo { at }
    }
}

/// 分隔符 Framer。
pub struct DelimiterFramer {
    asm: StreamAssembler,
    pattern: Bytes,
    keep: bool,
    scanned_from: usize,
    recovering: bool,
}

impl DelimiterFramer {
    pub fn new(pattern: Bytes, keep: bool, max_len: u32) -> Self {
        Self {
            asm: StreamAssembler::new(max_len),
            pattern,
            keep,
            scanned_from: 0,
            recovering: false,
        }
    }

    /// 在缓冲 [scanned_from, len) 中找 pattern。
    fn find_pattern(&self, buf: &[u8]) -> Option<usize> {
        if self.pattern.is_empty() || buf.len() < self.pattern.len() {
            return None;
        }
        let start = self.scanned_from.min(buf.len());
        for i in start..=(buf.len() - self.pattern.len()) {
            if &buf[i..i + self.pattern.len()] == self.pattern.as_ref() {
                return Some(i);
            }
        }
        None
    }
}

impl MessageFramer for DelimiterFramer {
    fn on_data_at(
        &mut self,
        data: &Bytes,
        at: u64,
        span: PacketSpan,
        origin: Option<packet_model::PacketOrigin>,
        out: &mut Vec<FramedMessage>,
    ) {
        if !self.asm.push_at(at, data, span, origin) {
            return;
        }
        loop {
            let buf = self.asm.buffered();
            match self.find_pattern(buf) {
                Some(pos) => {
                    if self.recovering || pos > self.asm.max_frame_len as usize {
                        self.asm.discard(pos + self.pattern.len());
                        self.scanned_from = 0;
                        self.recovering = false;
                        continue;
                    }
                    let frame_end = if self.keep {
                        pos + self.pattern.len()
                    } else {
                        pos
                    };
                    let frame = self.asm.emit_frame(frame_end);
                    if !self.keep {
                        self.asm.drop_front(self.pattern.len()); // 吞掉分隔符
                    }
                    self.scanned_from = 0;
                    out.push(frame);
                }
                None => {
                    // 记录已扫描位置（避免每字节重复比对）
                    self.scanned_from = buf
                        .len()
                        .saturating_sub(self.pattern.len().saturating_sub(1));
                    if buf.len() > self.asm.max_frame_len as usize {
                        // 超长无定界：全部丢弃重同步
                        self.asm.discard(buf.len());
                        self.recovering = true;
                        self.scanned_from = 0;
                    }
                    break;
                }
            }
        }
    }

    fn incomplete(&self) -> Option<IncompleteFrame> {
        self.asm.incomplete(None)
    }

    fn finish(&mut self) -> Option<IncompleteFrame> {
        let tail = self.incomplete();
        self.asm.reset();
        self.scanned_from = 0;
        self.recovering = false;
        tail
    }

    fn buffer_usage(&self) -> packet_model::BufferUsage {
        self.asm.buffer_usage()
    }

    fn take_discarded(&mut self) -> usize {
        self.asm.take_discarded()
    }

    fn on_gap(&mut self, gap: GapSpan, abandoned: bool) -> ResyncAction {
        if !abandoned {
            return ResyncAction::Wait;
        }
        self.asm.reset_at(gap.to);
        self.scanned_from = 0;
        self.recovering = true;
        ResyncAction::ResyncScan {
            max_bytes: self.asm.max_frame_len as u64,
        }
    }
}

/// 头部计算 Framer：静态头 + 表达式（字段引用按 header 内静态偏移求值）。
pub struct HeaderCalcFramer {
    asm: StreamAssembler,
    header_len: u32,
    expr: LenExpr,
    /// header 内字段静态布局：`(名称, 偏移, 宽度, 大端?)`。
    fields: Vec<(String, u32, u8, bool)>,
}

impl HeaderCalcFramer {
    /// `fields` 由 Schema 编译器提供（header 全定长布局）。
    pub fn new(
        header_len: u32,
        expr: LenExpr,
        max_len: u32,
        fields: Vec<(String, u32, u8, bool)>,
    ) -> Self {
        Self {
            asm: StreamAssembler::new(max_len),
            header_len,
            expr,
            fields,
        }
    }

    fn eval(&self, expr: &LenExpr, buf: &[u8]) -> Option<u64> {
        match expr {
            LenExpr::Const(n) => Some(*n),
            LenExpr::Field(name) => {
                let (_, off, width, big) = self.fields.iter().find(|(n, ..)| n == name)?;
                let start = *off as usize;
                let end = start + *width as usize;
                if buf.len() < end {
                    return None;
                }
                Some(match (*width, *big) {
                    (1, _) => u64::from(buf[start]),
                    (2, true) => u64::from(u16::from_be_bytes([buf[start], buf[start + 1]])),
                    (2, false) => u64::from(u16::from_le_bytes([buf[start], buf[start + 1]])),
                    (4, true) => u64::from(u32::from_be_bytes([
                        buf[start],
                        buf[start + 1],
                        buf[start + 2],
                        buf[start + 3],
                    ])),
                    (4, false) => u64::from(u32::from_le_bytes([
                        buf[start],
                        buf[start + 1],
                        buf[start + 2],
                        buf[start + 3],
                    ])),
                    (8, true) => {
                        let mut a = [0u8; 8];
                        a.copy_from_slice(&buf[start..start + 8]);
                        u64::from_be_bytes(a)
                    }
                    (8, false) => {
                        let mut a = [0u8; 8];
                        a.copy_from_slice(&buf[start..start + 8]);
                        u64::from_le_bytes(a)
                    }
                    _ => None?,
                })
            }
            LenExpr::Add(a, b) => Some(self.eval(a, buf)?.saturating_add(self.eval(b, buf)?)),
            LenExpr::Mul(a, k) => Some(self.eval(a, buf)?.saturating_mul(*k)),
        }
    }
}

impl MessageFramer for HeaderCalcFramer {
    fn on_data_at(
        &mut self,
        data: &Bytes,
        at: u64,
        span: PacketSpan,
        origin: Option<packet_model::PacketOrigin>,
        out: &mut Vec<FramedMessage>,
    ) {
        if !self.asm.push_at(at, data, span, origin) {
            return;
        }
        loop {
            let buf = self.asm.buffered();
            if buf.len() < self.header_len as usize {
                break;
            }
            let Some(total) = self.eval(&self.expr, buf) else {
                break;
            };
            if total == 0
                || total < u64::from(self.header_len)
                || total > u64::from(self.asm.max_frame_len)
            {
                // 畸形：丢 1 字节重同步
                if buf.len() > RESYNC_SCAN_LIMIT {
                    self.asm.discard(buf.len());
                    break;
                }
                self.asm.discard(1);
                continue;
            }
            let total = total as usize;
            if buf.len() < total {
                break;
            }
            let frame = self.asm.emit_frame(total);
            out.push(frame);
        }
    }

    fn incomplete(&self) -> Option<IncompleteFrame> {
        self.asm.incomplete(
            self.eval(&self.expr, self.asm.buffered())
                .filter(|&n| {
                    n >= u64::from(self.header_len) && n <= u64::from(self.asm.max_frame_len)
                })
                .and_then(|n| usize::try_from(n).ok()),
        )
    }

    fn finish(&mut self) -> Option<IncompleteFrame> {
        let tail = self.incomplete();
        self.asm.reset();
        tail
    }

    fn buffer_usage(&self) -> packet_model::BufferUsage {
        self.asm.buffer_usage()
    }

    fn take_discarded(&mut self) -> usize {
        self.asm.take_discarded()
    }

    fn on_gap(&mut self, gap: GapSpan, abandoned: bool) -> ResyncAction {
        if !abandoned {
            return ResyncAction::Wait;
        }
        let boundary = self
            .incomplete()
            .and_then(|frame| frame.stream_offset.checked_add(frame.expected? as u64));
        if let Some(at) = boundary.filter(|&at| at >= gap.to) {
            self.asm.reset_at(at);
            ResyncAction::SkipTo { at }
        } else {
            self.asm.reset_at(gap.to);
            ResyncAction::Stop
        }
    }
}

/// 每数据报一消息（UDP）。
#[derive(Default)]
pub struct PerDatagramFramer;

impl MessageFramer for PerDatagramFramer {
    fn on_data_at(
        &mut self,
        data: &Bytes,
        at: u64,
        span: PacketSpan,
        origin: Option<packet_model::PacketOrigin>,
        out: &mut Vec<FramedMessage>,
    ) {
        out.push(FramedMessage {
            bytes: data.clone(),
            stream_offset: at,
            packets: span,
            timestamp: origin.map(|p| p.timestamp),
            source_spans: crate::framer::source_span(
                span,
                origin.map(|p| p.offset),
                at,
                data.len(),
            )
            .into_iter()
            .collect(),
        });
    }

    fn on_gap(&mut self, _gap: GapSpan, _abandoned: bool) -> ResyncAction {
        ResyncAction::Wait
    }
}

/// 由 [`FramingSpec`] 构造 Framer（工厂）。
pub fn build_framer(spec: &FramingSpec) -> Result<Box<dyn MessageFramer>, FramingError> {
    match spec {
        FramingSpec::LengthPrefix {
            offset,
            len_bytes,
            endian,
            includes_header,
            min_len,
            max_len,
        } => Ok(Box::new(LengthPrefixFramer::new(
            *offset,
            *len_bytes,
            *endian,
            *includes_header,
            *min_len,
            *max_len,
        ))),
        FramingSpec::Fixed { len } => Ok(Box::new(FixedFramer::new(*len))),
        FramingSpec::Delimiter {
            pattern,
            keep,
            max_len,
        } => Ok(Box::new(DelimiterFramer::new(
            pattern.clone(),
            *keep,
            *max_len,
        ))),
        FramingSpec::HeaderCalc {
            header_len,
            expr,
            max_len,
        } => {
            // 字段静态布局由 Schema 编译器注入（P4：从 packet-parser 传入；
            // 独立使用时空布局——Field 引用求值失败即等待）
            Ok(Box::new(HeaderCalcFramer::new(
                *header_len,
                expr.clone(),
                *max_len,
                Vec::new(),
            )))
        }
        FramingSpec::PerDatagram => Ok(Box::new(PerDatagramFramer)),
        FramingSpec::Custom { impl_id } => Err(FramingError::Unsupported(format!(
            "自定义 Framer '{impl_id}' 未注册（插件接口在 Phase 6 提供）"
        ))),
    }
}

/// 供 packet-parser 传入静态布局的 HeaderCalc 构造（完整形态）。
pub fn build_header_calc_framer(
    header_len: u32,
    expr: LenExpr,
    max_len: u32,
    fields: Vec<(String, u32, u8, bool)>,
) -> HeaderCalcFramer {
    HeaderCalcFramer::new(header_len, expr, max_len, fields)
}
