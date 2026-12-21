//! 与输出格式无关的运行诊断。流偏移和字段的消息内偏移分开记录。
use crate::Session;
use packet_model::{DecodedField, Direction, FieldStatus, FlowId};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct StreamIssue {
    pub code: &'static str,
    pub stage: &'static str,
    pub flow_id: u64,
    pub direction: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received: Option<usize>,
    pub reason: String,
}

impl StreamIssue {
    pub(crate) fn new(
        flow: FlowId,
        dir: Direction,
        offset: u64,
        code: &'static str,
        reason: String,
    ) -> Self {
        Self {
            flow_id: flow.0,
            direction: dir.label(),
            stream_offset: Some(offset),
            code,
            stage: match code {
                "gap" | "overflow" | "overlap_mismatch" => "reassembly",
                _ => "framing",
            },
            end_offset: None,
            resume_at: None,
            packet_id: None,
            expected: None,
            received: None,
            reason,
        }
    }

    pub(crate) fn eviction(flow: FlowId) -> Self {
        Self {
            flow_id: flow.0,
            code: "flow_evicted",
            stage: "flow",
            direction: "both",
            stream_offset: None,
            end_offset: None,
            resume_at: None,
            packet_id: None,
            expected: None,
            received: None,
            reason: "活跃流表已满，驱逐最久未活动的连接".into(),
        }
    }

    pub(crate) fn through(mut self, end: u64) -> Self {
        self.end_offset = Some(end);
        self
    }

    pub(crate) fn tail(
        flow: FlowId,
        dir: Direction,
        frame: packet_framing::IncompleteFrame,
    ) -> Self {
        let expected = frame
            .expected
            .map(|n| n.to_string())
            .unwrap_or_else(|| "unknown".into());
        let mut issue = Self::new(
            flow,
            dir,
            frame.stream_offset,
            "incomplete_frame",
            format!("expected={expected} received={}", frame.received),
        );
        issue.expected = frame.expected;
        issue.received = Some(frame.received);
        issue.end_offset = frame.stream_offset.checked_add(frame.received as u64);
        issue
    }
}

/// 只保留前 N 条，避免持续错误流量耗尽历史空间。
pub(crate) struct IssueLog {
    records: Vec<StreamIssue>,
    limit: usize,
    omitted: usize,
}

impl IssueLog {
    pub fn new(limit: usize) -> Self {
        Self {
            records: Vec::new(),
            limit,
            omitted: 0,
        }
    }

    pub fn push(&mut self, issue: StreamIssue) {
        if self.records.len() < self.limit {
            self.records.push(issue);
        } else {
            self.omitted += 1;
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RunSummary<'a> {
    pub packets: usize,
    pub messages: usize,
    pub truncated: usize,
    pub bad_checksum: usize,
    pub partial: usize,
    pub failed: usize,
    pub pending: usize,
    pub skipped_transport: usize,
    pub unmatched_transport: Option<String>,
    pub stream_issues: &'a [StreamIssue],
    pub omitted_stream_issues: usize,
}

impl<'a> RunSummary<'a> {
    pub(crate) fn new(
        session: &Session,
        issues: &'a IssueLog,
        protocol: Option<packet_dsl::Transport>,
        matched: usize,
    ) -> Self {
        let (truncated, bad_checksum, _) = session.issue_stats();
        let packets = session.packet_count();
        Self {
            packets,
            messages: session.message_count(),
            truncated,
            bad_checksum,
            partial: session.counts.partial,
            failed: session.counts.failed,
            pending: session.counts.pending,
            skipped_transport: if protocol.is_some() {
                packets.saturating_sub(matched)
            } else {
                0
            },
            unmatched_transport: protocol
                .filter(|_| packets != 0 && matched == 0)
                .map(|t| t.to_string()),
            stream_issues: &issues.records,
            omitted_stream_issues: issues.omitted,
        }
    }

    pub fn has_errors(&self) -> bool {
        self.truncated + self.bad_checksum + self.partial + self.failed > 0
            || self.unmatched_transport.is_some()
            || self.omitted_stream_issues > 0
            || !self.stream_issues.is_empty()
    }
}

pub(crate) fn has_field_errors(fields: &[DecodedField]) -> bool {
    fields
        .iter()
        .any(|f| f.status != FieldStatus::Ok || has_field_errors(&f.children))
}
