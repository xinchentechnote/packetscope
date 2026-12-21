//! C01–C13：用实际 CLI 读取合成 pcap 并检查 JSON Lines。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use packet_fixtures::{PcapFileWriter, streams};
use packet_model::{LinkType, Timestamp};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};
const CHAT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../protocols/examples/chat.psl"
);
fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_packetscope"));
    command.current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    command
}

fn write_capture(path: &Path, frames: Vec<(u64, Vec<u8>)>) {
    let file = std::fs::File::create(path).unwrap();
    let mut writer = PcapFileWriter::new(file, LinkType::Ethernet, 65535).unwrap();
    for (ts, frame) in frames {
        writer
            .add_packet(&Timestamp::from_unix_micros(ts), &frame)
            .unwrap();
    }
    drop(writer.finish().unwrap());
}

fn invoke(frames: Vec<(u64, Vec<u8>)>, args: &[&str], code: i32) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.pcap");
    write_capture(&path, frames);
    let output = cli()
        .args(args)
        .args(["--format", "json", "-i"])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    output
}

fn run(frames: Vec<(u64, Vec<u8>)>, args: &[&str]) -> Vec<Value> {
    let output = invoke(frames, args, 0);
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn complete_chat_message() {
    let rows = run(streams::chat(), &["analyze", "-p", CHAT]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["status"], "success");
    let body = rows[0]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "json_body")
        .unwrap();
    assert_eq!(body["offset"], 10);
    assert_eq!(body["value"], "{}");
}

fn check_stream(frames: Vec<(u64, Vec<u8>)>, dir: &str, length: u64) {
    let rows = run(frames, &["stream", "--flow-id", "1"]);
    let mut end = 0;
    for row in rows {
        assert_eq!(row["dir"], dir);
        assert_eq!(row["offset"], end);
        end += row["len"].as_u64().unwrap();
    }
    assert_eq!(end, length);
}

#[test]
fn overlapping_fill_is_disjoint() {
    check_stream(streams::overlapping_fill(), "C→S", 6);
}

#[test]
fn reverse_stream_starts_at_syn_ack() {
    check_stream(streams::server_out_of_order(), "S→C", 6);
}

#[test]
fn active_connection_preserves_offsets() {
    check_stream(streams::active_connection(), "C→S", 3);
}

#[test]
fn missing_message_field_is_a_parse_failure() {
    let out = invoke(
        streams::client_segments(&[(0, b"\x06\0\0\0\x01\0")]),
        &["analyze", "-p", CHAT],
        2,
    );
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(row["status"], "failed");
    assert_eq!(row["error"]["stage"], "field");
    assert_eq!(row["error"]["offset"], 6);
}

#[test]
fn bad_business_checksum_retains_field_tree() {
    let mut hb = [0u8; 22];
    hb[0] = 1;
    let out = invoke(
        streams::client_segments(&[(0, &hb)]),
        &["analyze", "-p", "protocols/examples/glse/hb.psl"],
        2,
    );
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(row["status"], "partial");
    assert!(
        row["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["name"] == "sum" && f["status"] == "checksum-mismatch")
    );
}

#[test]
fn truncated_frame_reports_expected_and_received() {
    let out = invoke(
        streams::client_segments(&[(0, &streams::CHAT_FRAME[..9])]),
        &["analyze", "-p", CHAT],
        2,
    );
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("expected=12") && err.contains("received=9"),
        "{err}"
    );
}

#[test]
fn gap_never_silently_drops_the_suffix() {
    let out = invoke(
        streams::client_segments(&[(0, streams::CHAT_FRAME), (24, streams::CHAT_FRAME)]),
        &["analyze", "-p", CHAT],
        2,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("[12,24)") && err.contains("unparsed"), "{err}");
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(row["stream_offset"], 0);
}

#[test]
fn udp_schema_does_not_decode_tcp() {
    let out = invoke(
        streams::chat(),
        &["analyze", "-p", "protocols/examples/glse/md.psl"],
        2,
    );
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("UDP"));
}

#[test]
fn missing_plugin_is_an_execution_error() {
    let out = invoke(
        streams::chat(),
        &["analyze", "-p", "protocols/examples/glse/encrypted.psl"],
        1,
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("glse-aes-framer-v1"));
}

#[test]
fn validate_rejects_forward_length_and_unknown_condition() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("invalid.psl");
    for (fields, name) in [
        ("string body : len(size); u32 size;", "size"),
        ("u8 foo : when(no_such == 1);", "no_such"),
    ] {
        std::fs::write(&path,format!("protocol Demo v1.0.0 {{ transport tcp; endian little; framing fixed {{ len 12; }} message Data {{\n{fields}\n}} }}")).unwrap();
        let out = cli()
            .args(["validate", "--schema"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(name) && err.contains("Data") && err.contains("2:"),
            "{err}"
        );
    }
}

#[test]
fn output_is_atomic_and_matches_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.pcap");
    let output = dir.path().join("out.json");
    write_capture(&input, streams::chat());
    let original = std::fs::read(&input).unwrap();
    for args in [
        vec!["--format", "json"],
        vec!["--format", "text", "-p", CHAT],
    ] {
        let mut cmd = cli();
        cmd.arg("analyze").args(args).arg("-i").arg(&input);
        let expected = cmd.output().unwrap();
        assert!(expected.status.success());
        let actual = cmd.arg("-o").arg(&output).output().unwrap();
        assert!(
            actual.status.success() && actual.stdout.is_empty(),
            "{actual:?}"
        );
        assert_eq!(std::fs::read(&output).unwrap(), expected.stdout);
    }
    for bad in [input.as_path(), dir.path()] {
        let out = cli()
            .args(["analyze", "-i"])
            .arg(&input)
            .arg("-o")
            .arg(bad)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
    }
    assert_eq!(std::fs::read(&input).unwrap(), original);
}

#[test]
fn known_length_skips_damaged_frame_and_preserves_following_message() {
    let suffix = [&b"xx"[..], streams::CHAT_FRAME].concat();
    let out = invoke(
        streams::client_segments(&[(0, &streams::CHAT_FRAME[..5]), (10, &suffix)]),
        &["analyze", "-p", CHAT],
        2,
    );
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(row["stream_offset"], 12);
    assert_eq!(row["status"], "success");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("[5,10)") && err.contains("[10,12)"), "{err}");
}

#[test]
fn mixed_transport_and_handshake_only_are_valid() {
    let udp = packet_fixtures::udp_over_ipv4_over_ethernet(
        [10, 0, 0, 1].into(),
        [10, 0, 0, 2].into(),
        1234,
        8080,
        streams::CHAT_FRAME,
    );
    let mut mixed = streams::chat();
    mixed.push((5, udp.clone()));
    let out = invoke(mixed, &["analyze", "-p", CHAT], 0);
    assert!(String::from_utf8_lossy(&out.stderr).contains("skipped_transport=1"));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["no"],
        1
    );
    let out = invoke(vec![(0, udp)], &["analyze", "-p", CHAT], 2);
    assert!(out.stdout.is_empty() && String::from_utf8_lossy(&out.stderr).contains("TCP"));
    assert!(run(streams::client_segments(&[]), &["analyze", "-p", CHAT]).is_empty());
}

#[test]
fn summary_and_exit_code_agree_and_execution_failures_preserve_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("stream.pcap");
    let target = dir.path().join("report");
    let stats = dir.path().join("summary.json");
    write_capture(
        &input,
        streams::client_segments(&[(0, b"\x06\0\0\0\x01\0\x0c\0\0\0")]),
    );
    let mut cmd = cli();
    cmd.args(["analyze", "-p", CHAT, "-i"])
        .arg(&input)
        .arg("-o")
        .arg(&target);
    let out = cmd.arg("--summary").arg(&stats).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let report = std::fs::read_to_string(&target).unwrap();
    assert!(report.contains("failed") && report.contains("offset=6"));
    let summary: Value = serde_json::from_slice(&std::fs::read(&stats).unwrap()).unwrap();
    assert_eq!(summary["failed"], 1);
    assert_eq!(summary["stream_issues"][0]["code"], "incomplete_frame");
    assert_eq!(summary["stream_issues"][0]["stream_offset"], 6);
    assert_eq!(summary["stream_issues"][0]["expected"], 12);
    assert_eq!(summary["stream_issues"][0]["received"], 4);
    let err = cmd.args(["--format", "csv"]).output().unwrap();
    assert_eq!(err.status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), report);
}

#[test]
fn overlap_is_visible_even_without_protocol_and_duplicates_are_clean() {
    let conflict = invoke(streams::overlapping_fill(), &["analyze"], 2);
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("overlap_mismatch"));
    let rows = run(
        streams::client_segments(&[(0, streams::CHAT_FRAME), (0, streams::CHAT_FRAME)]),
        &["analyze", "-p", CHAT],
    );
    assert_eq!(rows.len(), 1);
}

#[test]
fn output_cannot_overwrite_schema_or_summary() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.pcap");
    let schema = dir.path().join("chat.psl");
    let result = dir.path().join("result");
    let original = std::fs::read(CHAT).unwrap();
    std::fs::write(&schema, &original).unwrap();
    write_capture(&input, streams::chat());
    let mut cmd = cli();
    cmd.args(["analyze", "-i"])
        .arg(&input)
        .arg("-p")
        .arg(&schema);
    let err = cmd.arg("-o").arg(&schema).output().unwrap();
    assert_eq!(err.status.code(), Some(1));
    assert_eq!(std::fs::read(&schema).unwrap(), original);
    let err = cli()
        .args(["analyze", "-i"])
        .arg(&input)
        .arg("-o")
        .arg(&result)
        .arg("--summary")
        .arg(&result)
        .output()
        .unwrap();
    assert_eq!(err.status.code(), Some(1));
    assert!(!result.exists());
}

#[test]
fn nested_protocol_names_and_duplicates_are_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let custom = dir.path().join("schemas");
    let nested = custom.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let path = nested.join("alias.psl");
    std::fs::copy(CHAT, &path).unwrap();
    let input = dir.path().join("input.pcap");
    write_capture(&input, streams::chat());
    let invoke = |args: &[&str]| {
        cli()
            .current_dir(dir.path())
            .args(args)
            .arg("--paths")
            .arg(&custom)
            .output()
            .unwrap()
    };
    let list = invoke(&["protocols"]);
    assert!(list.status.success());
    assert!(String::from_utf8_lossy(&list.stdout).contains("CHAT"));
    let run = |name: &str| {
        invoke(&[
            "analyze",
            "-i",
            "input.pcap",
            "-p",
            name,
            "--format",
            "json",
        ])
    };
    for name in ["chat", "CHAT", "alias"] {
        let out = run(name);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["status"],
            "success"
        );
    }
    std::fs::copy(CHAT, custom.join("another.psl")).unwrap();
    assert_eq!(invoke(&["protocols"]).status.code(), Some(2));
    assert_eq!(run("CHAT").status.code(), Some(1));
    assert!(run(path.to_str().unwrap()).status.success());
}

#[test]
fn config_limits_reach_the_reassembler() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.pcap");
    write_capture(&input, streams::overlapping_fill());
    let config = dir.path().join("options.toml");
    std::fs::write(&config, "reassembly_pending_limit_bytes = 1\n").unwrap();
    let out = cli()
        .arg("--config")
        .arg(&config)
        .args(["analyze", "-i"])
        .arg(input)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("overflow"));
}

#[test]
fn json_keeps_coarse_span_and_exports_exact_frame_sources() {
    let data = streams::CHAT_FRAME;
    let frames = streams::client_segments(&[(0, &data[..11]), (11, &data[11..])]);
    let rows = run(frames, &["analyze", "-p", CHAT]);
    assert_eq!(rows[0]["protocol_version"], "v0.1.0");
    assert_eq!(rows[0]["source_packets"], serde_json::json!([2, 3]));
    assert_eq!(
        rows[0]["source_spans"],
        serde_json::json!([
            {"packet_id": 2, "packet_offset": 54, "stream_offset": 0, "length": 11},
            {"packet_id": 3, "packet_offset": 54, "stream_offset": 11, "length": 1}
        ])
    );
    let chunks = run(streams::overlapping_fill(), &["stream", "--flow-id", "1"]);
    assert_eq!(chunks[0]["packet_id"], 3);
    assert_eq!(chunks[0]["packet_offset"], 54);
    assert_eq!(chunks[1]["packet_id"], 2);
}

#[test]
fn streaming_matches_full_output_diagnostics_and_exit_codes() {
    let data = streams::CHAT_FRAME;
    let tail = [&data[9..], data].concat();
    let mut checksum = [0u8; 22];
    checksum[0] = 1;
    let cases = [
        (streams::chat(), None),
        (
            streams::client_segments(&[(0, &data[..5]), (5, &[&data[5..], data].concat())]),
            Some(CHAT),
        ),
        (
            streams::client_segments(&[(5, &data[5..]), (0, &data[..5])]),
            Some(CHAT),
        ),
        (
            streams::client_segments(&[(0, &data[..6]), (9, &tail)]),
            Some(CHAT),
        ),
        (streams::client_segments(&[(0, &data[..9])]), Some(CHAT)),
        (
            streams::client_segments(&[(0, b"\x06\0\0\0\x01\0")]),
            Some(CHAT),
        ),
        (
            streams::client_segments(&[(0, &checksum)]),
            Some("protocols/examples/glse/hb.psl"),
        ),
        (streams::chat(), Some("protocols/examples/glse/md.psl")),
        (Vec::new(), Some(CHAT)),
    ];
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.pcap");
    let summary = dir.path().join("summary.json");
    for (frames, schema) in cases {
        write_capture(&input, frames);
        let mut command = cli();
        command
            .args(["analyze", "--format", "json", "-i"])
            .arg(&input)
            .arg("--summary")
            .arg(&summary);
        if let Some(path) = schema {
            command.args(["-p", path]);
        }
        let stream = command.output().unwrap();
        assert!(matches!(stream.status.code(), Some(0 | 2)), "{stream:?}");
        let stats = std::fs::read(&summary).unwrap();
        let full = command.arg("--retain-all").output().unwrap();
        assert_eq!(stream.status.code(), full.status.code());
        assert_eq!(stream.stdout, full.stdout);
        assert_eq!(stream.stderr, full.stderr);
        assert_eq!(stats, std::fs::read(&summary).unwrap());
    }
}

#[test]
fn streaming_read_error_preserves_previous_files() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("truncated.pcap");
    let result = dir.path().join("result.jsonl");
    let summary = dir.path().join("summary.json");
    write_capture(&input, streams::chat());
    let mut input_file = std::fs::OpenOptions::new()
        .append(true)
        .open(&input)
        .unwrap();
    input_file.write_all(&[1, 2, 3]).unwrap();
    drop(input_file);
    for path in [&result, &summary] {
        std::fs::write(path, b"previous").unwrap();
    }
    let out = cli()
        .args(["analyze", "--format", "json", "-p", CHAT, "-i"])
        .arg(input)
        .arg("-o")
        .arg(&result)
        .arg("--summary")
        .arg(&summary)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    for path in [result, summary] {
        assert_eq!(std::fs::read(path).unwrap(), b"previous");
    }
}

#[test]
fn cli_diagnostic_limit_does_not_turn_an_incomplete_stream_into_success() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("limits.toml");
    std::fs::write(&config, "max_stream_issues = 0\nmax_buffered_bytes = 1\n").unwrap();
    let summary = dir.path().join("summary.json");
    let result = invoke(
        streams::client_segments(&[(0, &streams::CHAT_FRAME[..5])]),
        &[
            "analyze",
            "-p",
            CHAT,
            "--config",
            config.to_str().unwrap(),
            "--summary",
            summary.to_str().unwrap(),
        ],
        2,
    );
    let stats: Value = serde_json::from_slice(&std::fs::read(summary).unwrap()).unwrap();
    assert_eq!(stats["omitted_stream_issues"], 2);
    assert!(stats["stream_issues"].as_array().unwrap().is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("stream_issues=2"));
}

// Independent wire fixtures. These run in CI without gt-auto or capture privileges.
fn exchange_frame(protocol: &str, code: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = code.to_be_bytes().to_vec();
    if protocol == "SSE_BIN" {
        bytes.extend_from_slice(&0x0102030405060708_u64.to_be_bytes());
    }
    bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
    bytes.extend_from_slice(body);
    let sum = bytes.iter().map(|b| u32::from(*b)).sum::<u32>() % 256;
    bytes.extend_from_slice(&sum.to_be_bytes());
    bytes
}

#[test]
fn exchange_frames_survive_split_header_body_and_coalesced_unknown() {
    for (protocol, open, heartbeat, head) in [("SSE_BIN", 209, 33, 16), ("SZSE_BIN", 6, 3, 8)] {
        let state = exchange_frame(protocol, open, &[0, 1, 0, 2]);
        let unknown = exchange_frame(protocol, 987654, b"opaque");
        let empty = exchange_frame(protocol, heartbeat, &[]);
        let bytes = [&state[..], &unknown, &empty].concat();
        let frames = streams::client_segments(&[
            (0, &bytes[..3]),
            (3, &bytes[3..head + 1]),
            ((head + 1) as u32, &bytes[head + 1..]),
        ]);
        let rows = run(frames, &["analyze", "-p", protocol]);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["source_spans"].as_array().unwrap().len(), 3);
        assert_eq!(rows[0]["message_type"], open);
        assert_eq!(rows[0]["frame_len"], state.len());
        assert_eq!(rows[1]["type_name"], "Unknown");
        assert_eq!(
            rows[1]["fields"].as_array().unwrap().last().unwrap()["name"],
            "payload"
        );
        assert_eq!(rows[2]["type_name"], "Heartbeat");
        assert_eq!(rows[2]["stream_offset"], state.len() + unknown.len());
        assert_eq!(rows[2]["frame_len"], head + 4);
    }
}

#[test]
fn exchange_rejects_corrupt_checksum_truncation_and_oversize() {
    for (protocol, heartbeat, head) in [("SSE_BIN", 33, 16), ("SZSE_BIN", 3, 8)] {
        let args = ["analyze", "-p", protocol];
        let mut frame = exchange_frame(protocol, heartbeat, &[]);
        // Corrupt only the high byte. Comparing just the low byte would accept this.
        frame[head] = 1;
        let out = invoke(streams::client_segments(&[(0, &frame)]), &args, 2);
        let row: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(row["status"], "partial");
        let tail = row["fields"].as_array().unwrap().last().unwrap();
        assert_eq!(tail["status"], "checksum-mismatch");
        assert_eq!(tail["offset"], head);
        assert_eq!(tail["length"], 4);

        frame.pop();
        let out = invoke(streams::client_segments(&[(0, &frame)]), &args, 2);
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains(&format!("expected={}", head + 4)));
        frame[head - 4..head].fill(0xff);
        let out = invoke(streams::client_segments(&[(0, &frame[..head])]), &args, 2);
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn szse_010_extension_is_bounded_and_checked_by_appl_id() {
    for (code, len, appl) in [(100101, 109, 0), (200102, 199, 12)] {
        let mut body = vec![b' '; len];
        body[appl..appl + 3].copy_from_slice(b"010");
        body[len - 20..len - 12].copy_from_slice(&(-12345_i64).to_be_bytes());
        let good = exchange_frame("SZSE_BIN", code, &body);
        let args = ["analyze", "-p", "SZSE_BIN"];
        let rows = run(streams::client_segments(&[(0, &good)]), &args);
        let ext = rows[0]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == "ApplExtend")
            .unwrap();
        assert_eq!(ext["length"], 20);
        assert_eq!(ext["offset"], len + 8 - 20);
        assert_eq!(ext["children"][0]["value"], -12345);

        body[appl..appl + 3].copy_from_slice(b"020");
        let other = exchange_frame("SZSE_BIN", code, &body);
        let out = invoke(streams::client_segments(&[(0, &other)]), &args, 2);
        let row: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(row["status"], "partial");
        let fields = row["fields"].as_array().unwrap();
        assert!(
            fields
                .iter()
                .any(|f| f["name"] == "ApplID" && f["status"] == "invalid")
        );
        assert_eq!(fields.last().unwrap()["status"], "ok");
    }
}
