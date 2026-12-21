"""启动 PacketScope 回环抓包，运行 gt-auto 沪深用例并校验抓包结果。"""
import argparse
import csv
import json
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "tests" / "gt-auto"
INTERFACE = "lo0" if sys.platform == "darwin" else "lo"


# Wire layout is checked independently of the gt-auto input.
LAYOUT = {
    "sse": [(40, "Logon", 102), (209, "PlatformState", 24), (33, "Heartbeat", 20),
            (58, "NewOrderSingle", 145), (32, "Confirm", 233)],
    "szse": [(1, "Logon", 104), (6, "PlatformStateInfo", 16), (3, "Heartbeat", 12),
             (100101, "NewOrder", 121), (200102, "ExecutionConfirm", 211)],
}
INTEGER_FIELDS = {
    "HeartBtInt", "HeartBtint", "TradeDate", "QSize", "PlatformID", "PlatformState",
    "Price", "OrderQty", "OwnerType", "TransactTime", "BizID", "ReportIndex",
    "LeavesQty", "SetID", "PartitionNo",
}


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream, skipinitialspace=True, strict=True))


def load_case(directory, market):
    # Keep the case and data sheets together. gt-auto resolves test_data beside the case.
    for source in (CASES / market).glob("*.csv"):
        shutil.copyfile(source, directory / source.name)
    case_path = directory / f"{market}_test_case.csv"
    rows = read_csv(case_path)
    assert [s["case_id"] for s in rows if s["case_id"]] == [market], case_path
    steps = {s["step_id"]: s for s in rows}
    assert len(steps) == len(rows) == 8, case_path
    frames = []
    for code, name, length in LAYOUT[market]:
        # The TGW automatically replies to Logon, so Open has only a Receive step.
        action = "Receive" if name in ("PlatformState", "PlatformStateInfo") else "Send"
        step = steps[action + name]
        assert step["action_type"] == action and int(step["msg_type"]) == code, step["step_id"]
        sheet = read_csv(directory / (step["test_data"] + ".csv"))
        data, = [row for row in sheet if row["StepId"] == step["step_id"]]
        expected = {k: int(v) if k in INTEGER_FIELDS else v
                    for k, v in data.items() if k != "StepId"}
        frames.append((code, name, length, expected))
    return case_path, frames


def prepare_config(directory, market, port):
    source = CASES / market / f"gw-auto-{market}.toml"
    # Change only the two IPv6 loopback endpoints in the run copy.
    config, count = re.subn(
        r'(?m)^((?:listen_address|server_address)\s*=\s*"\[::1\]:)\d+"',
        lambda match: f'{match[1]}{port}"', source.read_text(encoding="utf-8"))
    if count != 2:
        raise ValueError(f"Expected two IPv6 loopback endpoints in {source}")
    (directory / "config.toml").write_text(config, encoding="utf-8")


def capture(binary, gt, directory, schema, port, case_path):
    path = directory / "wire.pcap"
    print(f"[{directory.name}] 启动抓包，接口 {INTERFACE}，地址 [::1]:{port}")
    bpf = f"tcp and src host ::1 and dst host ::1 and port {port}"
    messages = directory / "messages.jsonl"
    args = [binary, "capture", "-i", INTERFACE, "-f", bpf, "--psl", schema,
            "--format", "text", "--show-fields", "--jsonl", messages,
            "-o", path, "--duration", "30"]
    with (directory / "capture.log").open("w") as log, subprocess.Popen(
            args, stderr=log) as proc:
        try:
            deadline = time.monotonic() + 5
            # PacketScope opens libpcap and installs the BPF before creating the pcap.
            while True:
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"抓包未就绪，未启动发包。请检查接口权限和 {log.name}")
                if path.exists():
                    break
                time.sleep(0.02)
            print(f"[{directory.name}] 抓包已就绪，启动 gt-auto 执行 {case_path.name}")
            with (directory / "gt-auto.log").open("w") as sender:
                try:
                    subprocess.run([gt, "--config", "config.toml", "--casePath", case_path,
                                    "--report", "report.json"], cwd=directory, stdout=sender,
                                   stderr=subprocess.STDOUT, check=True, timeout=22)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                    raise RuntimeError(f"gt-auto 执行失败，请查看 {sender.name}") from error
            # Verify delivery before SIGINT. Waiting for process exit would hide buffering.
            deadline = time.monotonic() + 5
            while proc.poll() is None and time.monotonic() < deadline:
                if messages.read_bytes().count(b"\n") >= len(LAYOUT[directory.name]):
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError(f"停止前未收到全部实时消息，请查看 {log.name}")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
    # Exit 2 means the capture is available with diagnostics. Show them before failing.
    if proc.returncode not in (0, 2):
        raise RuntimeError(f"抓包异常结束，请查看 {log.name}")
    print(f"[{directory.name}] 抓包结束，回放 {path} 核对实时结果")
    replay = directory / "replay.jsonl"
    with replay.open("wb") as output:
        analysis = subprocess.run(
            [binary, "analyze", "-i", path, "-p", schema, "--format", "json",
             "--summary", directory / "summary.json"], stdout=output, timeout=10)
    if analysis.returncode not in (0, 2):
        analysis.check_returncode()
    rows = [json.loads(line) for line in messages.read_text(encoding="utf-8").splitlines()]
    text = format_messages(rows, schema.name)
    (directory / "messages.txt").write_text(text, encoding="utf-8")
    if messages.read_bytes() != replay.read_bytes():
        raise RuntimeError(f"实时解析和离线回放不一致，请比较 {messages} 和 {replay}")
    if proc.returncode or analysis.returncode:
        raise RuntimeError(f"抓包或解析存在异常，请查看 {log.name} 和 {directory / 'summary.json'}")
    return rows


def field_values(fields):
    """Keep PSL paths and data types, including leading zeroes in text fields."""
    for field in fields:
        children = field.get("children", [])
        if not children or field["status"] != "ok":
            value = json.dumps(field["value"], ensure_ascii=False)
            item = f"{field['path']}={value}"
            if field["status"] != "ok":
                item += f" [{field['status']} @{field['offset']}]"
                if field.get("message"):
                    item += " " + field["message"]
            elif field["name"] == "Checksum":
                item += " [ok]"
            yield item
        yield from field_values(children)


def format_messages(rows, schema_name):
    lines = [f"\nPSL 解码结果 · {schema_name} · {len(rows)} 条消息"]
    directions = {"C→S": "OMS → TGW", "S→C": "TGW → OMS"}
    for row in rows:
        direction = directions.get(row["direction"], row["direction"])
        packets = ", ".join(dict.fromkeys(str(s["packet_id"]) for s in row["source_spans"]))
        lines.append(f"\n#{row['no']}  {direction}  {row['type_name']} ({row['message_type']})"
                     f"  {row['frame_len']} B  [{row['status']}]")
        lines.append(f"  {row['protocol']} {row['protocol_version']}  {row['timestamp']}"
                     f"  来源包 {packets or '未知'}")
        if "error" in row:
            error = row["error"]
            lines.append(f"  解析失败 [{error['stage']}] @{error['offset']}  {error['message']}")
        line = ""
        for item in field_values(row.get("fields", [])):
            if line and len(line) + len(item) + 2 > 94:
                lines.append(line)
                line = ""
            line += "  " + item
        if line:
            lines.append(line)
    return "\n".join(lines) + "\n\n"


def read_packets(path):
    """PacketScope writes classic little-endian pcap. Packet IDs start at 1."""
    packets = {}
    with path.open("rb") as stream:
        assert stream.read(24)[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
        while header := stream.read(16):
            _, _, size, original = struct.unpack("<IIII", header)
            data = stream.read(size)
            assert len(data) == size == original
            packets[len(packets) + 1] = data
    return packets


def verify(directory, market, frames, rows):
    report = json.loads((directory / "report.json").read_text())
    assert report["summary"] == dict(TotalCases=1, TotalSteps=4, PassedSteps=4, FailedSteps=0)
    case, = report["cases"]
    assert case["passed"] and case["caseId"] == market
    assert [s["stepId"] for s in case["steps"] if s["passed"]] == [
        "Receive" + name for _, name, _, _ in frames[1:]]
    packets = read_packets(directory / "wire.pcap")
    log = (directory / "capture.log").read_text()
    assert (f"delivered={len(packets)} processed={len(packets)} qdrop=0 "
            f"kernel_drop=0 interface_drop=0 flows=1 messages={len(frames)}") in log, log
    summary = json.loads((directory / "summary.json").read_text())
    assert summary["packets"] == len(packets) and summary["messages"] == len(frames)
    for key in ("truncated", "bad_checksum", "partial", "failed", "pending",
                "skipped_transport", "unmatched_transport", "stream_issues", "omitted_stream_issues"):
        assert not summary[key], summary
    assert len(rows) == len(frames) and len({row["flow_id"] for row in rows}) == 1
    offsets = {"C→S": 0, "S→C": 0}
    sse = market == "sse"
    head = 16 if sse else 8
    for i, (row, (code, name, length, expected)) in enumerate(zip(rows, frames)):
        direction = "S→C" if i in (1, 4) else "C→S"
        assert row["protocol"] == market.upper() + "_BIN"
        assert row["protocol_version"] == ("v0.57.0" if sse else "v1.29.0")
        assert row["status"] == "success" and row["direction"] == direction, row
        assert (row["message_type"], row["type_name"], row["frame_len"]) == (code, name, length)
        assert row["stream_offset"] == offsets[direction]
        wire = bytearray()
        for span in row["source_spans"]:
            assert span["stream_offset"] == offsets[direction] + len(wire)
            start = span["packet_offset"]
            wire.extend(packets[span["packet_id"]][start:start + span["length"]])
        offsets[direction] += length
        assert len(wire) == length and int.from_bytes(wire[:4], "big") == code
        assert int.from_bytes(wire[head - 4:head], "big") == length - head - 4
        fields = {field["path"]: field for field in row["fields"]}
        assert all(field["status"] == "ok" for field in fields.values())
        assert "Password" not in fields
        for key, value in expected.items():
            assert fields[key]["value"] == value, (name, key, fields[key], value)
        if sse:
            assert fields["MsgSeqNum"]["value"] == (1 if code == 209 else 0)
        elif i >= 3:
            ext = fields["ApplExtend"]
            assert (ext["offset"], ext["length"]) == (length - 24, 20)
            assert [(c["name"], c["value"]) for c in ext["children"]] == [
                ("StopPx", 0), ("MinQty", 0), ("MaxPriceLevels", 0),
                ("TimeInForce", ""), ("CashMargin", "")]
        tail = fields["Checksum"]
        assert (tail["offset"], tail["length"]) == (length - 4, 4)
        assert tail["value"] == int.from_bytes(wire[-4:], "big") == sum(wire[:-4]) % 256
    print(f"[{market}] 验证通过，共 {len(packets)} 个包、{len(rows)} 条消息，字段和校验和一致")


def main():
    if not __debug__:
        raise RuntimeError("Verification requires Python assertions. Remove -O or PYTHONOPTIMIZE.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="?", help="已有的 PacketScope 可执行文件，默认自动构建")
    parser.add_argument("--gt-auto", type=Path, default=ROOT.parent / "gt-auto",
                        help="gt-auto 源码目录，默认使用 PacketScope 的相邻仓库")
    parser.add_argument("--market", choices=("all", "sse", "szse"), default="all",
                        help="默认依次验证沪市和深市")
    args = parser.parse_args()
    if not (args.gt_auto / "cmd" / "gt-auto").is_dir():
        parser.error(f"找不到 gt-auto 源码，请用 --gt-auto 指定目录。当前路径为 {args.gt_auto}")
    for tool in (["go"] if args.binary else ["cargo", "go"]):
        if not shutil.which(tool):
            parser.error(f"未找到 {tool}，请检查工具链和 PATH")
    out = ROOT / "target"
    out.mkdir(exist_ok=True)
    if args.binary:
        binary = args.binary.resolve()
        if not binary.is_file():
            parser.error(f"找不到 PacketScope 可执行文件 {binary}")
    else:
        print("正在构建 PacketScope…")
        subprocess.run(["cargo", "build", "--locked", "--release", "-p", "packet-cli",
                        "--target-dir", out], cwd=ROOT, check=True)
        binary = out / "release" / "packetscope"
    run = Path(tempfile.mkdtemp(prefix="exchanges-", dir=out))
    print(f"本次输出目录 {run}", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(f"正在构建 gt-auto，源码目录 {args.gt_auto}")
        gt = Path(tmp) / "gt-auto"
        subprocess.run(["go", "build", "-mod=readonly", "-o", gt, "./cmd/gt-auto"],
                       cwd=args.gt_auto, check=True)
        markets = ("sse", "szse") if args.market == "all" else (args.market,)
        for market in markets:
            directory = run / market
            directory.mkdir()
            schema = ROOT / "protocols" / "exchanges" / f"{market}_bin.psl"
            subprocess.run([binary, "validate", "--schema", schema], check=True)
            case_path, frames = load_case(directory, market)
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
                sock.bind(("::1", 0))
                port = sock.getsockname()[1]
            prepare_config(directory, market, port)
            rows = capture(binary, gt, directory, schema, port, case_path)
            verify(directory, market, frames, rows)
    print(f"全部验证通过。抓包文件、收发日志和报告保存在 {run}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("已中断抓包验证。")
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"验证失败，{error}")
