"""Reproducible synthetic CHAT CLI benchmark on macOS and Linux (Python 3.9+)."""
import argparse
import os
from pathlib import Path
import statistics
import struct
import subprocess
import sys
import tempfile
import time


FRAME = struct.pack("<IHI", 12, 1, 2) + b"{}"


def make_packet(data, flags=0x18):
    # Ethernet, IPv4, TCP. Sequence and source port are updated per record.
    ip = bytearray.fromhex("4500000000000000400600000a0000010a000002")
    struct.pack_into("!H", ip, 2, 40 + len(data))
    total = sum(struct.unpack("!10H", ip))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    struct.pack_into("!H", ip, 10, 65535 - total)
    packet = bytearray(bytes(12) + b"\x08\x00" + ip)
    packet += struct.pack("!HHIIBBHHH", 9001, 8080, 0, 0, 0x50, flags, 8192, 0, 0)
    packet += data
    return packet


def write_capture(path, n, workload):
    stride = 50 if workload == "batched" else 1
    packets = [(0, make_packet(FRAME * stride))]
    if workload == "overlap":
        # First chunk establishes the anchor. Fill the hole across both prior ranges.
        packets = [(start, make_packet(FRAME[start:end])) for start, end in [(0, 5), (8, 12), (4, 10)]]
    elif workload == "short":
        packets.append((len(FRAME), make_packet(b"", 0x14)))  # RST after one message
    count = 0
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(0, n, stride):
            for offset, packet in packets:
                if workload == "short":
                    struct.pack_into("!H", packet, 34, 9001 + i % 50000)
                struct.pack_into("!I", packet, 38, 101 + len(FRAME) * i + offset)
                out.write(struct.pack("<IIII", 1 + count // 1000000, count % 1000000,
                                      len(packet), len(packet)))
                out.write(packet)
                count += 1
    return count


def run(cmd, n, packets, latency=False):
    # Keep stdout out of the Python process when measuring RSS/throughput.
    start = time.monotonic()
    with tempfile.TemporaryFile() as log, subprocess.Popen(
        cmd, stdout=subprocess.PIPE if latency else subprocess.DEVNULL, stderr=log
    ) as child:
        if latency:
            first = child.stdout.readline()
            elapsed_ms = (time.monotonic() - start) * 1000
            if not first:
                raise RuntimeError("empty JSON output")
            while child.stdout.read(256 * 1024):
                pass
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        elapsed = time.monotonic() - start
        log.seek(0)
        summary = log.read().decode()
        if child.returncode or f"packets={packets} messages={n} " not in summary:
            raise RuntimeError(summary)
    if latency:
        return elapsed_ms
    mib = usage.ru_maxrss / (1024 ** 2 if sys.platform == "darwin" else 1024)
    return mib, n / elapsed


def profile(binary, path, n):
    output = subprocess.check_output([binary.resolve(), path], text=True, timeout=120)
    count, *times = map(int, output.strip().split(","))
    if count != n or len(times) != 4:
        raise RuntimeError(f"unexpected profile output {output}")
    return times


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--stages", action="store_true",
                        help="binary is the profile_pipeline example, use separate stage timings")
    parser.add_argument("--retain-all", action="store_true")
    parser.add_argument("--sizes", nargs="+", type=int, default=[10000, 100000, 1000000])
    parser.add_argument("--workload", choices=["ordered", "short", "overlap", "batched"], default="ordered")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs < 1 or not all(0 < n <= 1000000 for n in args.sizes):
        parser.error("runs must be positive, sizes must be in 1..1000000")
    if args.workload == "batched" and any(n % 50 for n in args.sizes):
        parser.error("batched workloads require a multiple of 50 messages")
    schema = Path(__file__).resolve().parents[1] / "protocols/examples/chat.psl"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "chat.pcap"
        cmd = [args.binary.resolve(), "analyze", "-i", path, "-p", schema, "--format", "json"]
        if args.retain_all:
            cmd.append("--retain-all")
        header = "ingest_us,framing_us,parsing_us,eof_us" if args.stages else "rss_MiB,msg_per_s,first_ms"
        print("messages,run," + header, flush=True)
        for n in args.sizes:
            packets = write_capture(path, n, args.workload)
            if args.stages:
                profile(args.binary, path, n)
                rows = [profile(args.binary, path, n) for _ in range(args.runs)]
                for i, times in enumerate(rows, 1):
                    print(n, i, *times, sep=",", flush=True)
                print(n, "median", *map(statistics.median, zip(*rows)), sep=",", flush=True)
                continue
            run(cmd, n, packets)
            rows = []
            for i in range(args.runs):
                row = (*run(cmd, n, packets), run(cmd, n, packets, latency=True))
                rows.append(row)
                print("%d,%d,%.2f,%.0f,%.2f" % (n, i + 1, *row), flush=True)
            print("%d,median,%.2f,%.0f,%.2f" % (n, *map(statistics.median, zip(*rows))), flush=True)


if __name__ == "__main__":
    main()
