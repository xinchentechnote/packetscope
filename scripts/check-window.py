"""Exercise the live bounded window with local IPv6 TCP CHAT traffic on macOS/Linux."""
import argparse
import re
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def monitor(binary, seconds, limit, listener, client):
    listener.bind(("::1", 0))
    listener.listen(1)
    client.connect(listener.getsockname())
    schema = Path(__file__).resolve().parents[1] / "protocols/examples/chat.psl"
    interface = "lo0" if sys.platform == "darwin" else "lo"
    bpf = (f"tcp and src host ::1 and dst host ::1 and src port {client.getsockname()[1]} "
           f"and dst port {listener.getsockname()[1]}")
    cmd = [binary, "capture", "-i", interface, "-p", schema, "-f", bpf,
           "--history-limit", str(limit), "--duration", str(seconds + 15)]
    # 50 complete CHAT frames per write. Keep part of one frame for the next packet.
    frame = bytes.fromhex("0c0000000100020000007b7d")
    with listener.accept()[0] as receiver, tempfile.TemporaryDirectory() as tmp:
        logfile = Path(tmp) / "capture.log"
        with logfile.open("w") as log, subprocess.Popen(cmd, stderr=log) as proc:
            try:
                deadline = time.monotonic() + 8
                while "active_flows=" not in logfile.read_text():
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(logfile.read_text())
                    time.sleep(0.1)
                receiver.settimeout(2)
                client.settimeout(2)
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                def send(data):
                    client.sendall(data)
                    if receiver.recv(len(data), socket.MSG_WAITALL) != data:
                        raise RuntimeError("loopback payload mismatch")

                send(frame[:6])
                block = frame[6:] + frame * 49 + frame[:6]
                start = time.monotonic()
                samples = []
                print("seconds,rss_KiB,active_flows,buffered_bytes,processed,qdrop", flush=True)
                for i in range(1, seconds * 20 + 1):
                    send(block)
                    time.sleep(max(0, start + i / 20 - time.monotonic()))
                    if i % 1200 == 0 or i == seconds * 20:
                        if proc.poll() is not None:
                            raise RuntimeError(logfile.read_text()[-1000:])
                        rss = int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(proc.pid)]))
                        samples.append(rss)
                        row = logfile.read_text().splitlines()[-1]
                        stats = dict(re.findall(r"(\w+)=(\d+)", row))
                        print(i // 20, rss, *(stats[k] for k in
                              ("active_flows", "buffered_bytes", "processed", "qdrop")), sep=",", flush=True)
                send(frame[6:])
                time.sleep(0.4)
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=8)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        log = logfile.read_text()
        print("\n".join(log.splitlines()[-3:]), flush=True)
        end = re.search(r"抓包结束 delivered=(\d+) processed=(\d+) qdrop=(\d+).* messages=(\d+)", log)
        if proc.returncode != 0 or not end:
            raise RuntimeError(log[-1000:])
        delivered, processed, dropped, messages = map(int, end.groups())
        if delivered != processed + dropped or messages != 1 + seconds * 1000:
            raise RuntimeError("capture totals or decoded message count mismatch")
        if f"历史窗口淘汰 packets={max(processed-limit,0)} messages={max(messages-limit,0)}" not in log:
            raise RuntimeError("window eviction mismatch")
        if seconds >= 1800:
            ratio = statistics.median(samples[-5:]) / statistics.median(samples[5:10])
            print(f"RSS ratio {ratio:.4f}")
            if ratio > 1.10:
                raise RuntimeError("RSS growth exceeds budget")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--seconds", type=int, default=1800)
    parser.add_argument("--limit", type=int, default=1024)
    args = parser.parse_args()
    if args.seconds <= 0 or args.limit < 0:
        parser.error("seconds must be positive and limit must be non-negative")
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener, socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client:
        monitor(args.binary.resolve(), args.seconds, args.limit, listener, client)
