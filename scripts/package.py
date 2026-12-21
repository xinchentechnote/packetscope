"""Build a tarball and validate the extracted distribution from an empty directory."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile


def heartbeat():
    # Ethernet + IPv4 + UDP, containing a 16-byte GLSE_MD Heartbeat.
    udp = struct.pack("!HHHH", 10000, 20001, 24, 0) + bytes(16)
    ip = bytearray.fromhex("4500002c00000000401100007f0000017f000001")
    total = sum(struct.unpack("!10H", ip))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    struct.pack_into("!H", ip, 10, total ^ 0xffff)
    frame = bytes(12) + b"\x08\x00" + ip + udp
    header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    return header + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame


def verify(archive, root, binary, cross):
    with tempfile.TemporaryDirectory() as tmp, tarfile.open(archive) as tar:
        # The local system Python on macOS and Debian may predate tarfile.data_filter.
        for member in tar:
            path = (Path(tmp) / member.name).resolve()
            if not (member.isfile() or member.isdir()) or not path.is_relative_to(Path(tmp).resolve()):
                raise ValueError(f"Unexpected archive member {member.name}")
        options = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
        tar.extractall(tmp, **options)
        dist = Path(tmp) / root
        exe = dist / binary.name
        assert exe.is_file()
        assert not (dist / "protocols" / "protocols").exists()
        sample = dist / "protocols" / "examples" / "chat.pcap"
        assert sample.is_file()
        schemas = sorted((dist / "protocols").rglob("*.psl"))
        assert len(schemas) == len(list(Path("protocols").rglob("*.psl"))) > 0
        if cross:
            return
        work = Path(tmp) / "empty"
        work.mkdir()

        def run(*args):
            return subprocess.run([exe, *args], cwd=work, stdout=subprocess.PIPE,
                                  timeout=20, check=True).stdout

        listing = run("protocols")
        assert b"CHAT " in listing and b"GLSE_MD " in listing
        for schema in schemas:
            run("validate", "--schema", schema)
        output = run("analyze", "-i", sample, "-p", "CHAT", "--format", "json")
        messages = [json.loads(line) for line in output.splitlines()]
        assert [(row["type_name"], row["status"]) for row in messages] == [
            ("SimpleMessage", "success"), ("SimpleMessage", "success")
        ]
        assert [span["packet_id"] for span in messages[0]["source_spans"]] == [1, 2]
        (work / "heartbeat.pcap").write_bytes(heartbeat())
        row = json.loads(run("analyze", "-i", "heartbeat.pcap", "-p", "GLSE_MD", "--format", "json"))
        assert row["type_name"] == "Heartbeat" and row["status"] == "success"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("root", help="archive base name")
    parser.add_argument("--out", type=Path, default=Path("."))
    parser.add_argument("--cross", action="store_true", help="only verify archive layout")
    args = parser.parse_args()
    if not args.root or Path(args.root).name != args.root or args.root in (".", ".."):
        parser.error("expected a single archive base name")
    args.out.mkdir(parents=True, exist_ok=True)
    archive = args.out / (args.root + ".tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(args.binary, arcname=args.root + "/" + args.binary.name)
        for name in ("README.md", "LICENSE", "CHANGELOG.md", "protocols", "docs", "tests/gt-auto"):
            tar.add(name, arcname=args.root + "/" + name)
    verify(archive, args.root, args.binary, args.cross)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(".gz.sha256").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    print(f"Verified {archive}")


if __name__ == "__main__":
    main()
