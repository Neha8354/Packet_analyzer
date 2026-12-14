"""Write a small synthetic Ethernet PCAP for the native CLI."""
import argparse
from ipaddress import IPv4Address
import struct
from pathlib import Path


def frame(payload, source_port, destination_port, proto, reverse=False):
    client = IPv4Address("192.0.2.10").packed
    server = IPv4Address("198.51.100.20").packed
    source, destination = (server, client) if reverse else (client, server)
    if proto == 6:
        header = struct.pack("!HHIIBBHHH", source_port, destination_port, 0, 0, 0x50, 0x18, 4096, 0, 0)
    else:
        header = struct.pack("!HHHH", source_port, destination_port, len(payload) + 8, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(header) + len(payload) + 20,
                     0, 0, 64, proto, 0, source, destination)
    ethernet = bytes.fromhex("0200000000020200000000010800")
    return ethernet + ip + header + payload


def tls_hello(domain):
    encoded = domain.encode("ascii")
    entry = struct.pack("!BH", 0, len(encoded)) + encoded
    server_name = struct.pack("!H", len(entry)) + entry
    extension = struct.pack("!HH", 0, len(server_name)) + server_name
    hello = (bytes.fromhex("0303") + bytes(32) + bytes.fromhex("00000213010100") +
             struct.pack("!H", len(extension)) + extension)
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return bytes.fromhex("160303") + struct.pack("!H", len(handshake)) + handshake


def dns_query():
    return (struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) +
            b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1))


def write_sample(path):
    frames = [
        frame(tls_hello("www.youtube.com"), 51000, 443, 6),
        frame(b"", 443, 51000, 6, reverse=True),
        frame(b"GET / HTTP/1.1\r\nHost: example.net\r\n\r\n", 52000, 80, 6),
        frame(dns_query(), 53000, 53, 17),
        frame(b"sample", 54000, 55000, 17),
    ]
    with path.open("xb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, data in enumerate(frames):
            output.write(struct.pack("<IIII", 1_700_000_000, index, len(data), len(data)))
            output.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?", default=Path("sample.pcap"))
    args = parser.parse_args()
    write_sample(args.output)
    print(f"Created {args.output} with 5 synthetic packets.")
