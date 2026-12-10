"""
Export a run as a packet capture (.pcap) that opens in Wireshark (report sections 2.2 and 3.3.4).

CyberGuard does not sniff the network card (that needs administrator rights and Npcap on
Windows). Instead, the practice site's request log is turned back into the packets those
requests would have produced: for each request a TCP handshake, the HTTP request, and the HTTP
response line. The capture is REBUILT from the log, and Wireshark shows exactly what the shop
received: source address, time, method, page, form data and status.

File format: classic libpcap, link type RAW (101) = each record is one IPv4 packet.
"""

import struct
from datetime import datetime
from ipaddress import IPv4Address
from urllib.parse import quote

from app.lab.engine import TARGET_HOST


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _ipv4(src: str, dst: str) -> tuple[bytes, bytes]:
    try:
        return IPv4Address(src).packed, IPv4Address(dst).packed
    except ValueError:  # not an IPv4 address (e.g. ::1): use the documentation address instead
        return IPv4Address("192.0.2.1").packed, IPv4Address(dst).packed


def _packet(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    s, d = _ipv4(src, dst)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, s, d)
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + tcp


SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


def build(rows, port: int) -> bytes:
    """rows: NetworkData objects in time order. Returns the .pcap file contents."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)]

    def record(ts: datetime, offset_us: int, packet: bytes) -> None:
        stamp = ts.timestamp() + offset_us / 1_000_000
        seconds = int(stamp)
        out.append(struct.pack("<IIII", seconds, int((stamp - seconds) * 1_000_000), len(packet), len(packet)) + packet)

    for number, row in enumerate(rows):
        client, server = row.client_ip, TARGET_HOST
        sport = 20000 + number % 40000
        target = quote(row.path, safe="/") + (f"?{row.query}" if row.query else "")
        body = row.body.encode("utf-8", "replace")
        lines = [f"{row.method} {target} HTTP/1.1", f"Host: {server}:{port}",
                 f"User-Agent: {row.user_agent or '-'}"]
        if body:
            lines += ["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body)}"]
        request = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "replace") + body
        response = f"HTTP/1.1 {row.status} \r\nContent-Length: {row.bytes}\r\n\r\n".encode()
        c_seq, s_seq = 1000, 5000
        ms = max(1, int(row.duration_ms * 1000))
        record(row.ts, 0, _packet(client, server, sport, port, c_seq, 0, SYN))
        record(row.ts, 50, _packet(server, client, port, sport, s_seq, c_seq + 1, SYN | ACK))
        record(row.ts, 100, _packet(client, server, sport, port, c_seq + 1, s_seq + 1, ACK))
        record(row.ts, 150, _packet(client, server, sport, port, c_seq + 1, s_seq + 1, PSH | ACK, request))
        record(row.ts, 150 + ms, _packet(server, client, port, sport, s_seq + 1, c_seq + 1 + len(request),
                                         PSH | ACK | FIN, response))
    return b"".join(out)
