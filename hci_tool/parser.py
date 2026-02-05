from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterable, List

from .decoder import decode_packet
from .models import HciPacket

BTSNOOP_IDENT = b"btsnoop\x00"
BTSNOOP_EPOCH_DELTA_US = 0x00E03AB44A676000 // 1000


def parse_btsnoop(path: str | Path) -> List[HciPacket]:
    raw = Path(path).read_bytes()
    if len(raw) < 16:
        raise ValueError("invalid btsnoop file: too short")
    if raw[:8] != BTSNOOP_IDENT:
        raise ValueError("invalid btsnoop file header")

    # header: ident(8), version(4), datalink(4)
    offset = 16
    packets: List[HciPacket] = []
    index = 0
    while offset + 24 <= len(raw):
        orig_len, inc_len, flags, drops, ts_usec_hi, ts_usec_lo = struct.unpack_from(">IIIIII", raw, offset)
        offset += 24
        if offset + inc_len > len(raw):
            break
        data = raw[offset:offset + inc_len]
        offset += inc_len
        if not data:
            continue

        ts_us = ((ts_usec_hi << 32) | ts_usec_lo) - BTSNOOP_EPOCH_DELTA_US
        direction = "controller_to_host" if (flags & 1) else "host_to_controller"
        packet_type = data[0]
        payload = data[1:]
        ptype, fields, children = decode_packet(packet_type, payload)

        packets.append(
            HciPacket(
                index=index,
                timestamp_us=ts_us,
                direction=direction,
                packet_type=ptype,
                raw_hex=data.hex(),
                fields=fields,
                children=children,
            )
        )
        index += 1

    return packets


def packets_to_dicts(packets: Iterable[HciPacket]) -> list[dict]:
    return [
        {
            "index": p.index,
            "timestamp_us": p.timestamp_us,
            "direction": p.direction,
            "packet_type": p.packet_type,
            "raw_hex": p.raw_hex,
            "fields": p.fields,
            "children": p.children,
        }
        for p in packets
    ]
