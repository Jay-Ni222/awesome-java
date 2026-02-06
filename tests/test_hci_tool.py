from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from hci_tool.diff_engine import compare_packets
from hci_tool.parser import parse_btsnoop
from hci_tool.rules import run_protocol_rules


def build_record(data: bytes, ts_us: int = 1_000_000, flags: int = 0) -> bytes:
    epoch_us = 0x00E03AB44A676000 // 1000
    full = ts_us + epoch_us
    hi = (full >> 32) & 0xFFFFFFFF
    lo = full & 0xFFFFFFFF
    return struct.pack(">IIIIII", len(data), len(data), flags, 0, hi, lo) + data


def build_log(records: list[bytes]) -> bytes:
    header = b"btsnoop\x00" + struct.pack(">II", 1, 1002)
    return header + b"".join(records)


class HciToolTests(unittest.TestCase):
    def test_parse_and_rule(self) -> None:
        # CMD Create Connection
        cmd = bytes.fromhex("01 05 04 0d 11 22 33 44 55 66 18 cc 01 00 00 00 00")
        # EVENT Connection Complete success
        evt = bytes.fromhex("04 03 0b 00 01 00 11 22 33 44 55 66 01 00")

        blob = build_log([build_record(cmd, flags=0), build_record(evt, flags=1)])

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.btsnoop"
            p.write_bytes(blob)
            packets = parse_btsnoop(p)

        self.assertEqual(len(packets), 2)
        self.assertEqual(packets[0].packet_type, "CMD")
        self.assertEqual(packets[1].packet_type, "EVENT")
        findings = run_protocol_rules(packets)
        self.assertEqual(findings, [])

    def test_diff_detects_field_change(self) -> None:
        cmd1 = bytes.fromhex("01 1a 0c 01 03")
        cmd2 = bytes.fromhex("01 1a 0c 01 02")
        before_blob = build_log([build_record(cmd1)])
        after_blob = build_log([build_record(cmd2)])

        with tempfile.TemporaryDirectory() as td:
            b = Path(td) / "before.btsnoop"
            a = Path(td) / "after.btsnoop"
            b.write_bytes(before_blob)
            a.write_bytes(after_blob)
            before = parse_btsnoop(b)
            after = parse_btsnoop(a)

        diffs = compare_packets(before, after)
        self.assertTrue(any(d.message == "field mismatch: scan_enable" for d in diffs))


if __name__ == "__main__":
    unittest.main()
