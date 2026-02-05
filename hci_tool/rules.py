from __future__ import annotations

from typing import List

from .models import DiffItem, HciPacket


def run_protocol_rules(packets: List[HciPacket]) -> List[DiffItem]:
    findings: List[DiffItem] = []

    # Rule 1: Create_Connection should eventually get Connection_Complete event.
    for i, pkt in enumerate(packets):
        if pkt.packet_type == "CMD" and pkt.fields.get("command_name") == "Create_Connection":
            window = packets[i + 1:i + 40]
            has_complete = any(
                p.packet_type == "EVENT" and p.fields.get("event_name") == "Connection_Complete"
                for p in window
            )
            if not has_complete:
                findings.append(
                    DiffItem(
                        severity="P0",
                        message="Create_Connection without nearby Connection_Complete",
                        before_index=pkt.index,
                    )
                )

    # Rule 2: Command_Status with error should not be followed by success Connection_Complete for same command too soon.
    for i, pkt in enumerate(packets):
        if pkt.packet_type != "EVENT" or pkt.fields.get("event_name") != "Command_Status":
            continue
        if pkt.fields.get("command_name") != "Create_Connection":
            continue
        status = pkt.fields.get("status")
        if status is None or status == 0:
            continue
        window = packets[i + 1:i + 20]
        if any(p.packet_type == "EVENT" and p.fields.get("event_name") == "Connection_Complete" and p.fields.get("status") == 0 for p in window):
            findings.append(
                DiffItem(
                    severity="P1",
                    message="Create_Connection Command_Status error but successful Connection_Complete found immediately",
                    before_index=pkt.index,
                )
            )

    return findings
