from __future__ import annotations

import struct
from typing import Any, Dict, Tuple


PACKET_TYPE_MAP = {
    0x01: "CMD",
    0x02: "ACL",
    0x04: "EVENT",
}

CMD_NAME_MAP = {
    0x0401: "Inquiry",
    0x0405: "Create_Connection",
    0x0406: "Disconnect",
    0x0419: "Remote_Name_Request",
    0x0C1A: "Write_Scan_Enable",
    0x0C03: "Reset",
}

EVENT_NAME_MAP = {
    0x01: "Inquiry_Complete",
    0x02: "Inquiry_Result",
    0x03: "Connection_Complete",
    0x05: "Disconnection_Complete",
    0x07: "Remote_Name_Request_Complete",
    0x0E: "Command_Complete",
    0x0F: "Command_Status",
    0x16: "PIN_Code_Request",
    0x17: "Link_Key_Request",
}


def decode_packet(packet_type: int, payload: bytes) -> Tuple[str, Dict[str, Any], list[Dict[str, Any]]]:
    ptype = PACKET_TYPE_MAP.get(packet_type, f"UNKNOWN_{packet_type:#x}")
    if packet_type == 0x01:
        fields, children = decode_cmd(payload)
    elif packet_type == 0x04:
        fields, children = decode_event(payload)
    elif packet_type == 0x02:
        fields, children = decode_acl(payload)
    else:
        fields, children = {"raw_len": len(payload)}, []
    return ptype, fields, children


def decode_cmd(payload: bytes) -> Tuple[Dict[str, Any], list[Dict[str, Any]]]:
    if len(payload) < 3:
        return {"error": "short_cmd"}, []
    opcode, plen = struct.unpack_from("<HB", payload, 0)
    ogf = (opcode >> 10) & 0x3F
    ocf = opcode & 0x03FF
    params = payload[3:3 + plen]

    fields: Dict[str, Any] = {
        "opcode": f"0x{opcode:04X}",
        "command_name": CMD_NAME_MAP.get(opcode, "Unknown_Command"),
        "ogf": ogf,
        "ocf": ocf,
        "param_len": plen,
    }
    children = [{"name": "raw_params", "hex": params.hex()}]

    if opcode == 0x0401 and len(params) >= 5:
        fields["lap"] = params[0:3].hex()
        fields["inquiry_len"] = params[3]
        fields["num_responses"] = params[4]
    elif opcode == 0x0406 and len(params) >= 3:
        handle = int.from_bytes(params[0:2], "little") & 0x0FFF
        fields["connection_handle"] = handle
        fields["reason"] = f"0x{params[2]:02X}"
    elif opcode == 0x0C1A and params:
        fields["scan_enable"] = f"0x{params[0]:02X}"

    return fields, children


def decode_event(payload: bytes) -> Tuple[Dict[str, Any], list[Dict[str, Any]]]:
    if len(payload) < 2:
        return {"error": "short_event"}, []
    event_code = payload[0]
    plen = payload[1]
    params = payload[2:2 + plen]

    fields: Dict[str, Any] = {
        "event_code": f"0x{event_code:02X}",
        "event_name": EVENT_NAME_MAP.get(event_code, "Unknown_Event"),
        "param_len": plen,
    }
    children = [{"name": "raw_params", "hex": params.hex()}]

    if event_code == 0x03 and len(params) >= 11:  # Connection Complete
        fields["status"] = params[0]
        fields["connection_handle"] = int.from_bytes(params[1:3], "little") & 0x0FFF
        fields["bd_addr"] = ":".join(f"{b:02X}" for b in params[3:9][::-1])
        fields["link_type"] = params[9]
        fields["encryption_mode"] = params[10]
    elif event_code == 0x05 and len(params) >= 4:  # Disconnection Complete
        fields["status"] = params[0]
        fields["connection_handle"] = int.from_bytes(params[1:3], "little") & 0x0FFF
        fields["reason"] = f"0x{params[3]:02X}"
    elif event_code == 0x0F and len(params) >= 4:  # Command Status
        fields["status"] = params[0]
        fields["num_hci_cmd_packets"] = params[1]
        opcode = int.from_bytes(params[2:4], "little")
        fields["opcode"] = f"0x{opcode:04X}"
        fields["command_name"] = CMD_NAME_MAP.get(opcode, "Unknown_Command")
    elif event_code == 0x0E and len(params) >= 3:  # Command Complete
        fields["num_hci_cmd_packets"] = params[0]
        opcode = int.from_bytes(params[1:3], "little")
        fields["opcode"] = f"0x{opcode:04X}"
        fields["command_name"] = CMD_NAME_MAP.get(opcode, "Unknown_Command")
        fields["return_params"] = params[3:].hex()

    return fields, children


def decode_acl(payload: bytes) -> Tuple[Dict[str, Any], list[Dict[str, Any]]]:
    if len(payload) < 4:
        return {"error": "short_acl"}, []
    handle_pb_bc, dlen = struct.unpack_from("<HH", payload, 0)
    handle = handle_pb_bc & 0x0FFF
    pb_flag = (handle_pb_bc >> 12) & 0x3
    bc_flag = (handle_pb_bc >> 14) & 0x3
    data = payload[4:4 + dlen]

    fields: Dict[str, Any] = {
        "connection_handle": handle,
        "pb_flag": pb_flag,
        "bc_flag": bc_flag,
        "data_total_len": dlen,
    }
    children = [{"name": "acl_data", "hex": data.hex()}]

    # Classic Bluetooth L2CAP header decode when possible.
    if len(data) >= 4:
        l2cap_len = int.from_bytes(data[0:2], "little")
        cid = int.from_bytes(data[2:4], "little")
        fields["l2cap_len"] = l2cap_len
        fields["l2cap_cid"] = f"0x{cid:04X}"

    return fields, children
