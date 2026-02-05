from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class HciPacket:
    index: int
    timestamp_us: int
    direction: str
    packet_type: str
    raw_hex: str
    fields: Dict[str, Any] = field(default_factory=dict)
    children: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class DiffItem:
    severity: str
    message: str
    before_index: int | None = None
    after_index: int | None = None
    details: Dict[str, Any] = field(default_factory=dict)
