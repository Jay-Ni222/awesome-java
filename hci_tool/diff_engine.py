from __future__ import annotations

from typing import Dict, Iterable, List, Set

from .models import DiffItem, HciPacket


DEFAULT_IGNORES = {"timestamp_us", "raw_hex"}


def compare_packets(before: Iterable[HciPacket], after: Iterable[HciPacket], ignore_fields: Set[str] | None = None) -> List[DiffItem]:
    before_list = list(before)
    after_list = list(after)
    ignores = set(DEFAULT_IGNORES)
    if ignore_fields:
        ignores.update(ignore_fields)

    diffs: List[DiffItem] = []
    max_len = max(len(before_list), len(after_list))

    for idx in range(max_len):
        if idx >= len(before_list):
            diffs.append(DiffItem(severity="P1", message="extra packet in after", after_index=after_list[idx].index))
            continue
        if idx >= len(after_list):
            diffs.append(DiffItem(severity="P1", message="missing packet in after", before_index=before_list[idx].index))
            continue

        b = before_list[idx]
        a = after_list[idx]
        if b.packet_type != a.packet_type:
            diffs.append(
                DiffItem(
                    severity="P0",
                    message="packet type mismatch",
                    before_index=b.index,
                    after_index=a.index,
                    details={"before": b.packet_type, "after": a.packet_type},
                )
            )

        if b.direction != a.direction:
            diffs.append(
                DiffItem(
                    severity="P1",
                    message="direction mismatch",
                    before_index=b.index,
                    after_index=a.index,
                    details={"before": b.direction, "after": a.direction},
                )
            )

        _compare_fields(b.fields, a.fields, b.index, a.index, diffs, ignores)

    return diffs


def _compare_fields(
    before_fields: Dict,
    after_fields: Dict,
    before_index: int,
    after_index: int,
    diffs: List[DiffItem],
    ignore_fields: Set[str],
) -> None:
    keys = set(before_fields) | set(after_fields)
    for key in sorted(keys):
        if key in ignore_fields:
            continue
        bv = before_fields.get(key)
        av = after_fields.get(key)
        if bv != av:
            diffs.append(
                DiffItem(
                    severity="P1",
                    message=f"field mismatch: {key}",
                    before_index=before_index,
                    after_index=after_index,
                    details={"before": bv, "after": av},
                )
            )
