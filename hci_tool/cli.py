from __future__ import annotations

import argparse
import json
from pathlib import Path

from .diff_engine import compare_packets
from .parser import packets_to_dicts, parse_btsnoop
from .rules import run_protocol_rules


def cmd_parse(args: argparse.Namespace) -> int:
    packets = parse_btsnoop(args.input)
    payload = packets_to_dicts(packets)
    output = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        print(output)
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    before = parse_btsnoop(args.before)
    after = parse_btsnoop(args.after)
    ignore_fields = set(args.ignore_field or [])

    diffs = compare_packets(before, after, ignore_fields=ignore_fields)
    rule_findings_before = run_protocol_rules(before)
    rule_findings_after = run_protocol_rules(after)

    payload = {
        "diff_count": len(diffs),
        "rule_count_before": len(rule_findings_before),
        "rule_count_after": len(rule_findings_after),
        "diffs": [d.__dict__ for d in diffs],
        "rule_findings_before": [d.__dict__ for d in rule_findings_before],
        "rule_findings_after": [d.__dict__ for d in rule_findings_after],
    }

    output = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        print(output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="HCI firmware consistency toolkit")
    subparsers = parser.add_subparsers(dest="command", required=True)

    parse_cmd = subparsers.add_parser("parse", help="parse a btsnoop log")
    parse_cmd.add_argument("-i", "--input", required=True, help="input btsnoop path")
    parse_cmd.add_argument("-o", "--output", help="output json path")
    parse_cmd.set_defaults(func=cmd_parse)

    diff_cmd = subparsers.add_parser("diff", help="compare two btsnoop logs")
    diff_cmd.add_argument("--before", required=True, help="before btsnoop")
    diff_cmd.add_argument("--after", required=True, help="after btsnoop")
    diff_cmd.add_argument("-o", "--output", help="output diff json path")
    diff_cmd.add_argument("--ignore-field", action="append", help="field to ignore, repeatable")
    diff_cmd.set_defaults(func=cmd_diff)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
