from __future__ import annotations

import argparse
import json
from pathlib import Path

from .checks import Finding, format_report, validate_inventory


def load_inventory(path: Path) -> dict:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid JSON file: {path} ({exc})") from exc
    except OSError as exc:
        raise SystemExit(f"Cannot read inventory file: {path} ({exc})") from exc


def should_fail(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    if fail_on == "warn":
        return any(f.severity in {"WARN", "FAIL"} for f in findings)
    return any(f.severity == "FAIL" for f in findings)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate an IT inventory from operations and security criteria.")
    parser.add_argument("inventory", type=Path, help="Path to a JSON inventory file.")
    parser.add_argument(
        "--fail-on",
        choices=["fail", "warn", "never"],
        default="fail",
        help="Exit with status 1 on FAIL findings, WARN/FAIL findings or never.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    inventory = load_inventory(args.inventory)
    findings = validate_inventory(inventory)
    print(format_report(findings))

    return 1 if should_fail(findings, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
