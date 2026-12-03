"""Run SentinelLab via python -m sentinel_lab."""
import argparse
import json
import sys
from pathlib import Path
from .detector import analyze


def main():
    parser = argparse.ArgumentParser(description="Explainable offline security log triage")
    parser.add_argument("events", type=Path)
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--failure-threshold", type=int, default=5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        with args.events.open(encoding="utf-8") as stream:
            records = json.load(stream)
        if not isinstance(records, list):
            raise ValueError("Expected a JSON array")
        results = analyze(records, args.window_minutes, args.failure_threshold)
        report = json.dumps({"findings": results, "count": len(results)}, indent=2)
        if args.output:
            args.output.write_text(report + "\n", encoding="utf-8")
        else:
            print(report)
        return 0
    except (OSError, TypeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
