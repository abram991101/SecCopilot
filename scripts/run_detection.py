#!/usr/bin/env python3
"""Run the V1 streaming detection pipeline without printing raw command lines."""

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.pipeline import run_pipeline  # noqa: E402


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--rules", type=Path, default=PROJECT_ROOT / "config" / "selected_detection_rules.yml")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    stats = run_pipeline(args.input, args.output, args.rules)
    print(json.dumps(stats.to_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
