#!/usr/bin/env python3
"""Check whether a string (or a file) contains a flag the proxy would detect.

    python script/flag_check.py --text 'FLAG{...}'
    python script/flag_check.py --file /tmp/output.txt
    cat out.txt | python script/flag_check.py

Exit code 0 when at least one flag matches, 1 otherwise.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.parsers import detect_flags  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Test flag detection")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--text", help="literal text to scan")
    group.add_argument("--file", help="file to scan")
    args = parser.parse_args()

    if args.text is not None:
        text = args.text
    elif args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    else:
        text = sys.stdin.read()

    flags = detect_flags(text)
    if flags:
        for flag in flags:
            print(flag)
        return 0
    print("no flag matched")
    return 1


if __name__ == "__main__":
    sys.exit(main())
