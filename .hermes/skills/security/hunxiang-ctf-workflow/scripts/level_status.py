#!/usr/bin/env python3
"""Parse a saved hunxiang list_challenges response and print a level status brief.

Handles the common saved shapes: naked JSON, or {"result": "<json-string>"} wrappers,
possibly with trailing <mcp-result-metadata> text after the JSON document.

Usage: python3 level_status.py <file> [level]

Invoke through kali-mcp execute_command or the terminal tool.
"""
import json
import sys


def load(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch not in "{[":
            continue
        try:
            obj, _ = dec.raw_decode(text[i:])
        except ValueError:
            continue
        data = obj
        if isinstance(data, dict) and isinstance(data.get("result"), (str, dict)):
            data = data["result"]
            if isinstance(data, str):
                try:
                    data = json.loads(data)
                except ValueError:
                    continue
        if isinstance(data, dict) and "challenges" in data:
            return data
    raise SystemExit(f"no list_challenges payload found in {path}")


data = load(sys.argv[1])
lvl = int(sys.argv[2]) if len(sys.argv) > 2 else data.get("current_level")
rows = sorted(
    (c for c in data["challenges"] if c.get("level") == lvl),
    key=lambda c: c["code"],
)
solved = [c for c in rows if c.get("flag_count", 0) > 0 and c["flag_got_count"] >= c["flag_count"]]
unsolved = [c for c in rows if c not in solved]
pct = 100 * len(solved) // max(len(rows), 1)
print(
    f"current_level={data.get('current_level')}  "
    f"total_solved={data.get('solved_challenges')}/{data.get('total_challenges')}"
)
print(f"level {lvl}: {len(solved)}/{len(rows)} solved ({pct}%; >=60% unlocks next level)")
print("SOLVED:")
for c in solved:
    print(f"  {c['code']:16} {c['flag_got_count']}/{c['flag_count']} flags  hint_used={c.get('hint_viewed')}")
print("NEXT UNSOLVED (chronological):")
for c in unsolved:
    tag = " SKIP(unsupported)" if c.get("unsupported") else ""
    inst = c.get("instance_status")
    mark = f" [instance {inst}]" if inst and inst != "stopped" else ""
    print(f"  {c['code']:16} {str(c.get('difficulty', '')):8} {c.get('title', '')}{tag}{mark}")
