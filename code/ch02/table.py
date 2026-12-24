"""Print the reports of reach side by side.

Usage: python3 code/ch02/table.py FILE...
"""
import pathlib
import sys

reports = [pathlib.Path(p) for p in sys.argv[1:]]
rows = [dict(s.split("\t") for s in p.read_text().splitlines()) for p in reports]
print("".join(f"{c:>12}" for c in ["", *(p.name for p in reports)]).replace(" " * 12, " " * 18, 1))
for name in rows[0]:
    print(f"{name:18}" + "".join(f"{r[name]:>12}" for r in rows))
