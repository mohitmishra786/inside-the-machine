"""Score the functions that rizin finds against the symbols.

Usage: python3 code/ch05/rizin.py STRIPPED WITH_SYMBOLS
"""
import json
import subprocess
import sys
import textwrap

import findstarts

stripped, symbols = sys.argv[1:]
out = subprocess.run(["rizin", "-q", "-e", "scr.color=0", "-c", "aaa; aflj", stripped], capture_output=True, text=True, check=True)
listed = json.loads(next(s for s in out.stdout.splitlines() if s.startswith("[")))
program = findstarts.open_view(stripped)[0]
found = findstarts.in_text(program, {f["offset"] for f in listed})
truth = findstarts.true_starts(symbols)
print(f"found {len(found)}, right {len(found & truth.keys())}, "
      f"missed {len(truth.keys() - found)}, wrong {len(found - truth.keys())}")
missed = [truth[a][0] for a in sorted(truth.keys() - found)]
if len(missed) < 20:
    print(textwrap.fill("missed: " + (" ".join(missed) or "nothing"), 70,
                        subsequent_indent="  "))
