"""Write every program output that chapter 16 prints.

Usage: python3 code/ch16/capture.py [OUT_DIR]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common")]
import capture

# Only one step at a time may use the port.
LOCK = "exec 9> /tmp/port.lock; flock 9; "
# The scripts of two chapters, and the two files that the reader gets.
FILES = "cp $B/keeper.packed keeper; cp $B/keeper.cfg . ; cp $CH/*.yar ."
SAME = " | sed -E 's/keeper-[A-Za-z0-9]{6}/keeper-??????/g'"


def shown(*commands):
    """Commands as the reader types them. Scripts come from ch12 and ch16."""
    out = [(None, FILES)]
    for c in commands:
        if isinstance(c, tuple):
            out.append(c)
            continue
        real = c
        for name in ("segments", "unpack"):
            real = real.replace(f"python3 {name}.py", f"python3 $CH/../ch12/{name}.py")
        out.append((c, real.replace("python3 ", "python3 $CH/") if real == c else real))
    return out


def talk(trace, *replies):
    """Run listen.py and keeper together and print what listen.py sees."""
    words = " ".join(f"'{r}'" for r in replies)
    listener = f"python3 $CH/listen.py 7117 {words} > heard & sleep 1; "
    return LOCK + listener + (f"strace -a 1 -o log {trace} ./keeper > said; wait; " if trace else "./keeper > said; wait; ")


WELCOME = "4b 02 00 04 00 00 00 00 02"
STEPS = {
    "opening": shown("ls -l keeper keeper.cfg | awk '{print $5, $9}'", ("file keeper", "file keeper | fold -sw 70"),
                     "strings keeper.cfg | head -3", ("./keeper", LOCK + "./keeper")),
    "identity": shown("sha256sum keeper keeper.cfg | fold -w 64"),
    "segments": shown("python3 segments.py keeper"),
    "visible": shown("strings keeper | grep /tmp"),
    "unpack": shown("python3 unpack.py keeper open", "strings open | wc -l",
                    "strings open | grep -i keeper"),
    "strace": shown(("strace -a 1 -e trace=openat,connect ./keeper",
                     LOCK + "strace -a 1 -o log -e trace=openat,connect ./keeper > said; grep -v '^+++' log | fold -sw 70")),
    "hello": shown(("python3 listen.py 7117 &", talk("") + "true"), ("./keeper", "cat heard said" + SAME)),
    "welcome": shown((f"python3 listen.py 7117 '{WELCOME}' &", talk("", WELCOME) + "true"),
                     ("./keeper", "cat heard said" + SAME)),
    "folder": [(None, FILES), (None, talk("-e trace=%file", WELCOME) + "true"),
               ("", "grep keeper- log" + SAME + " | fold -sw 70")],
    "config": shown("xxd keeper.cfg"),
    "first": shown("python3 scan.py first.yar"),
    "packed": shown("python3 scan.py packed.yar"),
    "solution": shown(("python3 scan.py ex2.yar", "python3 $CH/scan.py $CH/solutions/ex2.yar")),
}

capture.main(__file__, STEPS)
