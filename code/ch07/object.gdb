# Print the object that a function gets as its first argument.
# Set $entry and $at to addresses in the file, and $words to a number.
set pagination off
starti
python
import gdb
auxv = gdb.execute("info auxv", to_string=True)
line = next(s for s in auxv.splitlines() if "AT_ENTRY" in s)
base = int(line.split()[-1], 16) - int(gdb.convenience_variable("entry"))
gdb.execute(f"break *{base + int(gdb.convenience_variable('at')):#x}")
end
continue
python
x86 = gdb.selected_frame().architecture().name().startswith("i386")
start = int(gdb.parse_and_eval("$rdi" if x86 else "$x0")) & (1 << 64) - 1
memory = gdb.selected_inferior()
for i in range(int(gdb.convenience_variable("words"))):
    raw = bytes(memory.read_memory(start + 8 * i, 8))
    value = int.from_bytes(raw, "little")
    if base <= value < base + 0x100000:
        note = f"program + {value - base:#x}"
    elif start <= value < start + 0x100:
        note = f"object + {value - start:#x}"
    else:
        note = "".join(chr(c) if 32 <= c < 127 else "." for c in raw)
    known = note.startswith(("program", "object"))
    print(f"+{8 * i:<#5x} {'pointer' if known else f'{value:016x}'}  {note}")
end
kill
