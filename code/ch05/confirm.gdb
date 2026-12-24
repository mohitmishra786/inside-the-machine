# Check a guess for main: gdb -q -batch -x confirm.gdb with these set first:
#   set $entry = address of the entry point in the file
#   set $guess = address of main in the file
# ANCHOR: confirm
set pagination off
starti
python
import gdb
auxv = gdb.execute("info auxv", to_string=True)
line = next(s for s in auxv.splitlines() if "AT_ENTRY" in s)
entry = int(gdb.convenience_variable("entry"))
guess = int(gdb.convenience_variable("guess"))
base = int(line.split()[-1], 16) - entry
gdb.execute(f"break *{base + guess:#x}")
end
continue
python
x86 = gdb.selected_frame().architecture().name().startswith("i386")
count, words = ("$edi", "$rsi") if x86 else ("$w0", "$x1")
print("argc =", gdb.parse_and_eval(count))
for i in range(int(gdb.parse_and_eval(count))):
    word = gdb.parse_and_eval(f"((char **){words})[{i}]").string()
    print(f"argv[{i}] =", word.split("/")[-1])
end
kill
# ANCHOR_END: confirm
