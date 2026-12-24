# Show both arguments of strcmp. The first two pointer arguments are in rdi
# and rsi on x86-64, and in x0 and x1 on Arm64.
set breakpoint pending on
# ANCHOR: peek
break strcmp
commands
  silent
  printf "\nstrcmp: %s and %s\n", (char *)$rdi, (char *)$rsi
  continue
end
run < guess.txt
# ANCHOR_END: peek
