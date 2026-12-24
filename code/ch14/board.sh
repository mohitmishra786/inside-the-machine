#!/bin/sh
# usage: board.sh IMAGE ADDRESS [OPTION OF QEMU...]
# The serial line of the board is our terminal.
image=$1 address=$2 boot=/book/build/tools/boot.elf; shift 2
# ANCHOR: board
exec qemu-system-arm -M netduinoplus2 -nodefaults -display none \
  -serial "${SERIAL:-stdio}" -no-reboot -kernel $boot \
  -device loader,file="$image",addr="$address",force-raw=on \
  -device loader,addr=0x2001fffc,data="$address",data-len=4 "$@"
# ANCHOR_END: board
