#!/bin/sh
# usage: dis.sh IMAGE BASE START STOP; list Thumb code of a raw image
# ANCHOR: dis
arm-none-eabi-objdump -D -b binary -m arm -M force-thumb \
  --no-show-raw-insn --adjust-vma="$2" \
  --start-address="$3" --stop-address="$4" "$1"
# ANCHOR_END: dis
