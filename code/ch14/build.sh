# usage: build.sh OUT; the boot loader that board.sh gives to QEMU
arm-none-eabi-gcc -std=gnu17 -Os -mcpu=cortex-m4 -mthumb -ffreestanding -Wall -Wextra -Werror \
  -nostdlib -T targets/lamp/src/link.ld -Wl,--defsym=START=0x08000000 -Wl,-e,0 \
  -Wl,--no-warn-rwx-segments -o "$1/boot.elf" code/ch14/boot.c
