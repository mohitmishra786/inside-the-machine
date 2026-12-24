# FLOSS decodes texts in programs for Windows, so cloak is built for it too.
x86_64-w64-mingw32-gcc -std=c17 -O1 -s -Wall -Wextra -Werror -o "$1/cloak.exe" targets/cloak/src/main.c targets/cloak/src/cloak.c
