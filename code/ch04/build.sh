for name in calls bounds; do
    gcc -std=c17 -O2 -Wall -Wextra -Werror -c -o "$1/$name.o" code/ch04/$name.c
done
gcc -o "$1/bounds" "$1/bounds.o"
