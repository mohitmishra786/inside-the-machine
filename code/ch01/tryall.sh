# Try every string of a program as its password.
# Usage: sh tryall.sh PROGRAM
# ANCHOR: loop
strings "$1" | while read -r word; do
    if echo "$word" | "./$1" | grep -q open; then
        echo "$word"
    fi
done
# ANCHOR_END: loop
