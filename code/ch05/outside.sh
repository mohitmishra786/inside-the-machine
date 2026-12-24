# Runs on the CI machine, not in the container: rizin 0.9.1 is published as
# a static program for x86-64 only.
[ "$(uname -m)" = x86_64 ] || exit 0
out=$PWD/$1
d=$(mktemp -d)
curl -fsSL --retry 5 -o "$d/r.tar.xz" https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-v0.9.1-static-x86_64.tar.xz
echo "9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf  $d/r.tar.xz" | sha256sum -c
tar -xJf "$d/r.tar.xz" -C "$d"
PATH="$d/bin:$PATH"
b=build/x86_64-linux
{ python3 code/ch05/rizin.py $b/depot.stripped $b/depot
  timeout 300 python3 code/ch05/rizin.py $b/depot-static.stripped $b/depot-static; } > "$out/rizin.txt"
cat "$out/rizin.txt"
