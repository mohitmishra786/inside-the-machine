# Runs on the CI machine, because it starts containers with different
# rights and compares what the same program can reach in each of them.
out=$PWD/$1
image=inside-the-machine:${IMAGE:-lab}
echo "nobody else should read this" > "$HOME/notes.txt"
d=$(mktemp -d)
reach="$HOME/notes.txt /book"
sudo ln -sfn "$PWD" /book
chmod a+w "$PWD"  # on the machine of a reader the project belongs to user 1000

build/tools/reach $reach > "$d/none"
docker run --rm -v "$PWD:/book" $image build/tools/reach $reach > "$d/default"
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD:/book" $image build/tools/reach $reach > "$d/lab"
docker run --rm --privileged --user root --pid host --network host -v "$HOME:$HOME" \
  -v "$PWD:/book" $image build/tools/reach $reach > "$d/wide"
python3 code/ch02/table.py "$d/none" "$d/default" "$d/lab" "$d/wide" | tee "$out/reach.txt"

# The solution of lab 2.2 has to do what it promises.
options=$(grep -v '^#' code/ch02/solutions/ex2.txt | tr '\n' ' ' | sed -e "s|\$PWD|$PWD|" -e "s|\"||g")
docker run --rm $options $image sh -c "build/tools/reach $reach
  cat /sys/fs/cgroup/pids.max /sys/fs/cgroup/memory.max" | tee "$d/strict"
grep -qx 'project	read only' "$d/strict"
grep -qx 'network	loopback' "$d/strict"
grep -qx 'capability limit	0' "$d/strict"
grep -qx 256 "$d/strict"
grep -qx 536870912 "$d/strict"

{ a=$(uname -r) b=$(docker run --rm $image uname -r)
  if [ "$a" = "$b" ]; then echo "same kernel in both"; else echo "different kernels"; fi
  docker run --rm $image sh -c 'echo "memory limit: $(cat /sys/fs/cgroup/memory.max)"'
} | tee "$out/limits.txt"
