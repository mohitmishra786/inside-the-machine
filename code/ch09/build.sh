b=build/$(uname -m)-linux
mkdir -p "$b/samples"
for n in 1 2 3 4 5 6 7 8 9 10; do "$b/skylog.make" $n "$b/samples/$n.sky"; done
