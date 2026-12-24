# Code

`common/` holds code that several chapters use. `chNN/` holds the programs
of one chapter, with `exercises/`, `solutions/` and `tests/` inside.

You need Docker and make. Open a shell with all the tools:

    make lab CH=05

The first run builds the image from `docker/Dockerfile`. The shell has no
network and runs as a normal user. Your copy of the repository is mounted at
`/book`, so files that you change there stay changed. If the shell cannot
write to it, give user 1000 write access to `build/` and to the exercises.

Inside that shell:

    make ch05                 build the targets and the programs
    make test-ch05            run the tests of the chapter
    make exercise CH=05 N=2   check your answer to lab 5.2
    make results-ch05         write the output that the chapter prints

The text shortens the commands. It leaves out the directories, so for
`python3 tails.py bakery.stripped` in chapter 10 type
`python3 code/ch10/tails.py build/x86_64-linux/bakery.stripped`.

`make results-ch05` must reproduce `results/ch05/` apart from `machine.txt`. CI
checks that on x86-64 and on Arm64. `native.py` does the same job on macOS and
Windows, where CI compares facts and not the text.
