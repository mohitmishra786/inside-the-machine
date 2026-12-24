# Inside the Machine: the code

The programs of the book *Inside the Machine: Reverse engineering programs you can rebuild*. The book takes an unfamiliar program for Linux, Windows or macOS and works out what it does, with evidence for each claim.

Every program that the book takes apart is built from source here. You work on the stripped binary, write down what you believe the source looks like, then open the source and compare.

This repository has the code only. The text of the book is not in it.

## Run the code

You need Docker and make. This opens a shell with every tool and the programs of chapter 5:

```sh
git clone https://github.com/mohitmishra786/inside-the-machine
cd inside-the-machine
make lab CH=05
```

Inside it, `make test-ch05` runs the tests and `make exercise CH=05 N=1` checks your answer to lab 5.1. [`code/README.md`](code/README.md) has the other commands.

Without Docker you can download the stripped programs of a part of the book from the [releases](https://github.com/mohitmishra786/inside-the-machine/releases). Each archive has a file with SHA-256 sums.

## What is where

| Directory | Content |
|---|---|
| `targets/` | the programs to analyse, with source, facts and answers |
| `code/chNN/` | the scripts, labs, solutions and tests of a chapter |
| `results/` | the captured output that the book prints |
| `docker/` | the container with the tools |

The programs are harmless. Those that show packing or look for a debugger touch only their own files in `/tmp`, talk only to this computer, and print what they do.

GitHub Actions builds every target on its own system, runs every test, and makes every captured output again.

## Mistakes

Please open an [issue](https://github.com/mohitmishra786/inside-the-machine/issues) for a mistake in the code or in the book. Before a pull request, run the tests of the chapter.

## Licence

MIT, for everything in this repository. See [LICENSE](LICENSE).
