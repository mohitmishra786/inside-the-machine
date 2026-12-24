# Targets

The programs that the book takes apart. Each directory has the source in
`src/`, the facts that the text relies on in `spec.toml`, and an explanation
in `answer.md`.

    python3 targets/build.py depot     build it for this machine
    python3 targets/verify.py depot    compare it with spec.toml

With `--chapter 05` in place of a name, both work on all targets of a chapter.

Programs go to `build/<machine>/`. On Linux there are four files for each
target: `depot` with symbols, `depot.stripped`, and a static version of both.
Work on the stripped one, or on the `.packed` one of `crate` and `trunk`,
and leave `answer.md` closed until you are done.

| Target | Used in | What it is |
|---|---|---|
| `gate`, `latch` | chapter 1 | two password checkers |
| `locker`, `turnstile` | labs of chapter 1 | two more |
| `postcard` | chapter 2 | a greeting that does two more things |
| `parcel` | lab 2.1 | another one, with a child process |
| `tally` | chapter 3 | counts lines, words and bytes, built for three systems |
| `wreck` | lab 3.1 | `tally` with a damaged header |
| `stowaway` | lab 3.2 | calls a function that it does not import |
| `shapes` | chapter 4 | eight small functions at two optimisation levels |
| `medley` | lab 4.1 | ten functions to match |
| `riddle` | lab 4.2 | one function to write again |
| `depot` | chapter 5 | a stock list with a checksum |
| `courier` | labs of chapter 5 | a route finder |
| `tariff` | chapter 6 | prices for meter readings, also as a library |
| `postage` | lab 6.1 | a library with one function to correct |
| `roster` | chapter 7 | guests in a hash table |
| `aviary` | chapter 7 | three C++ classes |
| `atlas` | lab 7.1 | places that belong to other places |
| `orchard` | lab 7.2 | four C++ classes without type information |
| `kiosk` | chapter 8 | sells tickets at changing prices |
| `harbour` | labs of chapter 8 | twelve ships in a port |
| `skylog` | chapter 9 | prints files with weather readings |
| `buoy` | chapter 9 | a server and a client for 127.0.0.1 |
| `fleet` | lab 9.1 | prints files with ships |
| `bakery` | chapter 10 | a price list, built with three levels of optimisation |
| `cloak` | chapter 10 | checks a ticket, with three disguises |
| `maze` | lab 10.1 | another flattened function |
| `ferry` | chapter 11 | loads cars, in Go |
| `ledger` | chapter 11 | adds up bookings, in Rust |
| `parade` | lab 11.1 | a march, in Go |
| `granary` | lab 11.2 | sacks of grain, in Rust |
| `crate` | chapter 12 | a static program, plain and packed |
| `trunk` | labs of chapter 12 | another one, packed in another way |
| `sentry` | chapter 13 | looks in four ways whether it is watched |
| `hermit` | lab 13.1 | three checks, and no message |
| `lamp` | chapter 14 | firmware for a Cortex-M, and an update file with a file system |
| `horn` | labs 14.1 and 14.2 | firmware at another load address |
| `vault` | chapter 15 | a checker that angr opens, with a function we also emulate |
| `thicket` | chapter 15 | a checker with 256 paths |
| `cellar` | lab 15.1 | a checker for the reader to open with a script |
| `keeper` | chapter 16 | the unknown program, packed, with a configuration and a protocol |
