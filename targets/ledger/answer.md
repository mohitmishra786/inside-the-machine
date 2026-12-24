# ledger: the answer

`parse` turns a line into an `Entry`, `apply` changes the balance, and
`comment` prints the text of a note. `main` panics at two places: when the
input is not UTF-8, and when `parse` returns `None`.
