// ledger adds up bookings. Each line is "in N", "out N" or "note TEXT".
use std::io::BufRead;

// ANCHOR: entry
enum Entry {
    In(u32),
    Out(u32),
    Note(String),
}

#[inline(never)]
fn apply(balance: i64, entry: &Entry) -> i64 {
    match entry {
        Entry::In(n) => balance + i64::from(*n),
        Entry::Out(n) => balance - i64::from(*n),
        Entry::Note(text) => balance + comment(text),
    }
}
// ANCHOR_END: entry

#[inline(never)]
fn comment(text: &str) -> i64 {
    println!("# {text}");
    0
}

#[inline(never)]
fn parse(line: &str) -> Option<Entry> {
    let (kind, rest) = line.split_once(' ')?;
    match kind {
        "in" => Some(Entry::In(rest.parse().ok()?)),
        "out" => Some(Entry::Out(rest.parse().ok()?)),
        "note" => Some(Entry::Note(rest.to_string())),
        _ => None,
    }
}

// ANCHOR: main
fn main() {
    let mut balance = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("input is not text");
        let entry = parse(&line).expect("a line is wrong");
        balance = apply(balance, &entry);
    }
    println!("balance {balance}");
}
// ANCHOR_END: main
