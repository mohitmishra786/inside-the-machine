// granary, the target of lab 11.2: sacks of grain that are filled one by one.
struct Granary {
    sacks: Vec<u32>,
    room: u32,
}

impl Granary {
    #[inline(never)]
    fn fill(&mut self, mut grain: u32) -> usize {
        while grain > 0 {
            let part = grain.min(self.room);
            self.sacks.push(part);
            grain -= part;
        }
        self.sacks.len()
    }

    #[inline(never)]
    fn take(&mut self, sack: usize) -> u32 {
        let had = self.sacks[sack];
        self.sacks[sack] = 0;
        had
    }
}

#[inline(never)]
fn weight(sacks: &[u32]) -> u32 {
    sacks.iter().fold(0, |sum, s| sum ^ s.rotate_left(3))
}

#[inline(never)]
fn number(text: Option<String>) -> u32 {
    text.map_or(120, |t| t.parse().expect("this is no number"))
}

fn main() {
    let mut g = Granary { sacks: Vec::new(), room: 50 };
    let n = g.fill(number(std::env::args().nth(1)));
    let had = g.take(n / 2);
    println!("{n} sacks, one had {had}, seal {:x}", weight(&g.sacks));
}
