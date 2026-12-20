//! kgraph summarize <file.ll> <source root>
//! kgraph targets <diff>
//! kgraph cover <summary dir> <diff> <section>...

use std::fs;
use std::io::BufReader;
use std::path::Path;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("summarize") if a.len() == 4 => {
            let f = fs::File::open(&a[2]).expect("open");
            print!("{}", kgraph::summary::summarize(BufReader::new(f), &a[3]));
        }
        Some("targets") if a.len() == 3 => {
            for (f, n) in kgraph::diff_targets(&fs::read_to_string(&a[2]).expect("read diff")) {
                println!("{f} {n}");
            }
        }
        Some("cover") if a.len() >= 4 => {
            let g = kgraph::graph::Graph::load(Path::new(&a[2]));
            let t = kgraph::diff_targets(&fs::read_to_string(&a[3]).expect("read diff"));
            let r = kgraph::coverage(&g, &t, &a[4..], &[]);
            println!("{}", serde_json::to_string_pretty(&r).unwrap());
        }
        _ => {
            eprintln!("usage: kgraph summarize <ll> <root> | targets <diff> | cover <dir> <diff> <section>...");
            std::process::exit(2);
        }
    }
}
