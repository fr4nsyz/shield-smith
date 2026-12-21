//! usage: shieldsmith-seccomp <seccomp.json>
//! The JSON holds "filter" (array of [code, jt, jf, k]) and the "attack" and
//! "benign" SMT predicates over nr, arch and arg0..arg5.

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 2 {
        eprintln!("usage: shieldsmith-seccomp <seccomp.json>");
        std::process::exit(2);
    }
    let spec: serde_json::Value = match std::fs::read_to_string(&a[1]).map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string())) {
        Ok(s) => s,
        Err(e) => { eprintln!("spec: {e}"); std::process::exit(2); }
    };
    let filter = match checker::seccomp::parse_filter(&spec["filter"]) {
        Ok(f) => f,
        Err(e) => { eprintln!("filter: {e}"); std::process::exit(2); }
    };
    match checker::seccomp::verify(&filter, &spec) {
        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
        Err(e) => { eprintln!("checker: {e}"); std::process::exit(3); }
    }
}
