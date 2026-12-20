//! usage: shieldsmith-z3 <obj.o> <spec.json> <vmlinux.h dir>

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 4 {
        eprintln!("usage: shieldsmith-z3 <obj.o> <spec.json> <vmlinux.h dir>");
        std::process::exit(2);
    }
    let spec: serde_json::Value = match std::fs::read_to_string(&a[2]).map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string())) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("spec: {e}");
            std::process::exit(2);
        }
    };
    match checker::verify(&a[1], &spec, &a[3]) {
        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
        Err(e) => {
            eprintln!("unsupported: {e}");
            std::process::exit(3);
        }
    }
}
