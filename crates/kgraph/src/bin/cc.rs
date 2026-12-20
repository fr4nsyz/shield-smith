//! Stand-in for clang in a kernel build (make CC=kgraph-cc). For each C file compiled to
//! an object it writes a call summary to $KGRAPH_OUT/<object>.cg and an empty object, so
//! the build moves on without code generation. Everything else goes to the real clang.

use std::env;
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, exit};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let real = env::var("KGRAPH_CLANG").unwrap_or_else(|_| "clang".into());
    let out = env::var("KGRAPH_OUT").ok().map(PathBuf::from);
    let obj = args.iter().position(|a| a == "-o").and_then(|i| args.get(i + 1)).cloned();
    let src = args.iter().any(|a| a.ends_with(".c") && !a.starts_with('-'));
    match (out, obj) {
        (Some(out), Some(obj)) if src && args.iter().any(|a| a == "-c") && obj.ends_with(".o") && !obj.contains("vdso") => {
            summarize(&real, &args, &out, &obj);
            empty_object(&real, &args, &out, &obj);
        }
        _ => {
            let st = Command::new(&real).args(&args).status().unwrap_or_else(|e| {
                eprintln!("kgraph-cc: {real}: {e}");
                exit(127)
            });
            exit(st.code().unwrap_or(1));
        }
    }
}

fn summarize(real: &str, args: &[String], out: &Path, obj: &str) {
    let mut ir = vec![];
    let mut skip = false;
    for a in args {
        if std::mem::replace(&mut skip, false) {
            continue;
        }
        if a == "-o" {
            skip = true;
        } else if a != "-c" && !a.starts_with("-g") && !a.starts_with("-fsanitize") && !a.starts_with("-fno-sanitize") {
            ir.push(a.clone());
        }
    }
    ir.extend(["-gline-tables-only", "-S", "-emit-llvm", "-Xclang", "-disable-llvm-passes", "-o", "-"].map(String::from));
    let dst = out.join(format!("{obj}.cg"));
    let err = out.join("_errors").join(format!("{obj}.txt"));
    fs::create_dir_all(dst.parent().unwrap()).ok();
    let mut child = match Command::new(real).args(&ir).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("kgraph-cc: {real}: {e}");
            return;
        }
    };
    let mut stderr = child.stderr.take().unwrap();
    let errt = std::thread::spawn(move || {
        let mut s = String::new();
        stderr.read_to_string(&mut s).ok();
        s
    });
    let root = env::var("KGRAPH_SRC").unwrap_or_default();
    let summary = kgraph::summary::summarize(BufReader::new(child.stdout.take().unwrap()), &root);
    let st = child.wait();
    let msg = errt.join().unwrap_or_default();
    if st.map(|s| s.success()).unwrap_or(false) {
        fs::write(&dst, summary).ok();
    } else {
        fs::create_dir_all(err.parent().unwrap()).ok();
        fs::write(&err, msg).ok();
    }
}

fn empty_object(real: &str, args: &[String], out: &Path, obj: &str) {
    let tmpl = out.join("_empty.o");
    if !tmpl.exists() {
        let target: Vec<&String> = args.iter().filter(|a| a.starts_with("--target=")).collect();
        let tmp = out.join(format!("_empty.{}.o", std::process::id()));
        let ok = Command::new(real).args(target).args(["-c", "-x", "c", "/dev/null", "-o"]).arg(&tmp).status().map(|s| s.success()).unwrap_or(false);
        if ok {
            fs::rename(&tmp, &tmpl).ok();
        }
    }
    if fs::copy(&tmpl, obj).is_err() {
        eprintln!("kgraph-cc: could not write {obj}");
        exit(1);
    }
}
