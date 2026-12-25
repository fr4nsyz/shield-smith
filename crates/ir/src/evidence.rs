//! Checks that cited source really is where the specification says it is.
//! A located quote shows the citation is genuine. It does not show that the
//! quote implies the predicate; that is a reviewer's judgement.

use crate::Spec;
use serde_json::{Value, json};
use std::path::{Component, Path};

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Name of the function whose body contains line `n` (1-based), by kernel
/// style: definitions start in column 0 and bodies close with a column-0 '}'.
fn enclosing(lines: &[&str], n: usize) -> Option<String> {
    for i in (0..n.min(lines.len())).rev() {
        let l = lines[i];
        if l.starts_with('}') && i + 1 < n {
            return None;
        }
        if l.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && !l.trim_end().ends_with([';', ':']) {
            if let Some(p) = l.find('(') {
                let head = l[..p].trim_end();
                let name: String = head.chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                return Some(name.chars().rev().collect());
            }
        }
    }
    None
}

/// Where the quote first appears, if it does (up to 20 lines long).
fn find(lines: &[&str], quote: &str) -> Option<(usize, usize)> {
    let q = squash(quote);
    (0..lines.len()).find_map(|i| {
        let n = (1..=20.min(lines.len() - i)).find(|n| squash(&lines[i..i + n].join("\n")).contains(&q))?;
        // Drop leading lines the quote does not need.
        (0..n).rev().find(|k| squash(&lines[i + k..i + n].join("\n")).contains(&q)).map(|k| (i + k + 1, i + n))
    })
}

/// A function's source with line numbers, for a prompt.
pub fn function_text(tree: &Path, file: &str, func: &str) -> Option<String> {
    let text = std::fs::read_to_string(tree.join(file)).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    let open = (0..lines.len()).find(|&i| lines[i] == "{" && enclosing(&lines, i + 1).as_deref() == Some(func))?;
    let start = (0..open).rev().find(|&i| lines[i].is_empty() || lines[i].starts_with('}')).map_or(0, |i| i + 1);
    let end = (open..lines.len()).find(|&i| lines[i].starts_with('}'))?;
    Some((start..=end).map(|i| format!("{}: {}\n", i + 1, lines[i])).collect())
}

/// "7.2" for a tree whose Makefile says VERSION = 7, PATCHLEVEL = 2.
pub fn tree_version(tree: &Path) -> Option<String> {
    let m = std::fs::read_to_string(tree.join("Makefile")).ok()?;
    let get = |k: &str| m.lines().find_map(|l| l.strip_prefix(k)?.trim().strip_prefix('=').map(|v| v.trim().to_string()));
    Some(format!("{}.{}", get("VERSION")?, get("PATCHLEVEL")?))
}

/// One result per evidence entry: "located", "mismatch" or "not_checked".
pub fn check(spec: &Spec, tree: &Path) -> Vec<Value> {
    let version = tree_version(tree);
    spec.evidence.iter().map(|e| {
        let (status, detail) = if version.is_none() {
            ("not_checked", format!("no kernel tree at {}", tree.display()))
        } else if version.as_deref() != Some(&spec.source_tree) {
            ("not_checked", format!("the specification cites v{}, the tree here is v{}", spec.source_tree, version.as_deref().unwrap()))
        } else if !Path::new(&e.file).components().all(|c| matches!(c, Component::Normal(_))) {
            ("mismatch", "file is not a path inside the kernel tree".into())
        } else {
            match std::fs::read_to_string(tree.join(&e.file)) {
                Err(_) => ("mismatch", "no such file".into()),
                Ok(text) => {
                    let lines: Vec<&str> = text.lines().collect();
                    let (a, b) = (e.lines.0 as usize, e.lines.1 as usize);
                    if b > lines.len() || !squash(&lines[a - 1..b].join("\n")).contains(&squash(&e.quote)) {
                        let at = find(&lines, &e.quote).map(|(a, b)| format!("; it is at lines {a} to {b}")).unwrap_or_default();
                        ("mismatch", format!("the quote is not at these lines{at}"))
                    } else if let Some(f) = e.function.as_ref().filter(|f| [a, b].iter().any(|n| enclosing(&lines, *n).as_ref() != Some(f))) {
                        ("mismatch", format!("these lines are not all inside {f}"))
                    } else {
                        ("located", String::new())
                    }
                }
            }
        };
        json!({"id": e.id, "file": e.file, "function": e.function, "lines": [e.lines.0, e.lines.1], "supports": e.supports, "status": status, "detail": detail})
    }).collect()
}
