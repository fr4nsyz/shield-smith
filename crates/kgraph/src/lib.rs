pub mod graph;
pub mod summary;

use graph::Graph;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

const ENTRY: [&str; 4] = ["__arm64_sys_", "__arm64_compat_sys_", "__x64_sys_", "__ia32_sys_"];
const WRAP: [&str; 4] = ["__arm64_sys_", "__arm64_compat_sys_", "__se_sys_", "__do_sys_"];

/// Name of the function a C line defines, if it starts a definition at column 0.
fn def_name(l: &str) -> Option<String> {
    let c = l.chars().next()?;
    if !(c.is_ascii_alphabetic() || c == '_') || l.trim_end().ends_with(';') {
        return None;
    }
    let first = l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next()?;
    if ["if", "for", "while", "switch", "return", "else", "do", "case", "default", "goto", "typedef"].contains(&first) {
        return None;
    }
    let p = l.find('(')?;
    let head = l[..p].trim_end();
    let name: String = head.chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<Vec<_>>().into_iter().rev().collect();
    if name.is_empty() {
        return None;
    }
    if name.starts_with("SYSCALL_DEFINE") || name.starts_with("COMPAT_SYSCALL_DEFINE") {
        let arg = l[p + 1..].split(|c: char| c == ',' || c == ')').next()?.trim();
        let pre = if name.starts_with("COMPAT") { "__do_compat_sys_" } else { "__do_sys_" };
        return Some(format!("{pre}{arg}"));
    }
    Some(name)
}

/// (file, function) pairs whose bodies the diff changes.
pub fn diff_targets(diff: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![];
    let mut file: Option<String> = None;
    let mut cur: Option<String> = None;
    for l in diff.lines() {
        if let Some(f) = l.strip_prefix("+++ ") {
            file = Some(f.trim_start_matches("b/").to_string()).filter(|f| f.ends_with(".c") || f.ends_with(".h"));
            cur = None;
            continue;
        }
        if l.starts_with("--- ") || l.starts_with("diff ") || l.starts_with("index ") {
            continue;
        }
        if let Some(r) = l.strip_prefix("@@") {
            cur = r.split_once("@@").and_then(|x| def_name(x.1.trim_start()));
            continue;
        }
        let Some(f) = &file else { continue };
        let Some(k) = l.chars().next() else { continue };
        if !matches!(k, ' ' | '+' | '-') {
            continue;
        }
        let b = &l[1..];
        let top = b.starts_with(|c: char| !c.is_whitespace() && !"#{}".contains(c));
        let label = top && b.trim_end().ends_with(':');
        if let Some(n) = def_name(b) {
            cur = Some(n);
        } else if top && !label {
            // Column-0 text that is not a definition or label is outside any function body.
            cur = None;
        }
        if k != ' ' {
            if let Some(c) = &cur {
                if !out.iter().any(|(a, b)| a == f && b == c) {
                    out.push((f.clone(), c.clone()));
                }
            }
        }
        if b.starts_with('}') {
            cur = None;
        }
    }
    out
}

/// Kernel functions where each denying section of a shield takes effect.
pub fn hook_functions(g: &Graph, sections: &[String]) -> (HashSet<u32>, Vec<Value>) {
    let mut all = HashSet::new();
    let mut info = vec![];
    for s in sections {
        let (kind, name) = s.split_once('/').unwrap_or((s, ""));
        let fs: Vec<u32> = match kind {
            "lsm" | "lsm.s" | "lsm_cgroup" => (0..g.funcs.len() as u32).filter(|&i| g.funcs[i as usize].hooks.iter().any(|h| h == name)).collect(),
            "fmod_ret" | "fmod_ret.s" => g.by_name.get(name).cloned().unwrap_or_default(),
            _ => continue,
        };
        let names: Vec<String> = fs.iter().map(|&f| g.funcs[f as usize].name.clone()).collect();
        info.push(json!({"section": s, "kernel_functions": names}));
        all.extend(fs);
    }
    (all, info)
}

fn syscall(name: &str) -> String {
    ENTRY.iter().find_map(|p| name.strip_prefix(p)).unwrap_or(name).to_string()
}

/// Functions a shield observes before they run (fentry, kprobe), so state it records there
/// may let a later hook deny. "*" means every syscall (a sys_enter tracepoint).
fn observers(sections: &[String]) -> HashSet<String> {
    let mut o = HashSet::new();
    for s in sections {
        let (kind, name) = s.split_once('/').unwrap_or((s, ""));
        match kind {
            "fentry" | "fentry.s" | "kprobe" => {
                o.insert(name.split('+').next().unwrap_or(name).to_string());
            }
            "tp_btf" | "raw_tp" | "raw_tracepoint" if name == "sys_enter" => {
                o.insert("*".into());
            }
            "tracepoint" if name == "raw_syscalls/sys_enter" => {
                o.insert("*".into());
            }
            _ => {}
        }
    }
    o
}

struct Group {
    depth: u32,
    syscalls: Vec<String>,
    path: Vec<Value>,
    observed: bool,
    observed_by: HashSet<String>,
}

/// Which syscalls reach the target functions without first running a denying hook.
/// `accepted` holds (route substring, reason) pairs a person reviewed and judged infeasible.
pub fn coverage(g: &Graph, targets: &[(String, String)], sections: &[String], accepted: &[(String, String)]) -> Value {
    let mut tf: Vec<u32> = vec![];
    let mut tinfo = vec![];
    for (file, func) in targets {
        let f = g.find(file, func);
        tinfo.push(json!({"file": file, "function": func, "found": f.len()}));
        tf.extend(f);
    }
    let (hooks, hinfo) = hook_functions(g, sections);
    let obs = observers(sections);
    let entries: Vec<u32> = (0..g.funcs.len() as u32).filter(|&i| ENTRY.iter().any(|p| g.funcs[i as usize].name.starts_with(p))).collect();
    let (d0, _) = g.reach(&tf, &HashSet::new());
    let reach_all: Vec<u32> = entries.iter().copied().filter(|&e| d0[e as usize] != u32::MAX).collect();
    let (d1, via) = g.reach(&tf, &hooks);
    let mut bypass: Vec<u32> = entries.iter().copied().filter(|&e| d1[e as usize] != u32::MAX).collect();
    bypass.sort_by_key(|&e| (d1[e as usize], g.funcs[e as usize].name.clone()));
    let mh = g.must_hook_pub(&hooks);
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for &e in &bypass {
        let mut path = vec![];
        let mut f = e;
        let mut key = vec![];
        let mut seen_by: HashSet<String> = obs.iter().filter(|o| *o == "*").cloned().collect();
        while let Some((next, line)) = via[f as usize] {
            let fname = &g.funcs[f as usize].name;
            if obs.contains(fname) {
                seen_by.insert(fname.clone());
            }
            let skips = g.calls_hook(f, &hooks, &mh);
            path.push(json!({"function": fname, "calls": g.funcs[next as usize].name, "at": g.loc(f, line), "runs_hook_on_another_branch": skips}));
            if !WRAP.iter().any(|p| fname.starts_with(p)) {
                key.push(fname.clone());
            }
            f = next;
            if d1[f as usize] == 0 {
                break;
            }
        }
        let gr = groups.entry(key.join(">")).or_insert_with(|| Group { depth: d1[e as usize], syscalls: vec![], path, observed: true, observed_by: HashSet::new() });
        gr.syscalls.push(syscall(&g.funcs[e as usize].name));
        gr.observed &= !seen_by.is_empty();
        gr.observed_by.extend(seen_by);
    }
    let mut gs: Vec<(String, Group)> = groups.into_iter().collect();
    gs.sort_by_key(|(_, x)| (x.depth, x.syscalls.len()));
    let accept = |k: &str| accepted.iter().find(|(r, _)| k.contains(r.as_str())).map(|x| x.1.clone());
    let mut open = 0;
    let mut review = 0;
    let routes: Vec<Value> = gs.iter().map(|(k, x)| {
        let acc = accept(k);
        let kind = if acc.is_some() { "accepted" } else if x.observed { "observed" } else { "open" };
        match kind {
            "open" => open += 1,
            "observed" => review += 1,
            _ => {}
        }
        let mut by: Vec<&String> = x.observed_by.iter().collect();
        by.sort();
        json!({"route": k, "kind": kind, "accepted_because": acc, "observed_by": by, "syscalls": x.syscalls, "path": x.path})
    }).collect();
    let mut shown: Vec<Value> = routes.iter().filter(|r| r["kind"] == "open").take(8).cloned().collect();
    shown.extend(routes.iter().filter(|r| r["kind"] == "observed").take(8 - shown.len().min(8)).cloned());
    let status = if tf.is_empty() || hooks.is_empty() || reach_all.is_empty() {
        "unknown"
    } else if open > 0 {
        "failed"
    } else if review > 0 {
        "needs_review"
    } else {
        "passed"
    };
    json!({
        "status": status,
        "targets": tinfo,
        "hooks": hinfo,
        "syscalls_reaching_target": reach_all.len(),
        "syscalls_reaching_target_without_hook": bypass.len(),
        "routes": gs.len(),
        "routes_open": open,
        "routes_observed": review,
        "routes_accepted": gs.len() - open - review,
        "bypass_paths": shown,
        "graph": {"units": g.stats.units, "functions": g.funcs.len(), "calls": g.stats.calls,
                  "indirect_calls": g.stats.indirect, "indirect_calls_unresolved": g.stats.indirect_unresolved},
    })
}

/// LSM hooks run on the way to the targets, ranked by how many syscalls reach the targets
/// without running them (fewest first), then by how close to the targets they run.
pub fn hook_candidates(g: &Graph, targets: &[(String, String)], n: usize) -> Vec<Value> {
    let tf: Vec<u32> = targets.iter().flat_map(|(f, n)| g.find(f, n)).collect();
    if tf.is_empty() {
        return vec![];
    }
    let entries: Vec<u32> = (0..g.funcs.len() as u32).filter(|&i| ENTRY.iter().any(|p| g.funcs[i as usize].name.starts_with(p))).collect();
    let (d0, _) = g.reach(&tf, &HashSet::new());
    let reach_all = entries.iter().filter(|&&e| d0[e as usize] != u32::MAX).count();
    let mut near: BTreeMap<String, u32> = BTreeMap::new();
    for (f, &d) in d0.iter().enumerate() {
        if d == u32::MAX {
            continue;
        }
        for c in g.funcs[f].nodes.iter().flat_map(|n| n.calls.iter().flat_map(|c| c.callees.iter())) {
            for h in &g.funcs[*c as usize].hooks {
                let e = near.entry(h.clone()).or_insert(u32::MAX);
                *e = (*e).min(d);
            }
        }
    }
    let mut out: Vec<(usize, u32, String, Vec<String>)> = near.into_iter().map(|(h, d)| {
        let (hooks, _) = hook_functions(g, &[format!("lsm/{h}")]);
        let (d1, _) = g.reach(&tf, &hooks);
        let mut by: Vec<&u32> = entries.iter().filter(|&&e| d1[e as usize] != u32::MAX).collect();
        by.sort_by_key(|&&e| d1[e as usize]);
        let names: Vec<String> = by.iter().map(|&&e| syscall(&g.funcs[e as usize].name)).collect();
        (names.len(), d, h, names)
    }).collect();
    out.sort();
    out.into_iter().take(n).map(|(k, d, h, names)| json!({
        "hook": h, "syscalls_reaching_target": reach_all, "syscalls_without_hook": k,
        "calls_from_target": d, "bypass_syscalls": names.into_iter().take(10).collect::<Vec<_>>(),
    })).collect()
}
