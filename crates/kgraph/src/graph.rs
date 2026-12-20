//! Whole-kernel call graph built from the per-file summaries, and the coverage question:
//! can a syscall reach the bug site without first running one of the shield's hooks?

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

pub struct Call {
    pub line: u32,
    pub callees: Vec<u32>,
    pub unknown: bool,
}

pub struct Node {
    pub succ: Vec<u32>,
    pub ret: bool,
    pub calls: Vec<Call>,
}

pub struct Func {
    pub name: String,
    pub file: u32,
    pub line: u32,
    pub hooks: Vec<String>,
    pub nodes: Vec<Node>,
}

#[derive(Default)]
pub struct Graph {
    pub funcs: Vec<Func>,
    pub files: Vec<String>,
    pub by_name: HashMap<String, Vec<u32>>,
    pub callers: Vec<Vec<u32>>,
    pub stats: Stats,
}

#[derive(Default, Debug)]
pub struct Stats {
    pub units: usize,
    pub calls: usize,
    pub indirect: usize,
    pub indirect_unresolved: usize,
}

enum T {
    F(u32),
    Ext(u32),
    Field(u32),
    Unknown,
}

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "cg") {
            out.push(p);
        }
    }
}

impl Graph {
    pub fn load(dir: &Path) -> Graph {
        let mut files = vec![];
        walk(dir, &mut files);
        files.sort();
        let mut g = Graph::default();
        let mut file_id: HashMap<String, u32> = HashMap::new();
        let mut internal_id: HashMap<(String, u32, u32), u32> = HashMap::new();
        let mut ids = Ids::default();
        let mut raw: Vec<Vec<(Vec<u32>, bool, Vec<(u32, Vec<T>)>)>> = vec![];
        for path in &files {
            let Ok(text) = fs::read_to_string(path) else { continue };
            g.stats.units += 1;
            let mut local: HashMap<&str, u32> = HashMap::new();
            let mut fresh: HashSet<u32> = HashSet::new();
            for l in text.lines().filter(|l| l.starts_with("F ")) {
                let p: Vec<&str> = l.splitn(5, ' ').collect();
                if p.len() < 5 {
                    continue;
                }
                let fl = {
                    let k = file_id.len() as u32;
                    *file_id.entry(p[3].to_string()).or_insert_with(|| {
                        g.files.push(p[3].to_string());
                        k
                    })
                };
                let line: u32 = p[4].parse().unwrap_or(0);
                let mk = |g: &mut Graph, raw: &mut Vec<_>| {
                    let id = g.funcs.len() as u32;
                    g.funcs.push(Func { name: p[2].to_string(), file: fl, line, hooks: vec![], nodes: vec![] });
                    raw.push(vec![]);
                    g.by_name.entry(p[2].to_string()).or_default().push(id);
                    id
                };
                let id = if p[1] == "i" {
                    match internal_id.get(&(p[2].to_string(), fl, line)) {
                        Some(&id) => id,
                        None => {
                            let id = mk(&mut g, &mut raw);
                            internal_id.insert((p[2].to_string(), fl, line), id);
                            fresh.insert(id);
                            id
                        }
                    }
                } else {
                    let id = mk(&mut g, &mut raw);
                    let s = ids.sym(p[2]);
                    ids.ext_defs[s as usize].push(id);
                    fresh.insert(id);
                    id
                };
                if p[1] == "i" {
                    local.insert(p[2], id);
                }
            }
            let mut cur: Option<u32> = None;
            for l in text.lines() {
                let (kind, rest) = l.split_at(2.min(l.len()));
                match kind {
                    "F " => {
                        let p: Vec<&str> = rest.splitn(4, ' ').collect();
                        let id = if p[0] == "i" { local.get(p[1]).copied() } else {
                            ids.ext_sym.get(p[1]).and_then(|&s| ids.ext_defs[s as usize].iter().rev().find(|i| fresh.contains(i)).copied())
                        };
                        cur = id.filter(|i| fresh.remove(i));
                    }
                    "H " => {
                        if let Some(c) = cur {
                            g.funcs[c as usize].hooks.push(rest.to_string());
                        }
                    }
                    "N " => {
                        let Some(c) = cur else { continue };
                        let mut it = rest.split(' ');
                        let succ: Vec<u32> = match it.next() {
                            Some("-") | None => vec![],
                            Some(s) => s.split(',').filter_map(|x| x.parse().ok()).collect(),
                        };
                        let ret = it.next() == Some("r");
                        let mut calls = vec![];
                        for c in it {
                            let Some((ln, ts)) = c.split_once(':') else { continue };
                            let ts: Vec<T> = ts.split(',').map(|t| ids.tgt(t, &local)).collect();
                            calls.push((ln.parse().unwrap_or(0), ts));
                        }
                        raw[c as usize].push((succ, ret, calls));
                    }
                    "G " => {
                        if let Some((k, f)) = rest.split_once(' ') {
                            let t = ids.tgt(f, &local);
                            let k = ids.fld(k);
                            ids.field_fns[k as usize].push(t);
                        }
                    }
                    _ => {}
                }
            }
        }
        let Ids { ext_defs, field_fns, .. } = ids;
        let field_res: Vec<Vec<u32>> = field_fns.iter().map(|v| {
            let mut o: Vec<u32> = v.iter().flat_map(|t| match t {
                T::F(i) => vec![*i],
                T::Ext(s) => ext_defs[*s as usize].clone(),
                _ => vec![],
            }).collect();
            o.sort_unstable();
            o.dedup();
            o
        }).collect();
        for (fi, nodes) in raw.into_iter().enumerate() {
            g.funcs[fi].nodes = nodes.into_iter().map(|(succ, ret, calls)| Node {
                succ,
                ret,
                calls: calls.into_iter().map(|(line, ts)| {
                    let mut callees = vec![];
                    let mut unknown = false;
                    let mut indirect = false;
                    for t in ts {
                        match t {
                            T::F(i) => callees.push(i),
                            T::Ext(s) => callees.extend(&ext_defs[s as usize]),
                            T::Field(k) => {
                                indirect = true;
                                callees.extend(&field_res[k as usize]);
                            }
                            T::Unknown => {
                                indirect = true;
                                unknown = true;
                            }
                        }
                    }
                    callees.sort_unstable();
                    callees.dedup();
                    g.stats.calls += 1;
                    if indirect {
                        g.stats.indirect += 1;
                        if callees.is_empty() {
                            g.stats.indirect_unresolved += 1;
                        }
                    }
                    Call { line, callees, unknown }
                }).collect(),
            }).collect();
        }
        g.callers = vec![vec![]; g.funcs.len()];
        for (fi, f) in g.funcs.iter().enumerate() {
            let mut cs: Vec<u32> = f.nodes.iter().flat_map(|n| n.calls.iter().flat_map(|c| c.callees.iter().copied())).collect();
            cs.sort_unstable();
            cs.dedup();
            for c in cs {
                g.callers[c as usize].push(fi as u32);
            }
        }
        g
    }

    pub fn find(&self, file: &str, name: &str) -> Vec<u32> {
        let all = self.by_name.get(name).cloned().unwrap_or_default();
        let same: Vec<u32> = all.iter().copied().filter(|&i| self.files[self.funcs[i as usize].file as usize] == file).collect();
        if same.is_empty() { all } else { same }
    }

    pub fn loc(&self, f: u32, line: u32) -> String {
        format!("{}:{}", self.files[self.funcs[f as usize].file as usize], line)
    }

    /// Functions whose every entry-to-return path runs a hook (greatest fixpoint).
    fn must_hook(&self, hook_fns: &HashSet<u32>) -> Vec<bool> {
        let mut nf = vec![true; self.funcs.len()];
        let mut work: VecDeque<u32> = VecDeque::new();
        let mut inq = vec![false; self.funcs.len()];
        for &h in hook_fns {
            nf[h as usize] = false;
            for &c in &self.callers[h as usize] {
                if !inq[c as usize] {
                    inq[c as usize] = true;
                    work.push_back(c);
                }
            }
        }
        while let Some(f) = work.pop_front() {
            inq[f as usize] = false;
            if !nf[f as usize] {
                continue;
            }
            let ok = self.intra(f, &|c: &Call| self.blocked(c, &nf), &|_: &Call| false, true);
            if ok.is_none() {
                nf[f as usize] = false;
                for &c in &self.callers[f as usize] {
                    if nf[c as usize] && !inq[c as usize] {
                        inq[c as usize] = true;
                        work.push_back(c);
                    }
                }
            }
        }
        nf.into_iter().map(|x| !x).collect::<Vec<bool>>()
    }

    fn blocked(&self, c: &Call, nf: &[bool]) -> bool {
        !c.unknown && !c.callees.is_empty() && c.callees.iter().all(|&g| !nf[g as usize])
    }

    /// Search f's reduced CFG from entry. Stops at blocked calls; succeeds at the first
    /// `good` call (returns its node and index) or, if `to_ret`, at a return.
    fn intra(&self, f: u32, blocked: &dyn Fn(&Call) -> bool, good: &dyn Fn(&Call) -> bool, to_ret: bool) -> Option<(usize, usize)> {
        let nodes = &self.funcs[f as usize].nodes;
        if nodes.is_empty() {
            return if to_ret { Some((0, 0)) } else { None };
        }
        let mut seen = vec![false; nodes.len()];
        let mut st = vec![0usize];
        seen[0] = true;
        while let Some(n) = st.pop() {
            let node = &nodes[n];
            let mut through = true;
            for (ci, c) in node.calls.iter().enumerate() {
                if good(c) {
                    return Some((n, ci));
                }
                if blocked(c) {
                    through = false;
                    break;
                }
            }
            if !through {
                continue;
            }
            if to_ret && node.ret {
                return Some((n, usize::MAX));
            }
            for &s in &node.succ {
                if !std::mem::replace(&mut seen[s as usize], true) {
                    st.push(s as usize);
                }
            }
        }
        None
    }

    /// Call depth from each function to a target, along paths that run no hook first.
    /// Returns depth and, per function, the call site used.
    pub fn reach(&self, targets: &[u32], hook_fns: &HashSet<u32>) -> (Vec<u32>, Vec<Option<(u32, u32)>>) {
        let mh = if hook_fns.is_empty() { vec![false; self.funcs.len()] } else { self.must_hook(hook_fns) };
        let nf: Vec<bool> = mh.iter().map(|x| !x).collect();
        let mut depth = vec![u32::MAX; self.funcs.len()];
        let mut via: Vec<Option<(u32, u32)>> = vec![None; self.funcs.len()];
        let mut frontier: Vec<u32> = targets.to_vec();
        for &t in targets {
            depth[t as usize] = 0;
        }
        let mut d = 0;
        while !frontier.is_empty() {
            let mut cand: Vec<u32> = frontier.iter().flat_map(|&f| self.callers[f as usize].iter().copied()).filter(|&c| depth[c as usize] == u32::MAX).collect();
            cand.sort_unstable();
            cand.dedup();
            let mut next = vec![];
            for c in cand {
                if hook_fns.contains(&c) {
                    continue;
                }
                let good = |call: &Call| call.callees.iter().any(|&g| depth[g as usize] <= d);
                if let Some((n, ci)) = self.intra(c, &|call: &Call| self.blocked(call, &nf), &good, false) {
                    let call = &self.funcs[c as usize].nodes[n].calls[ci];
                    let g = *call.callees.iter().filter(|&&g| depth[g as usize] <= d).min_by_key(|&&g| depth[g as usize]).unwrap();
                    via[c as usize] = Some((g, call.line));
                    next.push(c);
                }
            }
            d += 1;
            for &c in &next {
                depth[c as usize] = d;
            }
            frontier = next;
        }
        (depth, via)
    }

    /// Whether f calls a hook, or a function that always runs one, anywhere in its body.
    pub fn calls_hook(&self, f: u32, hook_fns: &HashSet<u32>, mh: &[bool]) -> bool {
        self.funcs[f as usize].nodes.iter().any(|n| n.calls.iter().any(|c| c.callees.iter().any(|g| hook_fns.contains(g) || mh[*g as usize])))
    }

    pub fn must_hook_pub(&self, hook_fns: &HashSet<u32>) -> Vec<bool> {
        self.must_hook(hook_fns)
    }
}

#[derive(Default)]
struct Ids {
    ext_sym: HashMap<String, u32>,
    ext_defs: Vec<Vec<u32>>,
    field_id: HashMap<String, u32>,
    field_fns: Vec<Vec<T>>,
}

impl Ids {
    fn sym(&mut self, n: &str) -> u32 {
        if let Some(&k) = self.ext_sym.get(n) {
            return k;
        }
        let k = self.ext_defs.len() as u32;
        self.ext_sym.insert(n.to_string(), k);
        self.ext_defs.push(vec![]);
        k
    }
    fn fld(&mut self, n: &str) -> u32 {
        if let Some(&k) = self.field_id.get(n) {
            return k;
        }
        let k = self.field_fns.len() as u32;
        self.field_id.insert(n.to_string(), k);
        self.field_fns.push(vec![]);
        k
    }
    fn tgt(&mut self, t: &str, local: &HashMap<&str, u32>) -> T {
        if let Some(n) = t.strip_prefix("@i:").or_else(|| t.strip_prefix("i:")) {
            local.get(n).map(|&i| T::F(i)).unwrap_or(T::Unknown)
        } else if let Some(n) = t.strip_prefix("@e:").or_else(|| t.strip_prefix("e:")) {
            T::Ext(self.sym(n))
        } else if let Some(k) = t.strip_prefix('#') {
            T::Field(self.fld(k))
        } else {
            T::Unknown
        }
    }
}
