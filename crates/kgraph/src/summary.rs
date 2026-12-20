//! Turns one translation unit's LLVM IR (clang -S -emit-llvm -Xclang -disable-llvm-passes)
//! into a small text summary: per function, a CFG reduced to blocks that make calls or
//! return, with each call's possible targets, plus the function pointers stored into
//! struct fields (used to resolve indirect calls by struct field).
//!
//! Format, one record per line:
//!   F <i|e> <name> <file> <line>      function definition (i = internal linkage)
//!   H <lsm hook>                       function runs this LSM hook's static calls
//!   N <succ,..|-> <r|-> <call> ...    reduced CFG node; call = <line>:<target>,<target>
//!                                      target = @i:name | @e:name | #struct.field | ?
//!   G <struct.field> <i|e>:<name>      a function pointer stored into that field

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::BufRead;

#[derive(Clone, Debug)]
enum Ty {
    Named(String),
    Lit(Vec<Ty>),
    Arr(Box<Ty>),
    Ptr,
    Other,
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn new(s: &'a str) -> Self {
        P { s: s.as_bytes(), i: 0 }
    }
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i] == b' ' {
            self.i += 1;
        }
    }
    fn peek(&self, t: &str) -> bool {
        self.s[self.i..].starts_with(t.as_bytes())
    }
    fn eat(&mut self, t: &str) -> bool {
        self.ws();
        if self.peek(t) {
            self.i += t.len();
            true
        } else {
            false
        }
    }
    fn ident(&mut self) -> String {
        if self.i < self.s.len() && self.s[self.i] == b'"' {
            let st = self.i + 1;
            let mut j = st;
            while j < self.s.len() && self.s[j] != b'"' {
                j += 1;
            }
            self.i = (j + 1).min(self.s.len());
            return String::from_utf8_lossy(&self.s[st..j]).into_owned();
        }
        let st = self.i;
        while self.i < self.s.len() && (self.s[self.i].is_ascii_alphanumeric() || b"_.$-".contains(&self.s[self.i])) {
            self.i += 1;
        }
        String::from_utf8_lossy(&self.s[st..self.i]).into_owned()
    }
    fn ty(&mut self) -> Ty {
        self.ws();
        if self.eat("%") {
            return Ty::Named(self.ident());
        }
        if self.eat("[") {
            self.ws();
            self.ident();
            self.eat("x");
            let e = self.ty();
            self.eat("]");
            return Ty::Arr(Box::new(e));
        }
        if self.eat("<{") {
            return Ty::Lit(self.ty_list("}>"));
        }
        if self.eat("<") {
            self.skip_balanced(b'<', b'>');
            return Ty::Other;
        }
        if self.eat("{") {
            return Ty::Lit(self.ty_list("}"));
        }
        let t = self.ident();
        if t == "ptr" {
            if self.peek(" addrspace(") {
                self.i += 1;
                self.ident();
                self.eat("(");
                self.skip_balanced(b'(', b')');
            }
            return Ty::Ptr;
        }
        Ty::Other
    }
    fn ty_list(&mut self, close: &str) -> Vec<Ty> {
        let mut v = vec![];
        if self.eat(close) {
            return v;
        }
        loop {
            v.push(self.ty());
            if !self.eat(",") {
                break;
            }
        }
        self.eat(close);
        v
    }
    /// Skip to the matching close bracket; the opening one was already consumed.
    fn skip_balanced(&mut self, open: u8, close: u8) {
        let mut d = 1;
        while self.i < self.s.len() && d > 0 {
            let c = self.s[self.i];
            if c == b'"' {
                self.i += 1;
                while self.i < self.s.len() && self.s[self.i] != b'"' {
                    self.i += 1;
                }
            } else if c == open {
                d += 1;
            } else if c == close {
                d -= 1;
            }
            self.i += 1;
        }
    }
    /// Skip one value up to a top-level separator.
    fn skip_atom(&mut self) {
        let mut d = 0i32;
        while self.i < self.s.len() {
            let c = self.s[self.i];
            match c {
                b'"' => {
                    self.i += 1;
                    while self.i < self.s.len() && self.s[self.i] != b'"' {
                        self.i += 1;
                    }
                }
                b'(' | b'[' | b'{' | b'<' => d += 1,
                b')' | b']' | b'}' | b'>' => {
                    if d == 0 {
                        return;
                    }
                    d -= 1;
                }
                b',' if d == 0 => return,
                _ => {}
            }
            self.i += 1;
        }
    }
    /// Parse a constant of type `ty`, recording `ptr @f` found at a named struct field.
    fn val(&mut self, ty: &Ty, ctx: Option<(&str, usize)>, out: &mut Vec<(String, String)>) {
        self.ws();
        match ty {
            Ty::Named(_) | Ty::Lit(_) if self.peek("{") || self.peek("<{") => {
                let close = if self.eat("<{") { "}>" } else { self.eat("{"); "}" };
                let name = if let Ty::Named(n) = ty { Some(n.as_str()) } else { None };
                let mut k = 0;
                if !self.eat(close) {
                    loop {
                        let et = self.ty();
                        self.val(&et, name.map(|n| (n, k)), out);
                        k += 1;
                        if !self.eat(",") {
                            break;
                        }
                    }
                    self.eat(close);
                }
            }
            Ty::Arr(_) if self.peek("[") => {
                self.eat("[");
                if !self.eat("]") {
                    loop {
                        let et = self.ty();
                        self.val(&et, ctx, out);
                        if !self.eat(",") {
                            break;
                        }
                    }
                    self.eat("]");
                }
            }
            Ty::Ptr if self.peek("@") => {
                self.i += 1;
                let n = self.ident();
                if let Some((s, k)) = ctx {
                    if let Some(key) = field_key(s, k) {
                        out.push((key, n));
                    }
                }
            }
            _ => self.skip_atom(),
        }
    }
}

fn struct_name(n: &str) -> Option<&str> {
    let n = n.strip_prefix("struct.").or_else(|| n.strip_prefix("union."))?;
    if n.starts_with("anon") {
        return None;
    }
    match n.rsplit_once('.') {
        Some((a, b)) if b.bytes().all(|c| c.is_ascii_digit()) => Some(a),
        _ => Some(n),
    }
}

fn field_key(s: &str, k: usize) -> Option<String> {
    struct_name(s).map(|n| format!("{n}.{k}"))
}

#[derive(Clone)]
enum Opnd {
    Local(String),
    Global(String),
    Field(String),
    Other,
}

enum Def {
    Gep(String),
    Load(Opnd),
}

#[derive(Default)]
struct Blk {
    label: String,
    calls: Vec<(Callee, u32)>,
    succ: Vec<String>,
    ret: bool,
}

enum Callee {
    Direct(String),
    Var(String),
}

#[derive(Default)]
struct Func {
    name: String,
    internal: bool,
    sp: u32,
    blocks: Vec<Blk>,
    defs: HashMap<String, Def>,
    stores: Vec<(String, Opnd)>,
    hooks: HashSet<String>,
    in_switch: bool,
}

struct Done {
    name: String,
    internal: bool,
    sp: u32,
    hooks: Vec<String>,
    nodes: Vec<(Vec<usize>, bool, Vec<(Vec<Tgt>, u32)>)>,
}

enum Tgt {
    F(String),
    Field(String),
    Unknown,
}

const SKIP: [&str; 8] = ["llvm.", "__ubsan", "__sanitizer", "__asan", "__kasan", "__msan", "__tsan", "__kcsan"];

fn dbg_id(l: &str) -> u32 {
    l.find("!dbg !").and_then(|i| {
        let r = &l[i + 6..];
        r[..r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len())].parse().ok()
    }).unwrap_or(0)
}

/// Operand text such as `%11`, `@g` or a constant `getelementptr (...)`.
fn operand(s: &str, types: &HashMap<String, Vec<Ty>>) -> Opnd {
    let s = s.trim();
    if let Some(r) = s.strip_prefix('%') {
        return Opnd::Local(r.to_string());
    }
    if let Some(r) = s.strip_prefix('@') {
        return Opnd::Global(r.trim_matches('"').to_string());
    }
    if let Some(r) = s.strip_prefix("getelementptr") {
        let r = r.trim_start();
        let r = r.split_once('(').map(|x| x.1).unwrap_or(r);
        return gep_key(r, types).map(Opnd::Field).unwrap_or(Opnd::Other);
    }
    Opnd::Other
}

/// Field key for `[inbounds] %struct.X, ptr %p, i32 0, i32 k, ...`.
fn gep_key(s: &str, types: &HashMap<String, Vec<Ty>>) -> Option<String> {
    let mut s = s.trim_start();
    for f in ["inbounds ", "nuw ", "nusw "] {
        s = s.strip_prefix(f).unwrap_or(s).trim_start();
    }
    let s = s.strip_prefix('%')?;
    let (base, rest) = s.split_once(',')?;
    let mut parts = rest.split(", ").skip(1);
    parts.next()?;
    let mut cur = Ty::Named(base.trim().trim_matches('"').to_string());
    let mut key = None;
    for p in parts {
        let p = p.trim().trim_end_matches(')');
        if p.starts_with('!') || !p.starts_with('i') {
            break;
        }
        let idx = p.split_whitespace().nth(1).and_then(|v| v.parse::<usize>().ok());
        cur = match cur {
            Ty::Named(n) => {
                let k = idx?;
                key = field_key(&n, k);
                types.get(&n)?.get(k)?.clone()
            }
            Ty::Arr(e) => *e,
            Ty::Lit(f) => {
                key = None;
                f.get(idx?)?.clone()
            }
            _ => return key,
        };
    }
    key
}

fn labels(s: &str, out: &mut Vec<String>) {
    let mut r = s;
    while let Some(i) = r.find("label %") {
        r = &r[i + 7..];
        let e = r.find(|c: char| c == ',' || c == ' ' || c == ']').unwrap_or(r.len());
        out.push(r[..e].trim_matches('"').to_string());
        r = &r[e..];
    }
}

fn callee(rest: &str) -> Option<Callee> {
    let b = rest.as_bytes();
    let paren = rest.find('(').unwrap_or(rest.len());
    if rest[..paren].contains(" asm ") {
        return None;
    }
    let mut j = 0;
    while j < b.len() {
        if (b[j] == b'@' || b[j] == b'%') && (j == 0 || b[j - 1] == b' ') {
            let mut p = P { s: b, i: j + 1 };
            let n = p.ident();
            if p.i < b.len() && b[p.i] == b'(' {
                return Some(if b[j] == b'@' { Callee::Direct(n) } else { Callee::Var(n) });
            }
            j = p.i;
        } else {
            j += 1;
        }
    }
    None
}

impl Func {
    fn blk(&mut self) -> &mut Blk {
        if self.blocks.is_empty() {
            self.blocks.push(Blk::default());
        }
        self.blocks.last_mut().unwrap()
    }

    fn line(&mut self, l: &str, types: &HashMap<String, Vec<Ty>>) {
        if !l.starts_with(' ') {
            if let Some((lab, _)) = l.split_once(':') {
                self.blocks.push(Blk { label: lab.trim_matches('"').to_string(), ..Default::default() });
            }
            return;
        }
        let t = l.trim();
        if self.in_switch {
            labels(t, &mut self.blk().succ);
            if t.starts_with(']') {
                self.in_switch = false;
            }
            return;
        }
        if let Some(i) = t.find("@__SCK__lsm_static_call_") {
            let r = &t[i + 24..];
            let h = &r[..r.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(r.len())];
            let h = h.rsplit_once('_').filter(|(_, n)| n.bytes().all(|c| c.is_ascii_digit())).map(|x| x.0).unwrap_or(h);
            self.hooks.insert(h.to_string());
        }
        let (lhs, rest) = match t.strip_prefix('%').and_then(|r| r.split_once(" = ")) {
            Some((a, b)) => (Some(a.to_string()), b),
            None => (None, t),
        };
        if let Some(r) = rest.strip_prefix("getelementptr") {
            if let (Some(lhs), Some(k)) = (lhs.as_ref(), gep_key(r, types)) {
                self.defs.insert(lhs.clone(), Def::Gep(k));
            }
        } else if let Some(r) = rest.strip_prefix("load ") {
            let r = r.trim_start_matches("atomic ").trim_start_matches("volatile ");
            if let (Some(lhs), Some(r)) = (lhs, r.strip_prefix("ptr, ptr ")) {
                let end = r.find(", align").or_else(|| r.find(", !")).unwrap_or(r.len());
                self.defs.insert(lhs, Def::Load(operand(&r[..end], types)));
            }
        } else if let Some(r) = rest.strip_prefix("store ") {
            let r = r.trim_start_matches("atomic ").trim_start_matches("volatile ");
            if let Some(r) = r.strip_prefix("ptr ") {
                if let Some((v, p)) = r.split_once(", ptr ") {
                    let end = p.find(", align").or_else(|| p.find(", !")).unwrap_or(p.len());
                    if let Opnd::Local(dst) | Opnd::Field(dst) = operand(&p[..end], types) {
                        let field = p.trim_start().starts_with("getelementptr");
                        self.stores.push((if field { format!("#{dst}") } else { dst }, operand(v, types)));
                    }
                }
            }
        } else if rest.contains("call ") && (rest.starts_with("call ") || rest.starts_with("tail call ")
            || rest.starts_with("musttail call ") || rest.starts_with("notail call ")) || rest.starts_with("callbr ")
        {
            let d = dbg_id(t);
            if let Some(c) = callee(rest) {
                let skip = matches!(&c, Callee::Direct(n) if SKIP.iter().any(|p| n.starts_with(p)));
                if !skip {
                    self.blk().calls.push((c, d));
                }
            }
            if rest.starts_with("callbr ") {
                if let Some(i) = rest.find(" to label") {
                    labels(&rest[i..], &mut self.blk().succ);
                }
            }
        } else if let Some(r) = rest.strip_prefix("br ") {
            let mut v = vec![];
            labels(r, &mut v);
            if r.starts_with("i1 true,") {
                v.truncate(1);
            } else if r.starts_with("i1 false,") && v.len() == 2 {
                v.remove(0);
            }
            self.blk().succ.extend(v);
        } else if rest.starts_with("switch ") || rest.starts_with("indirectbr ") {
            labels(rest, &mut self.blk().succ);
            self.in_switch = rest.ends_with('[') || (rest.contains('[') && !rest.contains(']'));
        } else if rest.starts_with("ret ") || rest == "ret void" {
            self.blk().ret = true;
        }
    }

    fn finish(mut self) -> (Done, Vec<(String, String)>) {
        if self.blocks.is_empty() {
            self.blocks.push(Blk::default());
        }
        let idx: HashMap<&str, usize> = self.blocks.iter().enumerate().map(|(i, b)| (b.label.as_str(), i)).collect();
        let succ: Vec<Vec<usize>> = self.blocks.iter().map(|b| b.succ.iter().filter_map(|s| idx.get(s.as_str()).copied()).collect()).collect();
        let keep: Vec<bool> = self.blocks.iter().enumerate().map(|(i, b)| i == 0 || b.ret || !b.calls.is_empty()).collect();
        let mut node_of = vec![usize::MAX; self.blocks.len()];
        let mut n = 0;
        for i in 0..self.blocks.len() {
            if keep[i] {
                node_of[i] = n;
                n += 1;
            }
        }
        let mut stores: HashMap<&str, Vec<&Opnd>> = HashMap::new();
        let mut fields = vec![];
        for (dst, v) in &self.stores {
            let key = match dst.strip_prefix('#') {
                Some(k) => Some(k.to_string()),
                None => match self.defs.get(dst.as_str()) {
                    Some(Def::Gep(k)) => Some(k.clone()),
                    _ => None,
                },
            };
            match (key, v) {
                (Some(k), Opnd::Global(g)) => fields.push((k, g.clone())),
                (None, _) => stores.entry(dst.as_str()).or_default().push(v),
                _ => {}
            }
        }
        let mut nodes = vec![];
        for i in 0..self.blocks.len() {
            if !keep[i] {
                continue;
            }
            let mut out = vec![];
            let mut seen = vec![false; self.blocks.len()];
            let mut st: Vec<usize> = succ[i].clone();
            while let Some(j) = st.pop() {
                if std::mem::replace(&mut seen[j], true) {
                    continue;
                }
                if keep[j] {
                    out.push(node_of[j]);
                } else {
                    st.extend(&succ[j]);
                }
            }
            out.sort_unstable();
            let calls = self.blocks[i].calls.iter().map(|(c, d)| {
                let t = match c {
                    Callee::Direct(n) => vec![Tgt::F(n.clone())],
                    Callee::Var(v) => resolve(v, &self.defs, &stores, 0),
                };
                (t, *d)
            }).collect();
            nodes.push((out, self.blocks[i].ret, calls));
        }
        let mut hooks: Vec<String> = self.hooks.drain().collect();
        hooks.sort();
        (Done { name: self.name, internal: self.internal, sp: self.sp, hooks, nodes }, fields)
    }
}

fn resolve(v: &str, defs: &HashMap<String, Def>, stores: &HashMap<&str, Vec<&Opnd>>, depth: u32) -> Vec<Tgt> {
    if depth > 4 {
        return vec![Tgt::Unknown];
    }
    let from_slot = |p: &str| -> Vec<Tgt> {
        let mut out = vec![];
        for s in stores.get(p).into_iter().flatten() {
            match s {
                Opnd::Global(g) => out.push(Tgt::F(g.clone())),
                Opnd::Local(x) => out.extend(resolve(x, defs, stores, depth + 1)),
                _ => out.push(Tgt::Unknown),
            }
        }
        if out.is_empty() {
            out.push(Tgt::Unknown);
        }
        out
    };
    match defs.get(v) {
        Some(Def::Load(Opnd::Field(k))) => vec![Tgt::Field(k.clone())],
        Some(Def::Load(Opnd::Local(p))) => match defs.get(p) {
            Some(Def::Gep(k)) => vec![Tgt::Field(k.clone())],
            _ => from_slot(p),
        },
        _ => vec![Tgt::Unknown],
    }
}

fn md_num(l: &str, key: &str) -> Option<u32> {
    let i = l.find(key)? + key.len();
    let r = &l[i..];
    r[..r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len())].parse().ok()
}

fn md_str(l: &str, key: &str) -> Option<String> {
    let i = l.find(key)? + key.len();
    let r = &l[i..];
    Some(r[..r.find('"')?].to_string())
}

/// Summarize one module. `root` is stripped from source paths.
pub fn summarize(ir: impl BufRead, root: &str) -> String {
    let mut types: HashMap<String, Vec<Ty>> = HashMap::new();
    let mut fns: Vec<Done> = vec![];
    let mut fields: Vec<(String, String)> = vec![];
    let mut internal: HashSet<String> = HashSet::new();
    let mut funcs: HashSet<String> = HashSet::new();
    let mut loc: HashMap<u32, u32> = HashMap::new();
    let mut sp: HashMap<u32, (u32, u32)> = HashMap::new();
    let mut file: HashMap<u32, String> = HashMap::new();
    let mut cur: Option<Func> = None;
    for line in ir.lines() {
        let Ok(l) = line else { break };
        if let Some(f) = cur.as_mut() {
            if l == "}" {
                let (d, fl) = cur.take().unwrap().finish();
                fns.push(d);
                fields.extend(fl);
            } else {
                f.line(&l, &types);
            }
            continue;
        }
        if let Some(r) = l.strip_prefix("define ") {
            let at = r.find(" @").map(|i| i + 2).unwrap_or(0);
            let mut p = P::new(&r[at..]);
            let name = p.ident();
            let linkage = &r[..at];
            let int = linkage.contains("internal ") || linkage.contains("private ");
            if int {
                internal.insert(name.clone());
            }
            funcs.insert(name.clone());
            let sp_id = r.rfind("!dbg !").map(|i| md_num(&r[i..], "!dbg !").unwrap_or(0)).unwrap_or(0);
            cur = Some(Func { name, internal: int, sp: sp_id, ..Default::default() });
        } else if let Some(r) = l.strip_prefix("declare ") {
            if let Some(i) = r.find(" @") {
                funcs.insert(P::new(&r[i + 2..]).ident());
            }
        } else if l.starts_with('%') && l.contains(" = type ") {
            let (n, r) = l[1..].split_once(" = type ").unwrap();
            let mut p = P::new(r);
            if let Ty::Lit(f) = p.ty() {
                types.insert(n.trim_matches('"').to_string(), f);
            }
        } else if l.starts_with('@') {
            let kw = [" global ", " constant "].iter().filter_map(|k| l.find(k).map(|i| i + k.len())).min();
            if let Some(i) = kw {
                let mut p = P::new(&l[i..]);
                let t = p.ty();
                p.val(&t, None, &mut fields);
            }
        } else if l.starts_with('!') {
            let Some(id) = l[1..].split_once(' ').and_then(|(a, _)| a.parse::<u32>().ok()) else { continue };
            if l.contains("!DILocation(") {
                if let Some(n) = md_num(&l, "line: ") {
                    loc.insert(id, n);
                }
            } else if l.contains("!DISubprogram(") {
                sp.insert(id, (md_num(&l, "file: !").unwrap_or(0), md_num(&l, "line: ").unwrap_or(0)));
            } else if l.contains("!DIFile(") {
                let f = md_str(&l, "filename: \"").unwrap_or_default();
                let d = md_str(&l, "directory: \"").unwrap_or_default();
                let full = if f.starts_with('/') { f } else { format!("{d}/{f}") };
                file.insert(id, normalize(&full, root));
            }
        }
    }
    let lk = |n: &str| if internal.contains(n) { format!("i:{n}") } else { format!("e:{n}") };
    let mut out = String::new();
    for f in &fns {
        let (fid, line) = sp.get(&f.sp).copied().unwrap_or((0, 0));
        let path = file.get(&fid).map(String::as_str).unwrap_or("?");
        let _ = writeln!(out, "F {} {} {} {}", if f.internal { 'i' } else { 'e' }, f.name, path, line);
        for h in &f.hooks {
            let _ = writeln!(out, "H {h}");
        }
        if f.nodes.len() == 1 && f.nodes[0].2.is_empty() {
            continue;
        }
        for (succ, ret, calls) in &f.nodes {
            let s = if succ.is_empty() { "-".to_string() } else { succ.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",") };
            let _ = write!(out, "N {s} {}", if *ret { 'r' } else { '-' });
            for (tg, d) in calls {
                let ts: Vec<String> = tg.iter().map(|t| match t {
                    Tgt::F(n) if funcs.contains(n) => format!("@{}", lk(n)),
                    Tgt::F(_) | Tgt::Unknown => "?".into(),
                    Tgt::Field(k) => format!("#{k}"),
                }).collect();
                let _ = write!(out, " {}:{}", loc.get(d).copied().unwrap_or(0), ts.join(","));
            }
            out.push('\n');
        }
    }
    fields.sort();
    fields.dedup();
    for (k, n) in fields {
        if funcs.contains(&n) {
            let _ = writeln!(out, "G {k} {}", lk(&n));
        }
    }
    out
}

fn normalize(p: &str, root: &str) -> String {
    let mut parts: Vec<&str> = vec![];
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let full = format!("/{}", parts.join("/"));
    let root = root.trim_end_matches('/');
    full.strip_prefix(root).map(|s| s.trim_start_matches('/').to_string()).unwrap_or(full)
}
