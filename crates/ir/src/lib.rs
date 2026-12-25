//! The security specification: the contract between whoever analysed the
//! vulnerability (usually an AI, so untrusted) and the deterministic tools.
//!
//! Version 1 covers one kind of policy: a stateless allow/deny decision at one
//! BPF-LSM hook, over hook arguments, kernel fields reached from them, and the
//! caller's uid. Anything else (maps, locks, bitfields, strings, loops, other
//! hook kinds) is rejected, never approximated. See docs/specification.md.

pub mod compile;
pub mod evidence;
pub mod expr;
pub mod sha256;

use expr::{Expr, Ty};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA_VERSION: u64 = 1;

/// Limits on a citation, so that a quote pins down one place in the source.
const MIN_QUOTE: usize = 10;
const MAX_LINES: u64 = 20;

const ERRNOS: [(&str, i32); 3] = [("EPERM", 1), ("EACCES", 13), ("EBUSY", 16)];

/// A fact the author may not know. Unknown is stated with a reason, never omitted.
#[derive(Clone, Debug, PartialEq)]
pub enum Known<T> {
    Is(T),
    Unknown(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Arg {
    pub name: String,
    pub pointer: bool,
    /// Stated for exactly the pointers the state is read through.
    pub on_null: Option<OnNull>,
}

/// What a call with a NULL argument means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnNull {
    /// The kernel never does it (an assumption).
    Never,
    Allow,
    Deny,
}

const ON_NULL: [(&str, OnNull); 3] = [("never", OnNull::Never), ("allow", OnNull::Allow), ("deny", OnNull::Deny)];

#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    /// Hook argument, then [struct, member] hops. No hops: the argument itself.
    Arg(String, Vec<(String, String)>),
    CurrentUid,
}

#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub name: String,
    pub ty: Ty,
    pub from: Source,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Predicate {
    pub id: String,
    pub description: String,
    pub expr: Expr,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Permit {
    pub id: String,
    pub description: String,
    pub when: Expr,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Invariant {
    pub id: String,
    pub statement: String,
    pub predicates: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mitigation {
    DenyRule,
    None,
    Unknown,
}

const MITIGATIONS: [(&str, Mitigation); 3] =
    [("deny_rule", Mitigation::DenyRule), ("none", Mitigation::None), ("unknown", Mitigation::Unknown)];

#[derive(Clone, Debug, PartialEq)]
pub struct AttackPath {
    pub id: String,
    pub description: String,
    pub entry_points: Vec<String>,
    pub mitigation: Mitigation,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Assumption {
    pub id: String,
    pub statement: String,
    pub critical: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub id: String,
    pub file: String,
    pub function: Option<String>,
    pub lines: (u64, u64),
    pub quote: String,
    pub supports: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Spec {
    pub cve: String,
    pub source_tree: String,
    pub versions: Known<String>,
    pub configs: Known<Vec<String>>,
    pub operation: String,
    pub file: String,
    pub function: String,
    pub operation_evidence: Vec<String>,
    pub privileges: Known<String>,
    pub hook: String,
    pub args: Vec<Arg>,
    pub state: Vec<State>,
    pub predicates: Vec<Predicate>,
    pub attack: Expr,
    pub deny: Expr,
    pub errno: String,
    pub deny_on_read_failure: bool,
    pub permit: Vec<Permit>,
    pub invariants: Vec<Invariant>,
    pub attack_paths: Vec<AttackPath>,
    pub assumptions: Vec<Assumption>,
    pub limitations: Vec<String>,
    pub evidence: Vec<Evidence>,
}

/// Collects every problem, so an author gets the full list in one round.
struct Reader {
    problems: Vec<String>,
}

impl Reader {
    fn bad(&mut self, at: &str, why: impl std::fmt::Display) {
        self.problems.push(format!("{at}: {why}"));
    }

    /// Checks the exact key set: a missing or unknown key is a problem.
    fn object<'a>(&mut self, v: &'a Value, at: &str, keys: &[&str]) -> Option<&'a Map<String, Value>> {
        let Some(o) = v.as_object() else {
            self.bad(at, "must be an object");
            return None;
        };
        for k in o.keys().filter(|k| !keys.contains(&k.as_str())) {
            self.bad(at, format!("unsupported key {k:?}"));
        }
        for k in keys.iter().filter(|k| !o.contains_key(**k)) {
            self.bad(at, format!("missing required key {k:?}"));
        }
        Some(o)
    }

    fn text(&mut self, v: &Value, at: &str) -> String {
        match v.as_str() {
            Some(s) if !s.trim().is_empty() => s.into(),
            _ => {
                self.bad(at, "must be a non-empty string");
                String::new()
            }
        }
    }

    /// Ends up in a C comment, so it must be nothing but an id.
    fn cve(&mut self, v: &Value) -> String {
        let s = self.text(v, "cve");
        let digits = |x: &str, min: usize| x.len() >= min && x.bytes().all(|b| b.is_ascii_digit());
        if !s.strip_prefix("CVE-").and_then(|r| r.split_once('-')).is_some_and(|(y, n)| y.len() == 4 && digits(y, 4) && digits(n, 4)) {
            self.bad("cve", format!("{s:?} is not a CVE id (CVE-YYYY-NNNN)"));
        }
        s
    }

    /// Lower-case name, safe inside C and SMT once prefixed.
    fn ident(&mut self, v: &Value, at: &str) -> String {
        let s = self.text(v, at);
        if !s.is_empty() && !is_ident(&s) {
            self.bad(at, format!("{s:?} is not a name ([a-z][a-z0-9_]*)"));
        }
        s
    }

    fn c_path(&mut self, v: &Value, at: &str) -> String {
        let s = self.text(v, at);
        if !s.split('.').all(is_c_ident) {
            self.bad(at, format!("{s:?} is not a C name"));
        }
        s
    }

    fn boolean(&mut self, v: &Value, at: &str) -> bool {
        v.as_bool().unwrap_or_else(|| {
            self.bad(at, "must be true or false");
            false
        })
    }

    fn list<T>(&mut self, v: &Value, at: &str, min: usize, mut f: impl FnMut(&mut Self, &Value, &str) -> Option<T>) -> Vec<T> {
        let Some(a) = v.as_array() else {
            self.bad(at, "must be an array");
            return vec![];
        };
        if a.len() < min {
            self.bad(at, format!("needs at least {min} entry"));
        }
        a.iter().enumerate().filter_map(|(i, x)| f(self, x, &format!("{at}[{i}]"))).collect()
    }

    fn texts(&mut self, v: &Value, at: &str, min: usize) -> Vec<String> {
        self.list(v, at, min, |r, x, at| Some(r.text(x, at)))
    }

    fn known<T>(&mut self, v: &Value, at: &str, f: impl FnOnce(&mut Self, &Value) -> T) -> Known<T> {
        if v.is_object() {
            let o = self.object(v, at, &["unknown"]);
            let why = o.map(|o| o.get("unknown").cloned().unwrap_or(Value::Null)).unwrap_or(Value::Null);
            return Known::Unknown(self.text(&why, &format!("{at}.unknown")));
        }
        Known::Is(f(self, v))
    }

    fn expr(&mut self, v: &Value, at: &str) -> Expr {
        Expr::parse(v).unwrap_or_else(|e| {
            self.bad(at, e);
            Expr::And(vec![])
        })
    }
}

fn is_ident(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase()) && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_c_ident(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Spec {
    /// Parse and validate. Returns every problem found; a spec is only ever
    /// constructed from input that has none.
    pub fn parse(v: &Value) -> Result<Spec, Vec<String>> {
        let mut r = Reader { problems: vec![] };
        match v.get("schema_version").and_then(|x| x.as_u64()) {
            Some(SCHEMA_VERSION) => {}
            _ => return Err(vec![format!("schema_version: only version {SCHEMA_VERSION} is supported")]),
        }
        let keys = ["schema_version", "cve", "source_tree", "affected", "vulnerable_operation", "privileges", "hook", "args",
                    "state", "predicates", "attack", "deny", "default", "permit", "invariants", "attack_paths", "assumptions",
                    "limitations", "evidence"];
        r.object(v, "spec", &keys);
        r.object(&v["affected"], "affected", &["versions", "configs"]);
        r.object(&v["vulnerable_operation"], "vulnerable_operation", &["summary", "file", "function", "evidence"]);
        r.object(&v["deny"], "deny", &["when", "errno", "on_read_failure"]);
        let op = &v["vulnerable_operation"];
        let spec = Spec {
            cve: r.cve(&v["cve"]),
            source_tree: r.text(&v["source_tree"], "source_tree"),
            versions: r.known(&v["affected"]["versions"], "affected.versions", |r, x| r.text(x, "affected.versions")),
            configs: r.known(&v["affected"]["configs"], "affected.configs", |r, x| r.texts(x, "affected.configs", 1)),
            operation: r.text(&op["summary"], "vulnerable_operation.summary"),
            file: r.text(&op["file"], "vulnerable_operation.file"),
            function: r.c_path(&op["function"], "vulnerable_operation.function"),
            operation_evidence: r.texts(&op["evidence"], "vulnerable_operation.evidence", 1),
            privileges: r.known(&v["privileges"], "privileges", |r, x| r.text(x, "privileges")),
            hook: r.ident(&v["hook"], "hook"),
            args: r.list(&v["args"], "args", 1, |r, x, at| {
                let keys: &[&str] = if x.get("null").is_some() { &["name", "kind", "null"] } else { &["name", "kind"] };
                let o = r.object(x, at, keys)?;
                let pointer = match o.get("kind").and_then(|k| k.as_str()) {
                    Some("pointer") => true,
                    Some("scalar") => false,
                    _ => {
                        r.bad(at, "kind must be \"pointer\" or \"scalar\"");
                        false
                    }
                };
                let on_null = o.get("null").and_then(|n| {
                    let rule = ON_NULL.iter().find(|m| *n == m.0).map(|m| m.1);
                    if rule.is_none() {
                        r.bad(at, "null must be \"never\", \"allow\" or \"deny\"");
                    }
                    rule
                });
                Some(Arg { name: r.ident(&x["name"], at), pointer, on_null })
            }),
            state: r.list(&v["state"], "state", 1, |r, x, at| {
                r.object(x, at, &["name", "type", "from"])?;
                let name = r.ident(&x["name"], at);
                let Some(ty) = x["type"].as_str().and_then(Ty::parse) else {
                    r.bad(at, format!("unsupported type {}", x["type"]));
                    return None;
                };
                let from = if x["from"] == json!({"current": "uid"}) {
                    Source::CurrentUid
                } else if let Some(a) = x["from"].as_array().filter(|a| !a.is_empty()) {
                    let hops = a[1..].iter().filter_map(|h| match h.as_array().map(Vec::as_slice) {
                        Some([s, m]) => Some((r.c_path(s, at), r.c_path(m, at))),
                        _ => {
                            r.bad(at, "each hop must be [struct, member]");
                            None
                        }
                    }).collect();
                    Source::Arg(r.ident(&a[0], at), hops)
                } else {
                    r.bad(at, "from must be [argument, [struct, member], ...] or {\"current\": \"uid\"}");
                    return None;
                };
                Some(State { name, ty, from })
            }),
            predicates: r.list(&v["predicates"], "predicates", 1, |r, x, at| {
                r.object(x, at, &["id", "description", "expr", "evidence"])?;
                Some(Predicate {
                    id: r.ident(&x["id"], at),
                    description: r.text(&x["description"], &format!("{at}.description")),
                    expr: r.expr(&x["expr"], &format!("{at}.expr")),
                    evidence: r.texts(&x["evidence"], &format!("{at}.evidence"), 1),
                })
            }),
            attack: r.expr(&v["attack"], "attack"),
            deny: r.expr(&v["deny"]["when"], "deny.when"),
            errno: r.text(&v["deny"]["errno"], "deny.errno"),
            deny_on_read_failure: match v["deny"]["on_read_failure"].as_str() {
                Some("deny") => true,
                Some("allow") => false,
                _ => {
                    r.bad("deny.on_read_failure", "must be \"deny\" or \"allow\"");
                    true
                }
            },
            permit: r.list(&v["permit"], "permit", 1, |r, x, at| {
                r.object(x, at, &["id", "description", "when"])?;
                Some(Permit {
                    id: r.ident(&x["id"], at),
                    description: r.text(&x["description"], &format!("{at}.description")),
                    when: r.expr(&x["when"], &format!("{at}.when")),
                })
            }),
            invariants: r.list(&v["invariants"], "invariants", 1, |r, x, at| {
                r.object(x, at, &["id", "statement", "predicates"])?;
                Some(Invariant {
                    id: r.ident(&x["id"], at),
                    statement: r.text(&x["statement"], &format!("{at}.statement")),
                    predicates: r.texts(&x["predicates"], &format!("{at}.predicates"), 1),
                })
            }),
            attack_paths: r.list(&v["attack_paths"], "attack_paths", 1, |r, x, at| {
                r.object(x, at, &["id", "description", "entry_points", "mitigation", "evidence"])?;
                let mitigation = MITIGATIONS.iter().find(|m| x["mitigation"] == m.0).map(|m| m.1).unwrap_or_else(|| {
                    r.bad(at, "mitigation must be \"deny_rule\", \"none\" or \"unknown\"");
                    Mitigation::Unknown
                });
                Some(AttackPath {
                    id: r.ident(&x["id"], at),
                    description: r.text(&x["description"], &format!("{at}.description")),
                    entry_points: r.texts(&x["entry_points"], &format!("{at}.entry_points"), 1),
                    mitigation,
                    evidence: r.texts(&x["evidence"], &format!("{at}.evidence"), 0),
                })
            }),
            assumptions: r.list(&v["assumptions"], "assumptions", 0, |r, x, at| {
                r.object(x, at, &["id", "statement", "critical"])?;
                Some(Assumption {
                    id: r.ident(&x["id"], at),
                    statement: r.text(&x["statement"], &format!("{at}.statement")),
                    critical: r.boolean(&x["critical"], &format!("{at}.critical")),
                })
            }),
            limitations: r.texts(&v["limitations"], "limitations", 0),
            evidence: r.list(&v["evidence"], "evidence", 1, |r, x, at| {
                r.object(x, at, &["id", "file", "function", "lines", "quote", "supports"])?;
                let lines = match x["lines"].as_array().map(|l| l.iter().filter_map(Value::as_u64).collect::<Vec<_>>()).as_deref() {
                    Some([a, b]) if 1 <= *a && a <= b => (*a, *b),
                    _ => {
                        r.bad(at, "lines must be [first, last]");
                        (1, 1)
                    }
                };
                if lines.1 - lines.0 >= MAX_LINES {
                    r.bad(at, format!("lines may span at most {MAX_LINES} lines"));
                }
                let quote = r.text(&x["quote"], &format!("{at}.quote"));
                if quote.chars().filter(|c| !c.is_whitespace()).count() < MIN_QUOTE {
                    r.bad(at, format!("the quote is too short to identify a line (at least {MIN_QUOTE} characters)"));
                }
                Some(Evidence {
                    id: r.ident(&x["id"], at),
                    file: r.text(&x["file"], &format!("{at}.file")),
                    // null: a definition outside any function, e.g. a constant.
                    function: if x["function"].is_null() { None } else { Some(r.c_path(&x["function"], at)) },
                    lines,
                    quote,
                    supports: r.text(&x["supports"], &format!("{at}.supports")),
                })
            }),
        };
        if v["default"] != "allow" {
            r.bad("default", "must be \"allow\", the only supported default");
        }
        if r.problems.is_empty() {
            spec.semantics(&mut r);
        }
        if r.problems.is_empty() { Ok(spec) } else { Err(r.problems) }
    }

    pub fn types(&self) -> BTreeMap<&str, Ty> {
        self.state.iter().map(|s| (s.name.as_str(), s.ty)).collect()
    }

    fn semantics(&self, r: &mut Reader) {
        let mut unique = |what: &str, ids: Vec<&str>| {
            let mut seen = BTreeSet::new();
            for i in ids {
                if !seen.insert(i) {
                    r.bad(what, format!("duplicate name {i:?}"));
                }
            }
        };
        unique("args", self.args.iter().map(|x| x.name.as_str()).collect());
        unique("state", self.state.iter().map(|x| x.name.as_str()).collect());
        unique("predicates", self.predicates.iter().map(|x| x.id.as_str()).collect());
        unique("permit", self.permit.iter().map(|x| x.id.as_str()).collect());
        unique("invariants", self.invariants.iter().map(|x| x.id.as_str()).collect());
        unique("attack_paths", self.attack_paths.iter().map(|x| x.id.as_str()).collect());
        unique("assumptions", self.assumptions.iter().map(|x| x.id.as_str()).collect());
        unique("evidence", self.evidence.iter().map(|x| x.id.as_str()).collect());

        if !ERRNOS.iter().any(|e| e.0 == self.errno) {
            r.bad("deny.errno", format!("unsupported errno {:?}", self.errno));
        }
        for s in &self.state {
            let at = format!("state {:?}", s.name);
            match &s.from {
                Source::CurrentUid if s.ty != Ty::U32 => r.bad(&at, "the current uid is u32"),
                Source::CurrentUid => {}
                Source::Arg(a, hops) => match self.args.iter().find(|x| x.name == *a) {
                    None => r.bad(&at, format!("undeclared argument {a:?}")),
                    Some(x) if x.pointer != (!hops.is_empty() || s.ty == Ty::Ptr) => {
                        r.bad(&at, format!("{a:?} is a {}, which does not fit this read", if x.pointer { "pointer" } else { "scalar" }));
                    }
                    _ => {}
                },
            }
        }
        for a in &self.args {
            let followed = self.state.iter().any(|s| matches!(&s.from, Source::Arg(n, hops) if *n == a.name && !hops.is_empty()));
            match a.on_null {
                None if followed => r.bad("args", format!("{:?} is read through, so \"null\" must say what a call without it means: \"never\", \"allow\" or \"deny\"", a.name)),
                Some(_) if !followed => r.bad("args", format!("{:?} is not read through, so \"null\" has no meaning for it", a.name)),
                _ => {}
            }
        }
        let types = self.types();
        let preds: Vec<&str> = self.predicates.iter().map(|p| p.id.as_str()).collect();
        for p in &self.predicates {
            for e in p.expr.check(&types, None) {
                r.bad(&format!("predicate {:?}", p.id), e);
            }
        }
        let mut used: BTreeSet<&str> = BTreeSet::new();
        let policies = [("attack".to_string(), &self.attack), ("deny.when".into(), &self.deny)].into_iter()
            .chain(self.permit.iter().map(|p| (format!("permit {:?}", p.id), &p.when)));
        for (at, e) in policies {
            for p in e.check(&types, Some(&preds)) {
                r.bad(&at, p);
            }
            used.extend(e.preds());
        }
        // Dead declarations usually mean the author forgot a condition.
        for p in preds.iter().filter(|p| !used.contains(**p)) {
            r.bad("predicates", format!("{p:?} is declared but no rule uses it"));
        }
        let read: BTreeSet<&str> = self.predicates.iter().flat_map(|p| p.expr.vars()).collect();
        for s in self.state.iter().filter(|s| !read.contains(s.name.as_str())) {
            r.bad("state", format!("{:?} is declared but no predicate uses it", s.name));
        }
        let denied = self.deny.preds();
        for i in &self.invariants {
            for p in i.predicates.iter().filter(|p| !denied.contains(&p.as_str())) {
                r.bad(&format!("invariant {:?}", i.id), format!("predicate {p:?} is not part of deny.when, so nothing enforces it"));
            }
        }
        let ev: BTreeSet<&str> = self.evidence.iter().map(|e| e.id.as_str()).collect();
        let cites = std::iter::once(("vulnerable_operation".to_string(), &self.operation_evidence))
            .chain(self.predicates.iter().map(|p| (format!("predicate {:?}", p.id), &p.evidence)))
            .chain(self.attack_paths.iter().map(|p| (format!("attack path {:?}", p.id), &p.evidence)));
        for (at, ids) in cites {
            for i in ids.iter().filter(|i| !ev.contains(i.as_str())) {
                r.bad(&at, format!("cites undeclared evidence {i:?}"));
            }
        }
        if !self.attack_paths.iter().any(|p| p.mitigation == Mitigation::DenyRule) {
            r.bad("attack_paths", "no path is mitigated by the deny rule");
        }
    }

    pub fn errno_value(&self) -> i32 {
        ERRNOS.iter().find(|e| e.0 == self.errno).map(|e| e.1).expect("validated errno")
    }

    pub fn to_json(&self) -> Value {
        fn known<T>(k: &Known<T>, f: impl Fn(&T) -> Value) -> Value {
            match k {
                Known::Is(t) => f(t),
                Known::Unknown(why) => json!({"unknown": why}),
            }
        }
        json!({
            "schema_version": SCHEMA_VERSION,
            "cve": self.cve,
            "source_tree": self.source_tree,
            "affected": {"versions": known(&self.versions, |v| json!(v)), "configs": known(&self.configs, |v| json!(v))},
            "vulnerable_operation": {"summary": self.operation, "file": self.file, "function": self.function, "evidence": self.operation_evidence},
            "privileges": known(&self.privileges, |v| json!(v)),
            "hook": self.hook,
            "args": self.args.iter().map(|a| {
                let mut v = json!({"name": a.name, "kind": if a.pointer { "pointer" } else { "scalar" }});
                if let Some(rule) = a.on_null {
                    v["null"] = json!(ON_NULL.iter().find(|m| m.1 == rule).unwrap().0);
                }
                v
            }).collect::<Vec<_>>(),
            "state": self.state.iter().map(|s| json!({"name": s.name, "type": s.ty.name(), "from": match &s.from {
                Source::CurrentUid => json!({"current": "uid"}),
                Source::Arg(a, hops) => Value::Array(std::iter::once(json!(a)).chain(hops.iter().map(|h| json!([h.0, h.1]))).collect()),
            }})).collect::<Vec<_>>(),
            "predicates": self.predicates.iter().map(|p| json!({"id": p.id, "description": p.description, "expr": p.expr.to_json(), "evidence": p.evidence})).collect::<Vec<_>>(),
            "attack": self.attack.to_json(),
            "deny": {"when": self.deny.to_json(), "errno": self.errno, "on_read_failure": if self.deny_on_read_failure { "deny" } else { "allow" }},
            "default": "allow",
            "permit": self.permit.iter().map(|p| json!({"id": p.id, "description": p.description, "when": p.when.to_json()})).collect::<Vec<_>>(),
            "invariants": self.invariants.iter().map(|i| json!({"id": i.id, "statement": i.statement, "predicates": i.predicates})).collect::<Vec<_>>(),
            "attack_paths": self.attack_paths.iter().map(|p| json!({"id": p.id, "description": p.description, "entry_points": p.entry_points,
                "mitigation": MITIGATIONS.iter().find(|m| m.1 == p.mitigation).unwrap().0, "evidence": p.evidence})).collect::<Vec<_>>(),
            "assumptions": self.assumptions.iter().map(|a| json!({"id": a.id, "statement": a.statement, "critical": a.critical})).collect::<Vec<_>>(),
            "limitations": self.limitations,
            "evidence": self.evidence.iter().map(|e| json!({"id": e.id, "file": e.file, "function": e.function, "lines": [e.lines.0, e.lines.1],
                "quote": e.quote, "supports": e.supports})).collect::<Vec<_>>(),
        })
    }

    /// Canonical bytes: sorted keys, no whitespace, constants in decimal.
    pub fn canonical(&self) -> String {
        self.to_json().to_string()
    }

    pub fn hash(&self) -> String {
        sha256::hex(self.canonical().as_bytes())
    }
}
