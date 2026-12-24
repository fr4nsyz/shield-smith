//! The one definition of what a policy expression means. Each operator has its
//! typing rule, reference evaluation, C text and SMT text side by side here;
//! nothing else in the project interprets policy expressions.

use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    U8,
    U16,
    U32,
    U64,
    S32,
    /// Kernel pointer; comparable only with NULL.
    Ptr,
}

impl Ty {
    pub const ALL: [Ty; 6] = [Ty::U8, Ty::U16, Ty::U32, Ty::U64, Ty::S32, Ty::Ptr];

    pub fn name(self) -> &'static str {
        match self {
            Ty::U8 => "u8",
            Ty::U16 => "u16",
            Ty::U32 => "u32",
            Ty::U64 => "u64",
            Ty::S32 => "s32",
            Ty::Ptr => "ptr",
        }
    }
    pub fn parse(s: &str) -> Option<Ty> {
        Ty::ALL.into_iter().find(|t| t.name() == s)
    }
    pub fn bits(self) -> u32 {
        match self {
            Ty::U8 => 8,
            Ty::U16 => 16,
            Ty::U32 | Ty::S32 => 32,
            Ty::U64 | Ty::Ptr => 64,
        }
    }
    pub fn c(self) -> &'static str {
        match self {
            Ty::U8 => "__u8",
            Ty::U16 => "__u16",
            Ty::U32 => "__u32",
            Ty::U64 | Ty::Ptr => "__u64",
            Ty::S32 => "__s32",
        }
    }
    pub fn mask(self) -> u64 {
        if self.bits() == 64 { u64::MAX } else { (1 << self.bits()) - 1 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    /// (a & b) != 0
    AnyBits,
    /// (a & b) == 0
    NoBits,
}

impl Op {
    const ALL: [Op; 8] = [Op::Eq, Op::Ne, Op::Lt, Op::Le, Op::Gt, Op::Ge, Op::AnyBits, Op::NoBits];

    pub fn name(self) -> &'static str {
        match self {
            Op::Eq => "eq",
            Op::Ne => "ne",
            Op::Lt => "lt",
            Op::Le => "le",
            Op::Gt => "gt",
            Op::Ge => "ge",
            Op::AnyBits => "any_bits",
            Op::NoBits => "no_bits",
        }
    }

    fn allows(self, t: Ty) -> bool {
        match t {
            Ty::Ptr => matches!(self, Op::Eq | Op::Ne),
            _ => true,
        }
    }

    pub fn eval(self, t: Ty, a: u64, b: u64) -> bool {
        let (a, b) = (a & t.mask(), b & t.mask());
        let ord = if t == Ty::S32 { (a as u32 as i32).cmp(&(b as u32 as i32)) } else { a.cmp(&b) };
        match self {
            Op::Eq => a == b,
            Op::Ne => a != b,
            Op::Lt => ord.is_lt(),
            Op::Le => ord.is_le(),
            Op::Gt => ord.is_gt(),
            Op::Ge => ord.is_ge(),
            Op::AnyBits => a & b != 0,
            Op::NoBits => a & b == 0,
        }
    }

    fn c(self, a: &str, b: &str) -> String {
        match self {
            Op::Eq => format!("({a} == {b})"),
            Op::Ne => format!("({a} != {b})"),
            Op::Lt => format!("({a} < {b})"),
            Op::Le => format!("({a} <= {b})"),
            Op::Gt => format!("({a} > {b})"),
            Op::Ge => format!("({a} >= {b})"),
            Op::AnyBits => format!("(({a} & {b}) != 0)"),
            Op::NoBits => format!("(({a} & {b}) == 0)"),
        }
    }

    fn smt(self, t: Ty, a: &str, b: &str) -> String {
        let s = if t == Ty::S32 { 's' } else { 'u' };
        let zero = format!("(_ bv0 {})", t.bits());
        match self {
            Op::Eq => format!("(= {a} {b})"),
            Op::Ne => format!("(distinct {a} {b})"),
            Op::Lt => format!("(bv{s}lt {a} {b})"),
            Op::Le => format!("(bv{s}le {a} {b})"),
            Op::Gt => format!("(bv{s}gt {a} {b})"),
            Op::Ge => format!("(bv{s}ge {a} {b})"),
            Op::AnyBits => format!("(distinct (bvand {a} {b}) {zero})"),
            Op::NoBits => format!("(= (bvand {a} {b}) {zero})"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Term {
    Const(Ty, u64),
    Var(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Cmp(Op, String, Term),
    Pred(String),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
}

const MAX_DEPTH: usize = 16;

fn parse_term(v: &Value) -> Result<Term, String> {
    if let Some(s) = v.as_str() {
        return Ok(Term::Var(s.into()));
    }
    let o = v.as_object().filter(|o| o.len() == 1)
        .ok_or_else(|| format!("operand must be a state name or a typed constant like {{\"u16\": 10}}, got {v}"))?;
    let (t, n) = o.iter().next().unwrap();
    let ty = Ty::parse(t).ok_or_else(|| format!("unsupported constant type {t:?}"))?;
    let n = match n {
        Value::String(s) => s.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()),
        n if ty == Ty::S32 => n.as_i64().filter(|i| i32::try_from(*i).is_ok()).map(|i| i as u64 & ty.mask()),
        n => n.as_u64(),
    }.ok_or_else(|| format!("bad {t} constant {n}"))?;
    if n > ty.mask() {
        return Err(format!("constant {n} does not fit {t}"));
    }
    if ty == Ty::Ptr && n != 0 {
        return Err("a ptr constant can only be 0 (NULL)".into());
    }
    Ok(Term::Const(ty, n))
}

impl Expr {
    pub fn parse(v: &Value) -> Result<Expr, String> {
        Self::parse_at(v, 0)
    }

    fn parse_at(v: &Value, depth: usize) -> Result<Expr, String> {
        if depth > MAX_DEPTH {
            return Err(format!("expression nested deeper than {MAX_DEPTH}"));
        }
        let a = v.as_array().ok_or_else(|| format!("expression must be an array [operator, ...], got {v}"))?;
        let op = a.first().and_then(|o| o.as_str()).ok_or("expression has no operator")?;
        let rest = &a[1..];
        let sub = || rest.iter().map(|x| Self::parse_at(x, depth + 1)).collect::<Result<Vec<_>, _>>();
        match op {
            "and" | "or" if rest.is_empty() => Err(format!("{op:?} needs at least one operand")),
            "and" => Ok(Expr::And(sub()?)),
            "or" => Ok(Expr::Or(sub()?)),
            "not" if rest.len() == 1 => Ok(Expr::Not(Box::new(sub()?.remove(0)))),
            "pred" if rest.len() == 1 => Ok(Expr::Pred(rest[0].as_str().ok_or("pred needs a predicate id")?.into())),
            _ => {
                let o = Op::ALL.into_iter().find(|o| o.name() == op).ok_or_else(|| format!("unsupported operator {op:?}"))?;
                if rest.len() != 2 {
                    return Err(format!("{op:?} needs a state name and one operand"));
                }
                let var = rest[0].as_str().ok_or_else(|| format!("left side of {op:?} must be a state name"))?;
                Ok(Expr::Cmp(o, var.into(), parse_term(&rest[1])?))
            }
        }
    }

    pub fn to_json(&self) -> Value {
        let list = |op: &str, v: &[Expr]| Value::Array(std::iter::once(json!(op)).chain(v.iter().map(Expr::to_json)).collect());
        match self {
            Expr::Cmp(o, v, Term::Var(b)) => json!([o.name(), v, b]),
            Expr::Cmp(o, v, Term::Const(t, n)) => {
                let n = if *t == Ty::S32 { json!(*n as u32 as i32) } else { json!(n) };
                json!([o.name(), v, { t.name(): n }])
            }
            Expr::Pred(p) => json!(["pred", p]),
            Expr::And(v) => list("and", v),
            Expr::Or(v) => list("or", v),
            Expr::Not(e) => json!(["not", e.to_json()]),
        }
    }

    fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a Expr)) {
        f(self);
        match self {
            Expr::And(v) | Expr::Or(v) => v.iter().for_each(|e| e.walk(f)),
            Expr::Not(e) => e.walk(f),
            _ => {}
        }
    }

    pub fn preds(&self) -> Vec<&str> {
        let mut out = vec![];
        self.walk(&mut |e| if let Expr::Pred(p) = e { out.push(p.as_str()) });
        out
    }

    pub fn vars(&self) -> Vec<&str> {
        let mut out = vec![];
        self.walk(&mut |e| if let Expr::Cmp(_, v, t) = e {
            out.push(v.as_str());
            if let Term::Var(b) = t { out.push(b) }
        });
        out
    }

    pub fn consts(&self) -> Vec<(&str, u64)> {
        let mut out = vec![];
        self.walk(&mut |e| if let Expr::Cmp(_, v, Term::Const(_, n)) = e { out.push((v.as_str(), *n)) });
        out
    }

    /// Type errors, undeclared names, and misplaced comparisons or references.
    /// Policy-level expressions (attack, deny, permit) may only combine
    /// predicates, so that every comparison sits in a predicate with evidence.
    pub fn check(&self, state: &BTreeMap<&str, Ty>, preds: Option<&[&str]>) -> Vec<String> {
        let mut out = vec![];
        self.walk(&mut |e| match (e, preds) {
            (Expr::Cmp(..), Some(_)) => out.push("comparison outside a predicate; move it into a predicate with evidence".into()),
            (Expr::Pred(p), None) => out.push(format!("predicate {p:?} referenced inside a predicate")),
            (Expr::Pred(p), Some(ps)) if !ps.contains(&p.as_str()) => out.push(format!("undeclared predicate {p:?}")),
            (Expr::Cmp(o, v, t), None) => {
                let Some(&vt) = state.get(v.as_str()) else {
                    return out.push(format!("undeclared state {v:?}"));
                };
                let tt = match t {
                    Term::Const(t, _) => Some(*t),
                    Term::Var(b) => state.get(b.as_str()).copied(),
                };
                match tt {
                    None => out.push(format!("undeclared state in the right operand of {:?} {v:?}", o.name())),
                    Some(tt) if tt != vt => out.push(format!("type mismatch: {v:?} is {}, compared with {}", vt.name(), tt.name())),
                    _ if !o.allows(vt) => out.push(format!("operator {:?} is not defined for {}", o.name(), vt.name())),
                    _ => {}
                }
            }
            _ => {}
        });
        out
    }

    pub fn eval(&self, st: &BTreeMap<&str, (Ty, u64)>, preds: &BTreeMap<&str, bool>) -> bool {
        match self {
            Expr::Cmp(o, v, t) => {
                let (ty, a) = st[v.as_str()];
                let b = match t {
                    Term::Const(_, n) => *n,
                    Term::Var(b) => st[b.as_str()].1,
                };
                o.eval(ty, a, b)
            }
            Expr::Pred(p) => preds[p.as_str()],
            Expr::And(v) => v.iter().all(|e| e.eval(st, preds)),
            Expr::Or(v) => v.iter().any(|e| e.eval(st, preds)),
            Expr::Not(e) => !e.eval(st, preds),
        }
    }

    /// State `x` is `s_x` and predicate `y` is `p_y` in both outputs, so no
    /// specification name can collide with a C or SMT name.
    pub fn c(&self) -> String {
        let join = |v: &[Expr], op: &str| format!("({})", v.iter().map(Expr::c).collect::<Vec<_>>().join(op));
        match self {
            Expr::Cmp(o, v, Term::Var(b)) => o.c(&format!("s_{v}"), &format!("s_{b}")),
            Expr::Cmp(o, v, Term::Const(t, n)) => o.c(&format!("s_{v}"), &format!("({}){n:#x}ULL", t.c())),
            Expr::Pred(p) => format!("p_{p}"),
            Expr::And(v) => join(v, " && "),
            Expr::Or(v) => join(v, " || "),
            Expr::Not(e) => format!("(!{})", e.c()),
        }
    }

    pub fn smt(&self, state: &BTreeMap<&str, Ty>) -> String {
        let join = |v: &[Expr], op: &str| format!("({op} {})", v.iter().map(|e| e.smt(state)).collect::<Vec<_>>().join(" "));
        match self {
            Expr::Cmp(o, v, t) => {
                let ty = state[v.as_str()];
                let b = match t {
                    Term::Var(b) => format!("s_{b}"),
                    Term::Const(_, n) => format!("(_ bv{n} {})", ty.bits()),
                };
                o.smt(ty, &format!("s_{v}"), &b)
            }
            Expr::Pred(p) => format!("p_{p}"),
            Expr::And(v) => join(v, "and"),
            Expr::Or(v) => join(v, "or"),
            Expr::Not(e) => format!("(not {})", e.smt(state)),
        }
    }
}
