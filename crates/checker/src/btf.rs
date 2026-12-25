//! Kernel type information (BTF): the field a CO-RE relocation follows, and
//! the argument types of a function.

use crate::Error;
use crate::elf::{cstr, u32le};

type R<T> = Result<T, Error>;

const PTR: u32 = 2;
const ARRAY: u32 = 3;
const STRUCT: u32 = 4;
const UNION: u32 = 5;
const FWD: u32 = 7;
const FUNC: u32 = 12;
const FUNC_PROTO: u32 = 13;

pub struct Btf<'a> {
    data: &'a [u8],
    strings: usize,
    /// Offset of each type record. Ids start at 1; 0 is void.
    types: Vec<usize>,
}

impl<'a> Btf<'a> {
    pub fn parse(data: &'a [u8]) -> R<Btf<'a>> {
        if data.get(..2) != Some(&[0x9f, 0xeb]) {
            return Err("not little-endian BTF".into());
        }
        let (hdr, len) = (u32le(data, 4)? as usize, u32le(data, 12)? as usize);
        let start = hdr + u32le(data, 8)? as usize;
        let mut b = Btf { data, strings: hdr + u32le(data, 16)? as usize, types: vec![0] };
        let mut p = start;
        while p < start + len {
            b.types.push(p);
            let info = u32le(data, p + 4)?;
            let n = (info & 0xffff) as usize;
            p += 12 + match info >> 24 & 0x1f {
                1 | 14 | 17 => 4,
                ARRAY => 12,
                STRUCT | UNION | 15 | 19 => 12 * n,
                6 | FUNC_PROTO => 8 * n,
                PTR | FWD..=FUNC | 16 | 18 => 0,
                k => return Err(format!("unknown BTF kind {k}")),
            };
        }
        Ok(b)
    }

    pub fn string(&self, at: u32) -> R<String> {
        cstr(self.data, self.strings + at as usize)
    }

    fn word(&self, at: usize) -> R<u32> {
        u32le(self.data, at)
    }

    /// (record offset, kind)
    fn record(&self, id: u32) -> R<(usize, u32)> {
        let at = *self.types.get(id as usize).filter(|_| id != 0).ok_or("bad BTF type id")?;
        Ok((at, self.word(at + 4)? >> 24 & 0x1f))
    }

    /// Follows qualifiers, and typedefs if asked, to (record offset, kind).
    fn resolve(&self, mut id: u32, typedefs: bool) -> R<(usize, u32)> {
        for _ in 0..32 {
            let (at, kind) = self.record(id)?;
            if !(matches!(kind, 9..=11 | 18) || typedefs && kind == 8) {
                return Ok((at, kind));
            }
            id = self.word(at + 8)?;
            if id == 0 {
                break;
            }
        }
        Err("BTF type has no definition".into())
    }

    /// The field reached from a type by a CO-RE access string, as
    /// "struct.member.member". Anonymous members are left out, as in C.
    pub fn field(&self, type_id: u32, access: &str) -> R<String> {
        let bad = || format!("bad CO-RE access {access:?}");
        let mut steps = access.split(':').map(|s| s.parse::<usize>().map_err(|_| bad()));
        if steps.next().transpose()? != Some(0) {
            return Err("CO-RE access into an array of structs".into());
        }
        let (mut at, mut kind) = self.resolve(type_id, true)?;
        let mut name = self.string(self.word(at)?)?;
        for i in steps {
            let i = i?;
            let next = match kind {
                ARRAY => {
                    name += &format!("[{i}]");
                    self.word(at + 12)?
                }
                STRUCT | UNION if i < (self.word(at + 4)? & 0xffff) as usize => {
                    let m = at + 12 + 12 * i;
                    let n = self.string(self.word(m)?)?;
                    if !n.is_empty() {
                        name += &format!(".{n}");
                    }
                    self.word(m + 4)?
                }
                _ => return Err(bad()),
            };
            (at, kind) = self.resolve(next, true)?;
        }
        Ok(name)
    }

    /// Argument types of a function, in the form `plain_type` gives.
    pub fn arguments(&self, function: &str) -> Option<Vec<String>> {
        let proto = (1..self.types.len() as u32).find_map(|id| {
            let (at, kind) = self.record(id).ok()?;
            (kind == FUNC && self.string(self.word(at).ok()?).ok()? == function).then(|| self.word(at + 8).ok())?
        })?;
        let (at, _) = self.record(proto).ok().filter(|r| r.1 == FUNC_PROTO)?;
        let n = (self.word(at + 4).ok()? & 0xffff) as usize;
        (0..n).map(|i| self.type_name(self.word(at + 12 + 8 * i + 4).ok()?)).collect()
    }

    fn type_name(&self, id: u32) -> Option<String> {
        if id == 0 {
            return Some("void".into());
        }
        let Ok((at, kind)) = self.resolve(id, false) else {
            return Some("void".into());
        };
        if kind == PTR {
            return Some(self.type_name(self.word(at + 8).ok()?)? + "*");
        }
        let tag = match kind {
            STRUCT => "struct ",
            UNION => "union ",
            FWD if self.word(at + 4).ok()? >> 31 == 1 => "union ",
            FWD => "struct ",
            6 | 19 => "enum ",
            _ => "",
        };
        Some(plain_type(&format!("{tag}{}", self.string(self.word(at).ok()?).ok()?)))
    }
}

/// One spelling for a C type, so that source text and BTF compare equal:
/// no qualifiers, no space before '*', integer words in a fixed order.
pub fn plain_type(c: &str) -> String {
    let base = c.replace('*', " ");
    let stars = c.matches('*').count();
    let mut words: Vec<&str> = base.split_whitespace().filter(|w| !matches!(*w, "const" | "volatile" | "__user" | "__rcu")).collect();
    if words.iter().all(|w| matches!(*w, "unsigned" | "signed" | "long" | "short" | "int" | "char")) && words.len() > 1 {
        words.retain(|w| *w != "int");
        words.sort_unstable();
    }
    words.join(" ") + &"*".repeat(stars)
}
