//! The parts of a BPF object the checker must see and `objcopy` drops:
//! symbols, relocations, and CO-RE relocations. ELF64 little-endian only.

use crate::Error;

type R<T> = Result<T, Error>;

fn bytes<const N: usize>(d: &[u8], at: usize) -> R<[u8; N]> {
    d.get(at..at.checked_add(N).ok_or("bad ELF offset")?).and_then(|s| s.try_into().ok()).ok_or_else(|| "truncated ELF".into())
}
fn u16le(d: &[u8], at: usize) -> R<u16> {
    Ok(u16::from_le_bytes(bytes(d, at)?))
}
fn u32le(d: &[u8], at: usize) -> R<u32> {
    Ok(u32::from_le_bytes(bytes(d, at)?))
}
fn u64le(d: &[u8], at: usize) -> R<u64> {
    Ok(u64::from_le_bytes(bytes(d, at)?))
}
fn cstr(d: &[u8], at: usize) -> R<String> {
    let s = d.get(at..).ok_or("bad string offset")?;
    let n = s.iter().position(|b| *b == 0).ok_or("unterminated string")?;
    Ok(String::from_utf8_lossy(&s[..n]).into_owned())
}

pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub link: u32,
    pub info: u32,
    /// File offset of the contents.
    pub at: usize,
    pub data: Vec<u8>,
}

pub struct Symbol {
    pub name: String,
    pub func: bool,
    pub section: u16,
    pub value: u64,
    pub size: u64,
}

pub struct Reloc {
    /// Byte offset in the program section.
    pub at: u64,
    pub symbol: String,
    /// Name of the section the symbol lives in.
    pub target: String,
}

pub struct CoreReloc {
    /// Byte offset in the program section.
    pub at: usize,
    pub type_id: usize,
    pub access: String,
    /// enum bpf_core_relo_kind
    pub kind: u32,
}

pub struct Object {
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
}

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHF_EXECINSTR: u64 = 4;
const EM_BPF: u16 = 247;

impl Object {
    pub fn read(path: &str) -> R<Object> {
        Self::parse(&std::fs::read(path).map_err(|e| format!("{path}: {e}"))?)
    }

    pub fn parse(d: &[u8]) -> R<Object> {
        if d.get(..6) != Some(b"\x7fELF\x02\x01") || u16le(d, 18)? != EM_BPF {
            return Err("not a little-endian 64-bit BPF object".into());
        }
        let (shoff, shentsize, shnum, strndx) = (u64le(d, 40)? as usize, u16le(d, 58)? as usize, u16le(d, 60)? as usize, u16le(d, 62)? as usize);
        let mut sections = vec![];
        let mut names = vec![];
        for i in 0..shnum {
            let h = shoff + i * shentsize;
            let (kind, at, size) = (u32le(d, h + 4)?, u64le(d, h + 24)? as usize, u64le(d, h + 32)? as usize);
            let data = if kind == SHT_NOBITS { vec![] } else { d.get(at..at.checked_add(size).ok_or("bad section")?).ok_or("bad section")?.to_vec() };
            names.push(u32le(d, h)? as usize);
            sections.push(Section { name: String::new(), kind, flags: u64le(d, h + 8)?, link: u32le(d, h + 40)?, info: u32le(d, h + 44)?, at, data });
        }
        let strtab = sections.get(strndx).ok_or("no section names")?.data.clone();
        for (s, n) in sections.iter_mut().zip(names) {
            s.name = cstr(&strtab, n)?;
        }
        let mut symbols = vec![];
        for s in sections.iter().filter(|s| s.kind == SHT_SYMTAB) {
            let st = &sections.get(s.link as usize).ok_or("no symbol names")?.data;
            for e in s.data.chunks_exact(24) {
                symbols.push(Symbol { name: cstr(st, u32le(e, 0)? as usize)?, func: e[4] & 0xf == 2, section: u16le(e, 6)?, value: u64le(e, 8)?, size: u64le(e, 16)? });
            }
        }
        Ok(Object { sections, symbols })
    }

    /// Sections holding code, as (index, section).
    pub fn programs(&self) -> Vec<(usize, &Section)> {
        self.sections.iter().enumerate().filter(|(_, s)| s.flags & SHF_EXECINSTR != 0 && !s.data.is_empty()).collect()
    }

    /// The one program in `name`. The checker walks a single program from the
    /// start of its section, so a second one there would go unseen.
    pub fn program(&self, name: &str) -> R<(usize, &Section)> {
        let found: Vec<_> = self.programs().into_iter().filter(|(_, s)| s.name == name).collect();
        let [(i, s)] = found[..] else {
            return Err(format!("{} sections named {name}, need exactly one", found.len()));
        };
        let funcs: Vec<_> = self.symbols.iter().filter(|y| y.func && y.section as usize == i).collect();
        match funcs[..] {
            [f] if f.value == 0 && f.size == s.data.len() as u64 => Ok((i, s)),
            [_] => Err(format!("the program in {name} does not span the section")),
            _ => Err(format!("{} programs in section {name}; only one is supported", funcs.len())),
        }
    }

    pub fn relocs(&self, section: usize) -> R<Vec<Reloc>> {
        let mut out = vec![];
        for s in self.sections.iter().filter(|s| s.info as usize == section) {
            match s.kind {
                SHT_REL => {}
                SHT_RELA => return Err("unsupported relocation format".into()),
                _ => continue,
            }
            for e in s.data.chunks_exact(16) {
                let y = self.symbols.get((u64le(e, 8)? >> 32) as usize).ok_or("bad relocation symbol")?;
                let target = self.sections.get(y.section as usize).map(|t| t.name.clone()).unwrap_or_default();
                out.push(Reloc { at: u64le(e, 0)?, symbol: y.name.clone(), target });
            }
        }
        Ok(out)
    }

    /// CO-RE relocations recorded for a program section.
    pub fn core_relocs(&self, name: &str) -> R<Vec<CoreReloc>> {
        let (Some(ext), Some(btf)) = (self.contents(".BTF.ext"), self.contents(".BTF")) else {
            return Ok(vec![]);
        };
        let strings = (u32le(btf, 4)? + u32le(btf, 16)?) as usize;
        let hdr = u32le(ext, 4)? as usize;
        if hdr < 32 {
            return Ok(vec![]);
        }
        let (at, len) = (hdr + u32le(ext, 24)? as usize, u32le(ext, 28)? as usize);
        if len == 0 {
            return Ok(vec![]);
        }
        let rec = u32le(ext, at)? as usize;
        if rec < 16 {
            return Err("bad CO-RE record size".into());
        }
        let (mut p, end, mut out) = (at + 4, at + len, vec![]);
        while p < end {
            let sec = cstr(btf, strings + u32le(ext, p)? as usize)?;
            let n = u32le(ext, p + 4)? as usize;
            p += 8;
            for _ in 0..n {
                if sec == name {
                    out.push(CoreReloc {
                        at: u32le(ext, p)? as usize,
                        type_id: u32le(ext, p + 4)? as usize,
                        access: cstr(btf, strings + u32le(ext, p + 8)? as usize)?,
                        kind: u32le(ext, p + 12)?,
                    });
                }
                p += rec;
            }
        }
        Ok(out)
    }

    fn contents(&self, name: &str) -> Option<&Vec<u8>> {
        self.sections.iter().find(|s| s.name == name).map(|s| &s.data)
    }

    /// The field a CO-RE relocation follows, as "struct.member.member".
    /// Anonymous members are left out, as in C.
    pub fn core_field(&self, r: &CoreReloc) -> R<String> {
        let btf = self.contents(".BTF").ok_or("no type information")?;
        let (hdr, len) = (u32le(btf, 4)? as usize, u32le(btf, 12)? as usize);
        let (start, strings) = (hdr + u32le(btf, 8)? as usize, hdr + u32le(btf, 16)? as usize);
        // Offsets of the type records; ids start at 1.
        let (mut types, mut p) = (vec![0], start);
        while p < start + len {
            types.push(p);
            let info = u32le(btf, p + 4)?;
            let n = (info & 0xffff) as usize;
            p += 12 + match info >> 24 & 0x1f {
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 15 | 19 => 12 * n,
                6 | 13 => 8 * n,
                2 | 7..=12 | 16 | 18 => 0,
                k => return Err(format!("unknown BTF kind {k}")),
            };
        }
        // Follows typedefs and qualifiers to (record offset, kind).
        let resolve = |mut id: usize| -> R<(usize, u32)> {
            for _ in 0..32 {
                let at = *types.get(id).filter(|_| id != 0).ok_or("bad BTF type id")?;
                let kind = u32le(btf, at + 4)? >> 24 & 0x1f;
                if !matches!(kind, 8..=11 | 18) {
                    return Ok((at, kind));
                }
                id = u32le(btf, at + 8)? as usize;
            }
            Err("BTF type chain too long".into())
        };
        let mut steps = r.access.split(':').map(|s| s.parse::<usize>().map_err(|_| format!("bad CO-RE access {:?}", r.access)));
        if steps.next().transpose()? != Some(0) {
            return Err("CO-RE access into an array of structs".into());
        }
        let (mut at, mut kind) = resolve(r.type_id)?;
        let mut name = cstr(btf, strings + u32le(btf, at)? as usize)?;
        for i in steps {
            let i = i?;
            let next = match kind {
                3 => {
                    name += &format!("[{i}]");
                    u32le(btf, at + 12)?
                }
                4 | 5 if i < (u32le(btf, at + 4)? & 0xffff) as usize => {
                    let m = at + 12 + 12 * i;
                    let n = cstr(btf, strings + u32le(btf, m)? as usize)?;
                    if !n.is_empty() {
                        name += &format!(".{n}");
                    }
                    u32le(btf, m + 4)?
                }
                _ => return Err(format!("bad CO-RE access {:?}", r.access)),
            };
            (at, kind) = resolve(next as usize)?;
        }
        Ok(name)
    }
}
