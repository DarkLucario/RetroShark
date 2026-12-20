use crate::java::{JavaError, parse_unsigned_long_hex};
use std::collections::HashSet;

pub struct Module {
    pub path: String,
    pub header: u64,
}

// helper: Java trim and split with a limit of six, retaining spaces in paths.
fn map_row(line: &str) -> Option<(u64, u64, bool, &str)> {
    let space = |c: char| c == ' ' || ('\t'..='\r').contains(&c);
    let mut rest = line.trim_matches(|c| c <= ' ');
    let mut fields = [""; 5];
    for field in &mut fields {
        let (first, next) = rest.split_once(space)?;
        *field = first;
        rest = next.trim_start_matches(space);
    }
    let hex = |s: &str| parse_unsigned_long_hex(&s.encode_utf16().collect::<Vec<_>>()).ok();
    Some((
        hex(fields[0].split('-').next()?)?,
        hex(fields[2])?,
        fields[1].starts_with('r'),
        rest,
    ))
}

pub fn modules(maps: &str) -> Vec<Module> {
    let mut seen = HashSet::new();
    maps.split('\n')
        .filter_map(map_row)
        .filter(|&(_, offset, readable, path)| {
            readable && path.starts_with('/') && offset == 0 && seen.insert(path)
        })
        .map(|(header, _, _, path)| Module {
            header,
            path: path.into(),
        })
        .collect()
}

type Result<T> = std::result::Result<T, JavaError>;
type Reader<'a> = dyn FnMut(u64, usize) -> Result<Vec<u8>> + 'a;
fn io(message: &str) -> JavaError {
    JavaError::new("IOException", message)
}
#[derive(Clone, Copy)]
struct Order(bool);
impl Order {
    // helper: ByteBuffer absolute reads, after the enclosing block has been checked.
    fn read(self, b: &[u8], i: usize, width: usize) -> u64 {
        let bytes = &b[i..i + width];
        if self.0 {
            bytes.iter().rev().fold(0, |n, &v| n << 8 | v as u64)
        } else {
            bytes.iter().fold(0, |n, &v| n << 8 | v as u64)
        }
    }
    fn u16(self, b: &[u8], i: usize) -> usize {
        self.read(b, i, 2) as usize
    }
    fn u32(self, b: &[u8], i: usize) -> usize {
        self.read(b, i, 4) as usize
    }
}

fn sysv_count(reader: &mut Reader<'_>, at: u64, o: Order) -> Result<usize> {
    let bytes = reader(at, 8)?;
    if bytes.len() < 8 {
        return Err(io("Cannot read ELF hash header."));
    }
    Ok(o.u32(&bytes, 4))
}

fn gnu_count(reader: &mut Reader<'_>, at: u64, word: usize, o: Order) -> Result<usize> {
    let h = reader(at, 16)?;
    if h.len() < 16 {
        return Err(io("Cannot read GNU hash header."));
    }
    let (buckets, first, bloom) = (o.u32(&h, 0), o.u32(&h, 4), o.u32(&h, 8));
    if buckets > 100000 || first > 160000 || bloom > 100000 {
        return Err(io("Invalid GNU hash dimensions."));
    }
    let bucket_at = at.wrapping_add((16 + bloom * word) as u64);
    let bb = reader(bucket_at, buckets * 4)?;
    if bb.len() != buckets * 4 {
        return Err(io("Incomplete GNU hash buckets."));
    }
    let max = (0..buckets)
        .map(|i| o.u32(&bb, i * 4))
        .max()
        .unwrap_or_default();
    if max == 0 {
        return Ok(first);
    }
    if max < first || max >= 160000 {
        return Err(io("GNU hash symbol index is outside the supported bound."));
    }
    let chain_at = bucket_at.wrapping_add(((buckets + max - first) * 4) as u64);
    let chains = reader(chain_at, (160000 - (max - first)) * 4)?;
    if chains.len() < 4 {
        return Err(io("Incomplete GNU hash chain."));
    }
    for i in 0..chains.len() / 4 {
        if o.u32(&chains, i * 4) & 1 != 0 {
            return Ok(max + i + 1);
        }
    }
    Err(io("GNU hash chain is too long."))
}

fn valid_symbol(s: &[u8]) -> bool {
    let initial = |b: u8| b.is_ascii_alphabetic() || b"_?$@".contains(&b);
    s.len() <= 128
        && s.first().is_some_and(|&b| initial(b))
        && s.iter()
            .all(|&b| initial(b) || b.is_ascii_digit() || b".:#[]".contains(&b))
}

pub fn load(maps: &str, path: &str, reader: &mut Reader<'_>) -> Result<Vec<Symbol>> {
    let rows: Vec<_> = maps
        .split('\n')
        .filter_map(map_row)
        .filter(|r| r.3 == path)
        .collect();
    let head = rows
        .iter()
        .find(|r| r.1 == 0)
        .ok_or_else(|| io("Module has no readable ELF header mapping."))?
        .0;
    let eh = reader(head, 64)?;
    if eh.len() < 52 || !eh.starts_with(b"\x7fELF") {
        return Err(io("Selected mapping is not a readable ELF image."));
    }
    if !matches!(eh[4], 1 | 2) || !matches!(eh[5], 1 | 2) {
        return Err(io("Unsupported ELF class or byte order."));
    }
    let wide = eh[4] == 2;
    let word = if wide { 8 } else { 4 };
    let o = Order(eh[5] == 1);
    let shared = o.u16(&eh, 16) == 3;
    let phoff = o.read(&eh, if wide { 32 } else { 28 }, word);
    if wide && eh.len() < 58 {
        return Err(JavaError::new("IndexOutOfBoundsException", ""));
    }
    let size = o.u16(&eh, if wide { 54 } else { 42 });
    let n = o.u16(&eh, if wide { 56 } else { 44 });
    if !(1..=1024).contains(&n) || size < (if wide { 56 } else { 32 }) || size > 256 {
        return Err(io("Invalid ELF program-header table."));
    }
    let addr = head
        .checked_add(phoff)
        .ok_or_else(|| io("ELF program-header address overflow."))?;
    let ph = reader(addr, n * size)?;
    if ph.len() != n * size {
        return Err(io("Incomplete ELF program headers."));
    }
    let mut bias = None;
    let (mut dynamic, mut length) = (0, 0);
    for p in ph.chunks_exact(size) {
        let va = o.read(p, 2 * word, word);
        match o.u32(p, 0) {
            1 if shared && bias.is_none() => {
                let off = o.read(p, word, word);
                let align = o.read(p, if wide { 48 } else { 28 }, word) as i64;
                let page = 1u64 << align.max(4096).ilog2();
                let mask = !(page - 1);
                if let Some(r) = rows.iter().find(|r| r.1 == off & mask) {
                    bias = Some(r.0.wrapping_sub(va & mask));
                }
            }
            2 => {
                dynamic = va;
                length = o.read(p, 5 * word, word);
            }
            _ => {}
        }
    }
    let bias = if shared {
        bias.ok_or_else(|| io("Cannot determine ELF module load bias from process maps."))?
    } else {
        0
    };
    if dynamic == 0 || !(16..=1024 * 1024).contains(&length) {
        return Err(io("ELF module has no supported dynamic table."));
    }
    let ent = 2 * word;
    let table = reader(bias.wrapping_add(dynamic), length as usize / ent * ent)?;
    if table.len() < ent {
        return Err(io("Cannot read ELF dynamic table."));
    }
    let expected = if wide { 24 } else { 16 };
    let (mut sym, mut strings, mut len, mut stride, mut hash, mut gnu) = (0, 0, 0, expected, 0, 0);
    for d in table.chunks_exact(ent) {
        let tag = o.read(d, 0, word);
        if tag == 0 {
            break;
        }
        let v = o.read(d, word, word);
        match tag as u32 {
            4 => hash = v,
            5 => strings = v,
            6 => sym = v,
            10 => len = v,
            11 => stride = v,
            0x6ffffef5 => gnu = v,
            _ => {}
        }
    }
    if sym == 0 || strings == 0 || !(1..=3 * 1024 * 1024).contains(&len) || stride != expected {
        return Err(io(
            "ELF dynamic symbol metadata is incomplete or too large.",
        ));
    }
    let count = if hash != 0 {
        sysv_count(reader, bias.wrapping_add(hash), o)?
    } else if gnu != 0 {
        gnu_count(reader, bias.wrapping_add(gnu), word, o)?
    } else {
        0
    };
    if !(1..=160000).contains(&count) {
        return Err(io("ELF symbol count is absent or exceeds 160,000."));
    }
    let stride = stride as usize;
    let symbols = reader(bias.wrapping_add(sym), count * stride)?;
    let names = reader(bias.wrapping_add(strings), len as usize)?;
    if symbols.len() != count * stride || names.len() != len as usize {
        return Err(io("Incomplete ELF symbol or string table."));
    }
    let mut result = Vec::new();
    for s in symbols.chunks_exact(stride) {
        let pos = o.u32(s, 0);
        let bind = s[if wide { 4 } else { 12 }] >> 4;
        let section = o.u16(s, if wide { 6 } else { 14 });
        if pos == 0 || pos >= names.len() || section == 0 || !matches!(bind, 1 | 2 | 10) {
            continue;
        }
        let name = names[pos..].split(|&b| b == 0).next().unwrap_or_default();
        if !valid_symbol(name) {
            continue;
        }
        let offset = o.read(s, word, word);
        let absolute = section == 0xfff1;
        result.push(Symbol {
            name: String::from_utf8_lossy(name).into_owned(),
            address: if absolute {
                offset
            } else {
                bias.wrapping_add(offset)
            },
            offset,
            bias_delta: if absolute { 0 } else { bias.wrapping_sub(head) },
            relocatable: shared && !absolute,
        });
        if result.len() >= 20000 {
            break;
        }
    }
    if result.is_empty() {
        return Err(io("No defined global dynamic symbols were found."));
    }
    Ok(result)
}

pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub offset: u64,
    pub bias_delta: u64,
    pub relocatable: bool,
}
