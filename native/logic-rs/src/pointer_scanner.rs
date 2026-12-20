use crate::java::parse_unsigned_long_hex;
use std::fmt::Write;
use std::sync::Arc;
#[derive(Clone)]
pub struct Chain {
    pub module: String,
    pub base: u64,
    pub offsets: Vec<u64>,
}

impl Chain {
    pub fn format_ce(&self) -> String {
        let mut s = format!("\"{}\"+{:X}", self.module, self.base);
        for o in &self.offsets {
            let _ = write!(s, " -> +{o:X}");
        }
        s
    }
}

impl Chain {
    pub fn serialize(&self) -> String {
        let mut s = format!("{}\t{:x}", self.module, self.base);
        for o in &self.offsets {
            let _ = write!(s, "\t{o:x}");
        }
        s
    }
}

impl Chain {
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s.trim_matches(|c| c <= ' ').split('\t');
        let module = parts.next()?.to_owned();
        let mut numbers =
            parts.map(|x| parse_unsigned_long_hex(&x.encode_utf16().collect::<Vec<_>>()).ok());
        let base = numbers.next()??;
        let offsets = numbers.collect::<Option<Vec<_>>>()?;
        (!offsets.is_empty()).then_some(Self {
            module,
            base,
            offsets,
        })
    }
}

use crate::java::JavaError;
type Parsed<T> = Result<T, JavaError>;
fn invalid(message: &str) -> JavaError {
    JavaError::new("IllegalArgumentException", message)
}
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn bytes(&mut self, n: usize) -> Parsed<&'a [u8]> {
        let (out, rest) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("Truncated CE pointer map."))?;
        self.0 = rest;
        Ok(out)
    }
    fn u8(&mut self) -> Parsed<u8> {
        Ok(self.bytes(1)?[0])
    }
    fn u32(&mut self) -> Parsed<u64> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap_or_default()) as u64)
    }
    fn u64(&mut self) -> Parsed<u64> {
        Ok(u64::from_le_bytes(
            self.bytes(8)?.try_into().unwrap_or_default(),
        ))
    }
}
pub struct CePointerMap {
    pub index: Index,
    pub max_level: i32,
    pub specific: bool,
    pub start: u64,
    pub stop: u64,
}
pub struct Index(pub Vec<Entry>);

// helper: windows-1252 module names.
fn module_name(bytes: &[u8]) -> Arc<str> {
    const SPECIAL: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    bytes
        .iter()
        .map(|&b| {
            if (128..160).contains(&b) {
                SPECIAL[usize::from(b - 128)]
            } else {
                char::from(b)
            }
        })
        .collect::<String>()
        .into()
}

impl CePointerMap {
    pub fn parse(data: &[u8]) -> Parsed<Self> {
        if !(19..=128 * 1024 * 1024).contains(&data.len()) {
            return Err(invalid("CE pointer map must be 19 bytes to 128 MiB."));
        }
        let mut c = Cursor(data);
        if c.u8()? != 0xce || c.u8()? != 1 {
            return Err(invalid("Unsupported CE pointer-map header/version."));
        }
        let count = c.u32()?;
        if count > 65536 {
            return Err(invalid("CE pointer map has too many modules."));
        }
        let mut modules = Vec::new();
        for _ in 0..count {
            let n = c.u32()?;
            if !(1..=4096).contains(&n) {
                return Err(invalid("Invalid CE module-name length."));
            }
            modules.push((module_name(c.bytes(n as usize)?), c.u64()?));
        }
        let specific = match c.u8()? {
            0 => false,
            1 => true,
            _ => return Err(invalid("Invalid CE static-base flag.")),
        };
        let (start, stop) = if specific {
            (c.u64()?, c.u64()?)
        } else {
            (0, 0)
        };
        if specific && start >= stop {
            return Err(invalid("Invalid CE static-base range."));
        }
        let level = c.u32()?;
        let mut left = c.u64()? as i64;
        if !(1..=32).contains(&level) || left > 1_000_000 {
            return Err(invalid(
                "CE pointer-map depth or entry count exceeds the import limit.",
            ));
        }
        let capacity = left.min(65536) as i32;
        if capacity < 0 {
            return Err(invalid(&format!("Illegal Capacity: {capacity}")));
        }
        let mut entries = Vec::with_capacity(capacity as usize);
        while left > 0 {
            let target = c.u64()?;
            let group = c.u32()? as i64;
            if group == 0 || group > left {
                return Err(invalid("Invalid CE pointer-map group count."));
            }
            for _ in 0..group {
                let addr = c.u64()?;
                let root = match c.u8()? {
                    0 => None,
                    1 => {
                        let index = c.u32()? as usize;
                        let offset = c.u32()?;
                        let (name, base) = modules.get(index).ok_or_else(|| {
                            invalid("CE static pointer references an unknown module.")
                        })?;
                        let address = base.checked_add(offset).ok_or_else(|| {
                            invalid("CE static pointer root overflows its module base.")
                        })?;
                        (!specific || (start..stop).contains(&address))
                            .then(|| (name.clone(), offset))
                    }
                    _ => return Err(invalid("Invalid CE static-pointer flag.")),
                };
                entries.push(Entry { target, addr, root });
            }
            left -= group;
        }
        if !c.0.is_empty() {
            return Err(invalid("Trailing bytes after CE pointer map."));
        }
        entries.sort_by_key(|e| (e.target, e.addr));
        Ok(Self {
            index: Index(entries),
            max_level: level as i32,
            specific,
            start,
            stop,
        })
    }
}

impl Index {
    pub fn build(regions: &[(u64, Vec<u8>)], width: i32, order: i32) -> Self {
        let mut entries = Vec::new();
        let step = if width == 4 { 4 } else { 8 };
        for (base, bytes) in regions {
            let first = base.wrapping_neg() as usize % step;
            let Some(aligned) = bytes.get(first..) else {
                continue;
            };
            for (i, chunk) in aligned.chunks_exact(step).enumerate() {
                let target = if order == crate::live_value::BIG {
                    chunk.iter().fold(0u64, |n, &b| n << 8 | b as u64)
                } else {
                    chunk.iter().rev().fold(0u64, |n, &b| n << 8 | b as u64)
                };
                if target != 0 {
                    entries.push(Entry {
                        target,
                        addr: base.wrapping_add((first + i * step) as u64),
                        root: None,
                    });
                }
            }
        }
        // Java uses signed comparingLong here but unsigned comparisons in lowerBound.
        entries.sort_by_key(|e| (e.target as i64, e.addr as i64));
        Index(entries)
    }
}

impl Index {
    fn in_range(&self, lo: u64, hi: u64) -> impl Iterator<Item = &Entry> {
        self.0[self.lower_bound(lo)..]
            .iter()
            .take_while(move |e| e.target <= hi)
    }
    fn lower_bound(&self, target: u64) -> usize {
        let (mut l, mut r) = (0, self.0.len());
        while l < r {
            let m = (l + r) / 2;
            if self.0[m].target < target {
                l = m + 1
            } else {
                r = m
            }
        }
        l
    }
    fn deref(&self, addr: u64) -> Option<u64> {
        self.0.iter().find(|e| e.addr == addr).map(|e| e.target)
    }
}

use crate::memory_view::Region;
fn module(r: &Region) -> String {
    if r.name.is_empty() {
        String::from_utf16_lossy(&r.label)
    } else {
        String::from_utf16_lossy(r.name.rsplit(|&c| c == 47).next().unwrap_or_default())
    }
}
pub fn rescan(index: &Index, statics: &[Region], chains: &[Chain], target: u64) -> Vec<Chain> {
    chains
        .iter()
        .filter(|c| {
            let Some(r) = statics.iter().find(|r| module(r) == c.module) else {
                return false;
            };
            let mut ptr = r.start.wrapping_add(c.base);
            for &off in &c.offsets {
                let Some(next) = index.deref(ptr) else {
                    return false;
                };
                ptr = next.wrapping_add(off);
            }
            ptr == target
        })
        .cloned()
        .collect()
}

struct Search<'a> {
    statics: Option<&'a [Region]>,
    offset: u64,
    limit: usize,
    path: Vec<u64>,
    reverse: Vec<u64>,
    results: Vec<Chain>,
}
pub fn scan(
    index: &Index,
    statics: Option<&[Region]>,
    target: u64,
    depth: i32,
    offset: u64,
    limit: i32,
) -> Vec<Chain> {
    let mut search = Search {
        statics,
        offset,
        limit: limit.max(0) as usize,
        path: vec![],
        reverse: vec![],
        results: vec![],
    };
    search.recurse(index, target, depth);
    search.results
}
impl CePointerMap {
    pub fn scan(&self, target: u64, depth: i32, offset: u64, limit: i32) -> Vec<Chain> {
        scan(
            &self.index,
            None,
            target,
            depth.min(self.max_level),
            offset,
            limit,
        )
    }
}

impl Search<'_> {
    // java: recurseCe
    // Both traversals use the same order. Only the CE map suppresses cycles.
    fn recurse(&mut self, index: &Index, node: u64, depth: i32) {
        if depth <= 0 || self.results.len() >= self.limit {
            return;
        }
        for e in index.in_range(node.saturating_sub(self.offset), node) {
            if self.results.len() >= self.limit {
                break;
            }
            if self.statics.is_none() && self.path.contains(&e.addr) {
                continue;
            }
            self.path.push(e.addr);
            self.reverse.push(node.wrapping_sub(e.target));
            let root = match self.statics {
                Some(regions) => {
                    find_static(regions, e.addr).map(|r| (module(r), e.addr.wrapping_sub(r.start)))
                }
                None => e
                    .root
                    .as_ref()
                    .map(|(name, offset)| (name.to_string(), *offset)),
            };
            if let Some((module, base)) = root {
                self.results.push(Chain {
                    module,
                    base,
                    offsets: self.reverse.iter().rev().copied().collect(),
                })
            } else if depth > 1 {
                self.recurse(index, e.addr, depth - 1);
            }
            self.reverse.pop();
            self.path.pop();
        }
    }
}

fn find_static(regions: &[Region], addr: u64) -> Option<&Region> {
    regions.iter().find(|r| r.contains(addr))
}

pub struct Entry {
    pub target: u64,
    pub addr: u64,
    pub root: Option<(Arc<str>, u64)>,
}
