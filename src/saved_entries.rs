use std::{cmp::Ordering, fmt::Write, time::{Duration, Instant}};

pub const MAX_ENTRIES: usize = 128;
pub const KINDS: [&str; 20] = ["u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64", "u8 BE", "u16 BE", "u32 BE", "u64 BE", "i8 BE", "i16 BE", "i32 BE", "i64 BE", "f32 BE", "f64 BE"];
const INTERVALS: [u16; 5] = [250, 500, 1000, 2000, 5000];

pub fn width(kind: usize) -> usize {
    match kind % 10 { 8 => 4, 9 => 8, k => 1 << (k % 4) }
}

#[derive(Clone)]
pub struct Entry {
    pub name: String,
    pub offset: usize,
    pub kind: usize,
    pub original: Vec<u8>,
    pub freeze: Freeze,
    pub interval_ms: u16,
    checked_at: Instant,
}

#[derive(Clone)]
pub enum Freeze {
    Off, Hold(Vec<u8>), Increase(Vec<u8>), Decrease(Vec<u8>), Range(Vec<u8>, Vec<u8>),
}

fn numeric(bytes: &[u8], kind: usize) -> u64 {
    let mut raw = [0; 8];
    raw[..bytes.len()].copy_from_slice(bytes);
    if kind >= 10 { raw[..bytes.len()].reverse(); }
    u64::from_le_bytes(raw)
}

fn signed(bits: u64, width: usize) -> i64 {
    let shift = 64 - width * 8;
    ((bits << shift) as i64) >> shift
}

fn compare(left: &[u8], right: &[u8], kind: usize) -> Option<Ordering> {
    let lhs = numeric(left, kind);
    let rhs = numeric(right, kind);
    match kind % 10 {
        0..=3 => Some(lhs.cmp(&rhs)),
        4..=7 => Some(signed(lhs, left.len()).cmp(&signed(rhs, right.len()))),
        8 => f32::from_bits(lhs as u32).partial_cmp(&f32::from_bits(rhs as u32)),
        _ => f64::from_bits(lhs).partial_cmp(&f64::from_bits(rhs)),
    }
}

pub fn display(bytes: &[u8], kind: usize) -> String {
    let bits = numeric(bytes, kind);
    match kind % 10 {
        0..=3 => bits.to_string(),
        4..=7 => signed(bits, bytes.len()).to_string(),
        8 => format!("{:e}", f32::from_bits(bits as u32)),
        _ => format!("{:e}", f64::from_bits(bits)),
    }
}

impl Entry {
    pub fn capture(bytes: &[u8], offset: usize, kind: usize) -> Option<Self> {
        if kind >= KINDS.len() { return None; }
        let original = bytes.get(offset..offset.checked_add(width(kind))?)?.to_vec();
        Some(Self { name: format!("{} at 0x{offset:X}", KINDS[kind]), offset, kind, original, freeze: Freeze::Off,
            interval_ms: INTERVALS[0], checked_at: Instant::now() })
    }

    pub fn span(&self) -> std::ops::Range<usize> { self.offset..self.offset + self.original.len() }

    pub fn cycle_freeze(&mut self, data: &[u8]) -> Result<&'static str, &'static str> {
        let current = data.get(self.span()).ok_or("Entry extends beyond the buffer.")?.to_vec();
        if compare(&current, &current, self.kind).is_none() {
            self.freeze = Freeze::Off;
            return Err("NaN cannot be used as a freeze boundary.");
        }
        self.freeze = match self.freeze {
            Freeze::Off => Freeze::Hold(current),
            Freeze::Hold(_) => Freeze::Increase(current),
            Freeze::Increase(_) => Freeze::Decrease(current),
            Freeze::Decrease(_) => {
                let order = compare(&self.original, &current, self.kind)
                    .ok_or("The saved original is not an ordered number.")?;
                if order.is_le() { Freeze::Range(self.original.clone(), current) }
                else { Freeze::Range(current, self.original.clone()) }
            }
            Freeze::Range(..) => Freeze::Off,
        };
        self.checked_at = Instant::now();
        Ok(self.freeze.label())
    }

    pub fn cycle_interval(&mut self) {
        let index = INTERVALS.iter().position(|&value| value == self.interval_ms).unwrap_or(0);
        self.interval_ms = INTERVALS[(index + 1) % INTERVALS.len()];
        self.checked_at = Instant::now();
    }

    pub fn enforce_if_due(&mut self, bytes: &mut [u8], now: Instant) -> bool {
        if !self.freeze.active() || now.saturating_duration_since(self.checked_at)
            < Duration::from_millis(u64::from(self.interval_ms)) {
            return false;
        }
        self.checked_at = now;
        self.enforce(bytes)
    }

    pub fn enforce(&mut self, bytes: &mut [u8]) -> bool {
        let Some(current) = bytes.get_mut(self.span()) else { return false; };
        let replacement: &[u8] = match &mut self.freeze {
            Freeze::Off => return false,
            Freeze::Hold(value) => value,
            Freeze::Increase(floor) => {
                if compare(current, floor, self.kind).is_some_and(|order| order.is_ge()) {
                    floor.copy_from_slice(current);
                    return false;
                }
                floor
            }
            Freeze::Decrease(ceiling) => {
                if compare(current, ceiling, self.kind).is_some_and(|order| order.is_le()) {
                    ceiling.copy_from_slice(current);
                    return false;
                }
                ceiling
            }
            Freeze::Range(low, high) => match compare(current, low, self.kind) {
                None => low,
                Some(order) if order.is_lt() => low,
                _ if compare(current, high, self.kind).is_some_and(|order| order.is_gt()) => high,
                _ => return false,
            },
        };
        if current == replacement { return false; }
        current.copy_from_slice(replacement);
        true
    }
}

impl Freeze {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Off => "Off", Self::Hold(_) => "Hold",
            Self::Increase(_) => "May increase", Self::Decrease(_) => "May decrease",
            Self::Range(..) => "Range",
        }
    }

    pub fn active(&self) -> bool { !matches!(self, Self::Off) }
}

pub fn encode(entries: &[Entry]) -> String {
    let mut out = String::from("DS02\n");
    for entry in entries {
        let name = entry.name.replace(['\t', '\n', '\r'], " ");
        let _ = write!(out, "{}\t{}\t", entry.offset, entry.kind);
        for &byte in &entry.original { let _ = write!(out, "{byte:02X}"); }
        let _ = writeln!(out, "\t{}\t{name}", entry.interval_ms);
    }
    out
}

pub fn decode(input: &str, size: usize) -> Vec<Entry> {
    let mut lines = input.lines();
    let has_interval = match lines.next() {
        Some("DS01") => false,
        Some("DS02") => true,
        _ => return Vec::new(),
    };
    lines.filter_map(|line| {
        let mut fields = line.splitn(if has_interval { 5 } else { 4 }, '\t');
        let offset: usize = fields.next()?.parse().ok()?;
        let kind: usize = fields.next()?.parse().ok()?;
        let encoded = fields.next()?;
        let interval_ms = if has_interval {
            let value = fields.next()?.parse::<u16>().ok()?;
            if INTERVALS.contains(&value) { value } else { return None; }
        } else { INTERVALS[0] };
        let name = fields.next()?.chars().take(32).collect::<String>();
        if kind >= KINDS.len() || !encoded.is_ascii() || encoded.len() != width(kind) * 2 ||
            offset.checked_add(width(kind))? > size || name.trim().is_empty() { return None; }
        let original = (0..encoded.len()).step_by(2)
            .map(|i| u8::from_str_radix(&encoded[i..i+2], 16).ok()).collect::<Option<Vec<_>>>()?;
        Some(Entry { name, offset, kind, original, freeze: Freeze::Off,
            interval_ms, checked_at: Instant::now() })
    }).take(MAX_ENTRIES).collect()
}

pub fn batch<'a>(bytes:&[u8],entries:impl Iterator<Item=&'a Entry>,text:&str)->Result<Vec<u8>, &'static str> {
    use crate::byte_scan::{Kind,Number};
    let mut result=bytes.to_vec();
    let mut covered=std::collections::BTreeSet::new();
    for entry in entries {
        let width=(entry.original.len()*8) as u8;
        let kind=match entry.kind%10 {0..=3=>Kind::Unsigned,4..=7=>Kind::Signed,_=>Kind::Float};
        let n=kind.parse(width,&crate::query::number(text,width)?,false)?;
        let bits=match n {Number::Unsigned(v)=>v, Number::Signed(v)=>v as u64,
            Number::Float(v) if width==32=>(v as f32).to_bits() as u64,Number::Float(v)=>v.to_bits()};
        if !entry.span().all(|p|covered.insert(p)) {return Err("Selected entries overlap.");}
        let dest=result.get_mut(entry.span()).ok_or("Entry exceeds the buffer.")?;
        dest.copy_from_slice(&bits.to_le_bytes()[..entry.original.len()]);
        if entry.kind>=10 {dest.reverse();}
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_endian_roundtrip_and_atomic_rejection() {
        let bytes=[0;8];
        let be=Entry::capture(&bytes,0,11).unwrap();
        let le=Entry::capture(&bytes,3,1).unwrap();
        let list=decode(&encode(&[be,le]),bytes.len());
        let after=batch(&bytes,list.iter(),"=2*256+1").unwrap();
        assert_eq!(after,[2,1,0,1,2,0,0,0]);
        assert_eq!(display(&after[..2],11),"513");
        assert!(batch(&bytes,[&list[0],&list[0]].into_iter(),"1").is_err());
        assert!(batch(&bytes,list.iter(),"999999").is_err());
        assert_eq!(bytes,[0;8]);
    }
    #[test]
    fn preserves_entries_without_rearming_freeze() {
        let mut entry = Entry::capture(&[1, 2], 0, 1).unwrap();
        entry.name = "Checkpoint".into();
        entry.cycle_interval();
        entry.cycle_freeze(&[3, 4]).unwrap();
        let entries = decode(&encode(&[entry]), 2);
        assert_eq!(entries[0].name, "Checkpoint");
        assert_eq!(entries[0].original, [1, 2]);
        assert_eq!(entries[0].interval_ms, 500);
        assert!(!entries[0].freeze.active());
        assert_eq!(decode("DS01\n0\t0\t12\tOld entry\n", 1)[0].interval_ms, 250);
    }

    #[test]
    fn one_way_freeze_advances_its_boundary() {
        let mut entry = Entry::capture(&[4], 0, 0).unwrap();
        entry.cycle_freeze(&[4]).unwrap();
        entry.cycle_freeze(&[4]).unwrap();
        assert!(!entry.enforce(&mut [9]));
        let mut bytes = [7];
        assert!(entry.enforce(&mut bytes));
        assert_eq!(bytes, [9]);
    }
}
