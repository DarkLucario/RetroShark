#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address(u32);
impl Address {
    fn new(byte:usize,bit:u8)->Self { Self(((byte as u32)<<3) | u32::from(bit)) }
    pub fn byte(self)->usize { (self.0 >> 3) as usize }
    pub fn bit(self)->u8 { (self.0 & 7) as u8 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Unsigned, Signed, Float }

impl Kind {
    pub fn label(self) -> &'static str {
        match self { Self::Unsigned => "Unsigned", Self::Signed => "Signed", Self::Float => "Float" }
    }

    pub fn next(self) -> Self {
        match self { Self::Unsigned => Self::Signed, Self::Signed => Self::Float, Self::Float => Self::Unsigned }
    }

    pub fn widths(self) -> &'static [u8] {
        match self {
            Self::Unsigned => &[1, 2, 4, 8, 16, 32, 64],
            Self::Signed => &[8, 16, 32, 64],
            Self::Float => &[32, 64],
        }
    }

    pub fn parse(self, width: u8, input: &str, delta: bool) -> Result<Number, &'static str> {
        let input = input.trim();
        let unsigned = || input.parse::<u64>().map_err(|_| "Enter an unsigned decimal number.");
        match self {
            Self::Unsigned => {
                let n = unsigned()?;
                if n > u64::MAX >> (64 - width) { return Err("Value exceeds the selected width."); }
                Ok(Number::Unsigned(n))
            }
            Self::Signed if delta => {
                let n = unsigned()?;
                if n > u64::MAX >> (64 - width) { return Err("Delta exceeds the selected width."); }
                Ok(Number::Unsigned(n))
            }
            Self::Signed => {
                let n = input.parse::<i64>().map_err(|_| "Enter a signed decimal number.")?;
                if sign(n as u64, width) != n { return Err("Value exceeds the selected width."); }
                Ok(Number::Signed(n))
            }
            Self::Float => {
                let n = if width == 32 { input.parse::<f32>().map(f64::from).ok() }
                    else { input.parse::<f64>().ok() };
                let n = n.filter(|value| value.is_finite()).ok_or("Enter a finite decimal float.")?;
                if delta && n < 0.0 { return Err("Enter a nonnegative delta."); }
                Ok(Number::Float(n))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number { Unsigned(u64), Signed(i64), Float(f64) }

impl std::fmt::Display for Number {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Unsigned(n) => write!(f, "{n}"),
            Self::Signed(n) => write!(f, "{n}"),
            Self::Float(n) => write!(f, "{n:e}"),
        }
    }
}

impl PartialOrd for Number {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        match (*self, *other) {
            (Self::Unsigned(a), Self::Unsigned(b)) => a.partial_cmp(&b),
            (Self::Signed(a), Self::Signed(b)) => a.partial_cmp(&b),
            (Self::Float(a), Self::Float(b)) => a.partial_cmp(&b),
            _ => None,
        }
    }
}

impl Number {
    pub fn local_offset(self) -> Option<usize> {
        match self {
            Self::Unsigned(value) => usize::try_from(value).ok(),
            Self::Signed(value) => usize::try_from(value).ok(),
            Self::Float(_) => None,
        }
    }

    pub fn fraction(self) -> Option<f64> {
        match self {
            Self::Float(value) if value.is_finite() => Some(value.fract().abs()),
            _ => None,
        }
    }

    fn same(self, other: Self) -> bool {
        self == other || matches!((self, other), (Self::Float(a), Self::Float(b))
            if a.is_nan() && b.is_nan() && a.to_bits() == b.to_bits())
    }

    fn delta_to(self, next: Self, width: u8) -> Option<Self> {
        match (self, next) {
            (Self::Unsigned(old), Self::Unsigned(new)) => new.checked_sub(old).map(Self::Unsigned),
            (Self::Signed(old), Self::Signed(new)) => {
                u64::try_from(i128::from(new) - i128::from(old)).ok().map(Self::Unsigned)
            }
            (Self::Float(old), Self::Float(new)) if old.is_finite() && new.is_finite() => {
                let delta = if width == 32 { f64::from(new as f32 - old as f32) } else { new - old };
                (delta >= 0.0 && delta.is_finite()).then_some(Self::Float(delta))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Comparison {
    Exact(Number), Changed, Same, Increased, Decreased, AtLeastPrevious, AtMostPrevious,
    IncreasedBy(Number), DecreasedBy(Number),
}

impl Comparison {
    fn matches(self, old: Number, new: Number, width: u8) -> bool {
        match self {
            Self::Exact(query) => new == query,
            Self::Changed => !new.same(old),
            Self::Same => new.same(old),
            Self::Increased => new > old,
            Self::Decreased => new < old,
            Self::AtLeastPrevious => new >= old,
            Self::AtMostPrevious => new <= old,
            Self::IncreasedBy(amount) => old.delta_to(new, width) == Some(amount),
            Self::DecreasedBy(amount) => new.delta_to(old, width) == Some(amount),
        }
    }
}

#[derive(Clone)]
pub struct ByteScan {
    width: u8,
    kind: Kind,
    big_endian: bool,
    start: usize,
    last: Vec<u8>,
    before: Vec<u8>,
    matches: Vec<Address>,
}

impl ByteScan {
    #[cfg(test)]
    pub fn start(bytes: &[u8], width: u8, big_endian: bool) -> Self {
        Self::in_range(bytes, Kind::Unsigned, width, big_endian, true, 0..bytes.len())
    }

    pub fn in_range(bytes: &[u8], kind: Kind, width: u8, big_endian: bool, aligned: bool,
                    range: std::ops::Range<usize>) -> Self {
        let start = range.start;
        let bytes = &bytes[range];
        let size = usize::from((width / 8).max(1));
        let step = if aligned { size } else { 1 };
        let starts = bytes.len().checked_sub(size).map_or(0, |last| last + 1);
        Self {
            width,
            kind,
            big_endian,
            start,
            last: bytes.to_vec(),
            before: bytes.to_vec(),
            matches: (0..starts).step_by(step)
                .flat_map(|byte| (0..8).step_by(usize::from(width)).map(move |bit| Address::new(start+byte,bit)))
                .collect(),
        }
    }

    pub fn refine(&mut self, bytes: &[u8], comparison: Comparison) {
        let width = self.width;
        let big_endian = self.big_endian;
        let start = self.start;
        let kind = self.kind;
        let bytes = &bytes[start..start + self.last.len()];
        self.matches.retain(|&absolute| {
            let address = Address::new(absolute.byte() - start,absolute.bit());
            comparison.matches(
                read(&self.last, address, kind, width, big_endian),
                read(bytes, address, kind, width, big_endian),
                width,
            )
        });
        self.before.copy_from_slice(&self.last);
        self.last.copy_from_slice(bytes);
    }

    pub fn rows(&self) -> &[Address] { &self.matches }

    pub fn values(&self, address: Address) -> (Number, Number) {
        let address = Address::new(address.byte() - self.start,address.bit());
        (read(&self.before, address, self.kind, self.width, self.big_endian),
         read(&self.last, address, self.kind, self.width, self.big_endian))
    }

    pub fn remove(&mut self, address: Address) {
        self.matches.retain(|&candidate| candidate != address);
    }

    pub fn write_match(&self, bytes: &mut [u8], address: Address, value: Number) -> bool {
        let width = self.width;
        if !self.matches.contains(&address) { return false; }
        let value = match (self.kind, value) {
            (Kind::Unsigned, Number::Unsigned(n)) if n <= u64::MAX >> (64 - width) => n,
            (Kind::Signed, Number::Signed(n)) if sign(n as u64, width) == n => n as u64,
            (Kind::Float, Number::Float(n)) if width == 32 && (n as f32).is_finite() => u64::from((n as f32).to_bits()),
            (Kind::Float, Number::Float(n)) if width == 64 && n.is_finite() => n.to_bits(),
            _ => return false,
        };
        if width < 8 {
            let mask = ((1u8 << width) - 1) << address.bit();
            let byte = &mut bytes[address.byte()];
            *byte = (*byte & !mask) | ((value as u8) << address.bit());
        } else {
            let count = usize::from(width / 8);
            let destination = &mut bytes[address.byte()..address.byte() + count];
            if self.big_endian {
                destination.copy_from_slice(&value.to_be_bytes()[8 - count..]);
            } else {
                destination.copy_from_slice(&value.to_le_bytes()[..count]);
            }
        }
        true
    }
}

fn sign(bits: u64, width: u8) -> i64 {
    let shift = 64 - width;
    ((bits << shift) as i64) >> shift
}

fn read(bytes: &[u8], address: Address, kind: Kind, width: u8, big_endian: bool) -> Number {
    let bits = if width < 8 {
        u64::from(bytes[address.byte()] >> address.bit()) & ((1u64 << width) - 1)
    } else {
        let count = usize::from(width / 8);
        let data = &bytes[address.byte()..address.byte() + count];
        if big_endian {
            data.iter().fold(0, |value, &byte| (value << 8) | u64::from(byte))
        } else {
            data.iter().rev().fold(0, |value, &byte| (value << 8) | u64::from(byte))
        }
    };
    match kind {
        Kind::Unsigned => Number::Unsigned(bits),
        Kind::Signed => Number::Signed(sign(bits, width)),
        Kind::Float if width == 32 => Number::Float(f64::from(f32::from_bits(bits as u32))),
        Kind::Float => Number::Float(f64::from_bits(bits)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Number::Unsigned as U;

    #[test]
    fn sub_byte_candidates_refine_independently() {
        let mut data = [0; 256];
        let mut scan = ByteScan::start(&data, 2, false);
        data[5] = 0b0010_0000;
        scan.refine(&data, Comparison::IncreasedBy(U(2)));
        assert_eq!(scan.rows(), &[Address::new(5,4)]);
        assert_eq!(scan.values(scan.rows()[0]), (U(0), U(2)));
        data[5] = 0b0001_0010;
        scan.refine(&data, Comparison::DecreasedBy(U(1)));
        assert_eq!(scan.rows(), &[Address::new(5,4)]);
        assert_eq!(scan.values(scan.rows()[0]), (U(2), U(1)));
        assert!(scan.write_match(&mut data, scan.rows()[0], U(3)));
        assert_eq!(data[5], 0b0011_0010);
        assert!(!scan.write_match(&mut data, scan.rows()[0], U(4)));
        scan.remove(scan.rows()[0]);
        assert!(scan.rows().is_empty());
    }

    #[test]
    fn word_order_and_aligned_end_of_buffer() {
        let mut data = [0; 256];
        data[254..].copy_from_slice(&[0x12, 0x34]);
        let mut big = ByteScan::start(&data, 16, true);
        let mut little = ByteScan::start(&data, 16, false);
        big.refine(&data, Comparison::Exact(U(0x1234)));
        little.refine(&data, Comparison::Exact(U(0x3412)));
        let last = Address::new(254,0);
        assert_eq!(big.rows(), &[last]);
        assert_eq!(little.rows(), &[last]);
        assert_eq!(big.values(last), (U(0x1234), U(0x1234)));
        assert_eq!(little.values(last), (U(0x3412), U(0x3412)));
        assert!(big.write_match(&mut data, last, U(0xABCD)));
        assert_eq!(&data[254..], &[0xAB, 0xCD]);
        assert!(little.write_match(&mut data, last, U(0xABCD)));
        assert_eq!(&data[254..], &[0xCD, 0xAB]);
    }

    #[test]
    fn signed_and_float_values_keep_typed_snapshots() {
        let mut bytes = [0; 16];
        bytes[1..9].copy_from_slice(&(-7i64).to_be_bytes());
        let mut scan = ByteScan::in_range(&bytes, Kind::Signed, 64, true, false, 0..16);
        scan.refine(&bytes, Comparison::Exact(Number::Signed(-7)));
        assert_eq!(scan.rows(), &[Address::new(1,0)]);
        assert!(scan.write_match(&mut bytes, scan.rows()[0], Number::Signed(-6)));
        scan.refine(&bytes, Comparison::IncreasedBy(U(1)));
        assert_eq!(scan.values(scan.rows()[0]), (Number::Signed(-7), Number::Signed(-6)));
        let mut floats = 1.25f32.to_le_bytes();
        let mut scan = ByteScan::in_range(&floats, Kind::Float, 32, false, true, 0..4);
        floats = 1.5f32.to_le_bytes();
        scan.refine(&floats, Comparison::IncreasedBy(Number::Float(0.25)));
        assert_eq!(scan.values(scan.rows()[0]), (Number::Float(1.25), Number::Float(1.5)));
    }
}
