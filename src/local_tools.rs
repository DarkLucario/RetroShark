use std::ops::RangeInclusive;
use std::fmt::Write;
use crate::byte_scan::{Kind, Number};

pub fn lua_patch(before: &[u8], after: &[u8]) -> Result<(usize, String), &'static str> {
    if before.len() != after.len() { return Err("The snapshot belongs to a different buffer."); }
    let mut script = String::from("-- RetroShark snapshot patch\n");
    let mut count = 0;
    for (offset, (&previous, &value)) in before.iter().zip(after).enumerate() {
        if previous == value { continue; }
        let _ = writeln!(script, "assert(read8(0x{offset:X}) == 0x{previous:02X})");
        let _ = writeln!(script, "write8(0x{offset:X}, 0x{value:02X})");
        count += 1;
        if script.len() > 65_536 { return Err("The patch exceeds the 64 KiB script limit."); }
    }
    if count == 0 { return Err("No bytes have changed since the snapshot."); }
    Ok((count, script))
}

pub fn hex(text: &str) -> Result<usize, &'static str> {
    let text = text.trim();
    let text = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    usize::from_str_radix(text, 16).map_err(|_| "Enter a hexadecimal number.")
}

fn range<T: PartialOrd + Copy>(
    text: &str, parse: impl Fn(&str) -> Result<T, &'static str>,
) -> Result<RangeInclusive<T>, &'static str> {
    let (start, end) = text.split_once('~').unwrap_or((text, text));
    let start = parse(start)?;
    let end = parse(end)?;
    if start.partial_cmp(&end).is_none_or(|order| order.is_gt()) {
        return Err("The start must be at or below the end.");
    }
    Ok(start..=end)
}

pub fn offsets(text: &str, size: usize) -> Result<RangeInclusive<usize>, &'static str> {
    let range = range(text, hex)?;
    if *range.end() >= size { return Err("The range extends past the active buffer."); }
    Ok(range)
}

pub struct ResultFilter {
    pub address: Option<RangeInclusive<usize>>,
    pub value: Option<RangeInclusive<Number>>,
    pub fractional: Option<RangeInclusive<f64>>,
    pub pointer: PointerFilter,
    size: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PointerFilter { Any, InBuffer, Psp, Neither }

impl PointerFilter {
    pub fn next(self) -> Self {
        match self { Self::Any => Self::InBuffer, Self::InBuffer => Self::Psp,
            Self::Psp => Self::Neither, Self::Neither => Self::Any }
    }

    pub fn label(self) -> &'static str {
        match self { Self::Any => "Any value", Self::InBuffer => "Local offset",
            Self::Psp => "PSP buffer offset", Self::Neither => "Neither pointer type" }
    }
}

impl ResultFilter {
    pub fn parse(text: &str, size: usize, kind: Kind, width: u8, pointer: PointerFilter) -> Result<Self, &'static str> {
        let mut fields = text.split(';').map(str::trim);
        let address = fields.next().unwrap_or("");
        let value = fields.next().unwrap_or("");
        let fraction = fields.next().unwrap_or("");
        if fields.next().is_some() { return Err("Use address;value;fraction."); }
        let address = (!address.is_empty()).then(|| offsets(address, size)).transpose()?;
        let value = (!value.is_empty()).then(|| range(value, |text| kind.parse(width, text, false))).transpose()?;
        let fractional = (!fraction.is_empty()).then(|| {
            if kind != Kind::Float { return Err("Select float values to filter by fractional part."); }
            range(fraction, |text| text.trim().parse::<f64>().ok().filter(|n| (0.0..1.0).contains(n))
                .ok_or("Fractions must be at least zero and below one."))
        }).transpose()?;
        Ok(Self { address, value, fractional, pointer, size })
    }

    pub fn is_empty(&self) -> bool {
        self.address.is_none() && self.value.is_none() && self.fractional.is_none() && self.pointer == PointerFilter::Any
    }

    pub fn accepts(&self, address: usize, value: Number) -> bool {
        self.address.as_ref().is_none_or(|range| range.contains(&address)) &&
            self.value.as_ref().is_none_or(|range| range.contains(&value)) &&
            self.fractional.as_ref().is_none_or(|range| value.fraction().is_some_and(|part| range.contains(&part))) &&
            self.accepts_pointer(value)
    }

    fn accepts_pointer(&self, value: Number) -> bool {
        let offset = value.local_offset();
        let direct = offset.is_some_and(|offset| offset < self.size);
        let psp = offset.and_then(|offset| offset.checked_sub(0x0880_0000)).is_some_and(|offset| offset < self.size);
        match self.pointer {
            PointerFilter::Any => true,
            PointerFilter::InBuffer => direct,
            PointerFilter::Psp => psp,
            PointerFilter::Neither => !direct && !psp,
        }
    }
}

pub struct MaskedBytes(Vec<(u8, u8)>);

impl MaskedBytes {
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let chars: Vec<_> = text.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
        if chars.is_empty() || chars.len() % 2 != 0 || chars.len() > 64 {
            return Err("Enter 1–32 bytes using two hex digits or ? per byte.");
        }
        let mut bytes = Vec::new();
        for pair in chars.chunks_exact(2) {
            let mut value = 0;
            let mut mask = 0;
            for (ch, shift) in pair.iter().zip([4, 0]) {
                if *ch != '?' {
                    value |= (ch.to_digit(16).ok_or("Use hex digits or ? wildcards.")? as u8) << shift;
                    mask |= 15 << shift;
                }
            }
            bytes.push((value, mask));
        }
        Ok(Self(bytes))
    }

    pub fn len(&self) -> usize { self.0.len() }

    pub fn matches(&self, data: &[u8]) -> bool {
        data.get(..self.0.len()).is_some_and(|bytes| bytes.iter().zip(&self.0)
            .all(|(&data, &(value, mask))| data & mask == value))
    }

    pub fn find(&self, bytes: &[u8], range: RangeInclusive<usize>, after: Option<usize>) -> Option<usize> {
        let start = *range.start();
        let end = range.end().checked_add(1)?.checked_sub(self.len())?;
        if start > end || end + self.len() > bytes.len() { return None; }
        let from = after.and_then(|index| index.checked_add(1)).filter(|&index| (start..=end).contains(&index))
            .unwrap_or(start);
        (from..=end).chain(start..from).find(|&index| self.matches(&bytes[index..]))
    }
}

pub struct Fill {
    pub range: RangeInclusive<usize>,
    pub value: u8,
    pub delta: u8,
    pub stride: usize,
}

impl Fill {
    pub fn parse(text: &str, size: usize) -> Result<Self, &'static str> {
        let mut fields = text.split(';');
        let range = offsets(fields.next().unwrap_or(""), size)?;
        let value = fields.next().ok_or("Enter a fill byte after the range.")?;
        let read_byte = |text| u8::try_from(hex(text)?).map_err(|_| "The byte must fit in 00–FF.");
        let value = read_byte(value)?;
        let delta = fields.next().map(read_byte).transpose()?.unwrap_or(0);
        let stride = fields.next().map(hex).transpose()?.unwrap_or(1);
        if stride == 0 || fields.next().is_some() { return Err("Use range;byte;delta;stride with a positive stride."); }
        Ok(Self { range, value, delta, stride })
    }

    pub fn apply(&self, bytes: &mut [u8]) {
        let mut value = self.value;
        for offset in self.range.clone().step_by(self.stride) {
            bytes[offset] = value;
            value = value.wrapping_add(self.delta);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_find_respects_the_range_and_wraps() {
        let data = [0xaf, 0x11, 0xa7, 0x11, 0xa0, 0x11];
        let mask = MaskedBytes::parse("A? ?1").unwrap();
        assert_eq!(mask.find(&data, 0..=3, None), Some(0));
        assert_eq!(mask.find(&data, 0..=3, Some(0)), Some(2));
        assert_eq!(mask.find(&data, 0..=3, Some(2)), Some(0));
        assert_eq!(mask.find(&data, 4..=4, None), None);
    }

    #[test]
    fn combined_filters_and_fill_keep_boundaries() {
        let filter = ResultFilter::parse("A~FF;10~40", 256, Kind::Unsigned, 8, PointerFilter::Any).unwrap();
        assert!(filter.accepts(10, Number::Unsigned(20)));
        assert!(!filter.accepts(9, Number::Unsigned(20)));
        assert!(!filter.accepts(10, Number::Unsigned(41)));
        let mut bytes = [0; 8];
        Fill::parse("1~5;FF;1;2", 8).unwrap().apply(&mut bytes);
        assert_eq!(bytes, [0, 255, 0, 0, 0, 1, 0, 0]);
        assert!(Fill::parse("0~8;FF", 8).is_err());
    }

    #[test]
    fn separates_fractional_and_local_pointer_filters() {
        let floats = ResultFilter::parse(";;0.25~0.5", 32, Kind::Float, 32, PointerFilter::Any).unwrap();
        assert!(floats.accepts(0, Number::Float(-5.25)));
        assert!(!floats.accepts(0, Number::Float(5.0)));
        let pointers = ResultFilter::parse("", 256, Kind::Unsigned, 32, PointerFilter::Psp).unwrap();
        assert!(pointers.accepts(0, Number::Unsigned(0x0880_00ff)));
        assert!(!pointers.accepts(0, Number::Unsigned(0x0880_0100)));
    }

    #[test]
    fn lua_patch_checks_original_bytes_before_writing() {
        let (count, patch) = lua_patch(&[1, 2, 3], &[1, 9, 3]).unwrap();
        assert_eq!(count, 1);
        assert!(patch.contains("assert(read8(0x1) == 0x02)\nwrite8(0x1, 0x09)"));
    }
}
