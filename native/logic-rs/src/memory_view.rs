//! Memory-browser jobs, preserving Java's UTF-16, unsigned addresses and wrapped offsets.
use crate::java::{self, JavaError};
use crate::live_value;

pub const WIDTHS: [i32; 11] = [1, 2, 4, 8, 4, 8, 4, 4, 2, 1, 1];
pub const KINDS: [i32; 11] = [-1, 1, 2, 3, 4, 5, -1, -1, -1, -1, -1];

#[derive(Clone, Debug)]
pub struct Region {
    pub label: Vec<u16>,
    pub start: u64,
    pub end: u64,
    pub access: Vec<u16>,
    pub name: Vec<u16>,
}
impl Region {
    pub fn readable(&self) -> bool {
        self.access.first() == Some(&114)
    }
    pub fn contains(&self, address: u64) -> bool {
        address >= self.start && address < self.end
    }
    pub fn pointer_class(&self) -> u8 {
        match (
            self.access.get(1) == Some(&119),
            self.access.get(2) == Some(&120),
        ) {
            (true, true) => 4,
            (false, true) => 3,
            (true, false) => 2,
            _ => u8::from(self.readable()),
        }
    }
    pub fn describe(&self) -> Vec<u16> {
        let mut out = self.label.clone();
        out.extend(format!(" · {:X}-{:X} · ", self.start, self.end).encode_utf16());
        out.extend(&self.access);
        if !self.name.is_empty() {
            out.extend(" · ".encode_utf16());
            out.extend(&self.name);
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct Map {
    pub regions: Vec<Region>,
    pub wide: bool,
}
impl Map {
    pub fn new(regions: Vec<Region>) -> Self {
        let wide = regions.iter().any(|r| r.end > 0x100000000);
        Self { regions, wide }
    }
    pub fn parse(catalog: &[u16]) -> Self {
        let mut regions = Vec::new();
        for line in catalog.split(|&c| c == 10) {
            let f: Vec<_> = line.splitn(5, |&c| c == 9).collect();
            let [label, a, b, access, ..] = f.as_slice() else {
                continue;
            };
            let (Ok(start), Ok(end)) = (
                java::parse_unsigned_long_hex(java::trim(a)),
                java::parse_unsigned_long_hex(java::trim(b)),
            ) else {
                continue;
            };
            if start >= end {
                continue;
            }
            regions.push(Region {
                label: java::trim(label).to_vec(),
                start,
                end,
                access: java::trim(access).to_vec(),
                name: f.get(4).map_or_else(Vec::new, |n| java::trim(n).to_vec()),
            });
        }
        regions.sort_by_key(|r| r.start);
        Self::new(regions)
    }
    fn floor(&self, address: u64) -> Option<usize> {
        self.regions
            .partition_point(|r| r.start <= address)
            .checked_sub(1)
    }
    pub fn at(&self, address: u64) -> Option<&Region> {
        self.regions
            .get(self.floor(address)?)
            .filter(|r| r.contains(address))
    }
    pub fn next_readable(&self, address: u64) -> Option<&Region> {
        self.regions
            .iter()
            .skip(self.floor(address).map_or(0, |i| i + 1))
            .find(|r| r.readable())
    }
    pub fn previous_readable(&self, address: u64) -> Option<&Region> {
        let floor = self.floor(address)?;
        let count = if self.regions.get(floor)?.contains(address) {
            floor
        } else {
            floor + 1
        };
        self.regions
            .get(..count)?
            .iter()
            .rev()
            .find(|r| r.readable())
    }
    pub fn readable_spans(&self, base: u64, length: i32) -> Vec<i64> {
        let end = base.wrapping_add(length as i64 as u64);
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for r in self.regions.iter().skip(self.floor(base).unwrap_or(0)) {
            if r.start >= end {
                break;
            }
            if !r.readable() || r.end <= base {
                continue;
            }
            let (a, b) = (r.start.max(base), r.end.min(end));
            if a < b {
                match spans.last_mut() {
                    Some(last) if last.1 == a => last.1 = b,
                    _ => spans.push((a, b)),
                }
            }
        }
        spans
            .into_iter()
            .flat_map(|(a, b)| [a as i64, b as i64])
            .collect()
    }
    pub fn pointer_class(&self, value: u64) -> u8 {
        if value == 0 {
            return 0;
        }
        let region = self.at(value).or_else(|| {
            self.wide
                .then(|| self.at(value & 0x00ffffffffffffff))
                .flatten()
        });
        region.map_or(0, Region::pointer_class)
    }
}

pub fn all_valid(valid: Option<&[u8]>, from: i32, width: i32) -> Result<bool, JavaError> {
    let Some(valid) = valid else {
        return Ok(true);
    };
    let end = from.wrapping_add(width);
    if from < 0 || i64::from(end) > valid.len() as i64 {
        return Ok(false);
    }
    for i in from..end {
        if *valid
            .get(i as usize)
            .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(i), valid.len()))?
            == 0
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn pointers(
    map: Option<&Map>,
    bytes: &[u8],
    valid: Option<&[u8]>,
    base: i64,
    order: i32,
) -> Result<Vec<u8>, JavaError> {
    let mut out = vec![0; bytes.len()];
    let Some(map) = map else {
        return Ok(out);
    };
    for width in [4, 8] {
        if width == 8 && !map.wide {
            continue;
        }
        let start = ((i64::from(width) - base % i64::from(width)) % i64::from(width)) as usize;
        for at in (start..bytes.len()).step_by(width as usize) {
            let end = at + width as usize;
            if end > bytes.len() {
                break;
            }
            if !all_valid(valid, at as i32, width)? {
                continue;
            }
            let mut value = 0u64;
            for j in 0..width {
                let index = at + live_value::host_index(order, width, j) as usize;
                let byte = bytes
                    .get(index)
                    .ok_or_else(|| JavaError::index_out_of_bounds(index as i64, bytes.len()))?;
                value |= u64::from(*byte) << (8 * j);
            }
            let class = map.pointer_class(value);
            if class != 0
                && let Some(slice) = out.get_mut(at..end)
            {
                slice.fill(class);
            }
        }
    }
    Ok(out)
}

/// Formatter's decimal rounding starts from Android FloatingDecimal's digit sequence.
pub fn compact(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Inf" } else { "-Inf" }.into();
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0" } else { "0" }.into();
    }
    let magnitude = value.abs();
    let general = (1e-4..1e7).contains(&magnitude);
    let precision = if general { 6 } else { 4 };
    let printed = java::double_to_string(magnitude);
    let (mantissa, exponent) = printed
        .split_once('E')
        .map_or((printed.as_str(), 0), |(m, e)| {
            (m, e.parse::<i32>().unwrap_or(0))
        });
    let point = mantissa.find('.').unwrap_or(mantissa.len()) as i32;
    let mut digits: Vec<u8> = mantissa.bytes().filter(|&b| b != b'.').collect();
    let leading = digits.iter().position(|&b| b != b'0').unwrap_or(0);
    let mut exponent = exponent + point - leading as i32 - 1;
    digits.drain(..leading);
    let round = digits.get(precision).is_some_and(|&b| b >= b'5');
    digits.truncate(precision);
    digits.resize(precision, b'0');
    if round {
        let mut carry = true;
        for d in digits.iter_mut().rev() {
            if *d == b'9' {
                *d = b'0';
            } else {
                *d += 1;
                carry = false;
                break;
            }
        }
        if carry {
            if let Some(first) = digits.first_mut() {
                *first = b'1';
            }
            exponent += 1;
        }
    }
    let scientific = !general || exponent < -4 || exponent >= precision as i32;
    let mut out = String::new();
    if value.is_sign_negative() {
        out.push('-');
    }
    if scientific {
        if let Some(first) = digits.first() {
            out.push(char::from(*first));
        }
        let rest: String = digits.iter().skip(1).map(|&b| char::from(b)).collect();
        let rest = rest.trim_end_matches('0');
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('E');
        out.push_str(&exponent.to_string());
    } else {
        let count = exponent + 1;
        if count <= 0 {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-count) as usize));
        }
        for (i, &d) in digits.iter().enumerate() {
            if i as i32 == count && count > 0 {
                out.push('.');
            }
            out.push(char::from(d));
        }
        if out.contains('.') {
            while out.ends_with('0') {
                out.pop();
            }
            if out.ends_with('.') {
                out.pop();
            }
        }
    }
    out
}

fn width(format: i32) -> Result<i32, JavaError> {
    usize::try_from(format)
        .ok()
        .and_then(|i| WIDTHS.get(i).copied())
        .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(format), WIDTHS.len()))
}
pub fn cell(
    bytes: &[u8],
    valid: Option<&[u8]>,
    from: i32,
    format: i32,
    address: u64,
    signed: bool,
    order: i32,
) -> Result<String, JavaError> {
    let width = width(format)?;
    let end = from.wrapping_add(width);
    if i64::from(end) > bytes.len() as i64 || !all_valid(valid, from, width)? {
        return Ok("?".into());
    }
    let value = usize::try_from(from)
        .ok()
        .zip(usize::try_from(end).ok())
        .and_then(|(a, b)| bytes.get(a..b))
        .ok_or_else(|| {
            JavaError::new(
                "ArrayIndexOutOfBoundsException",
                &format!(
                    "src.length={} srcPos={} dst.length={} dstPos=0 length={}",
                    bytes.len(),
                    from,
                    width,
                    width.min((bytes.len() as i32).wrapping_sub(from))
                ),
            )
        })?;
    let value = live_value::to_order(value, order)?;
    let bits = value
        .iter()
        .enumerate()
        .fold(0u64, |bits, (i, &byte)| bits | (u64::from(byte) << (8 * i)));
    match format {
        4 => Ok(compact(f64::from(f32::from_bits(bits as u32)))),
        5 => Ok(compact(f64::from_bits(bits))),
        _ => Ok(live_value::display(
            &value,
            KINDS.get(format as usize).copied().unwrap_or(-1),
            address,
            signed,
        )),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Preserve the original operation boundary"
)]
pub fn row(
    bytes: &[u8],
    valid: Option<&[u8]>,
    start: i32,
    base: u64,
    format: i32,
    decimal: bool,
    ascii: bool,
    signed: bool,
    order: i32,
) -> Result<String, JavaError> {
    let mut out = format!("{:X}", base.wrapping_add(start as i64 as u64));
    let width = width(format)?;
    let end = (bytes.len() as i64).min(i64::from(start.wrapping_add(16))) as i32;
    if format == 0 {
        for i in start..end {
            out.push(' ');
            if !all_valid(valid, i, 1)? {
                out.push_str("??");
                continue;
            }
            let byte = *bytes
                .get(i as usize)
                .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(i), bytes.len()))?;
            out.push_str(&if decimal {
                byte.to_string()
            } else {
                format!("{byte:02X}")
            });
        }
        if ascii {
            out.push(' ');
            for i in start..end {
                let byte = *bytes
                    .get(i as usize)
                    .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(i), bytes.len()))?;
                out.push(if !all_valid(valid, i, 1)? {
                    '?'
                } else if (32..=126).contains(&byte) {
                    char::from(byte)
                } else {
                    '.'
                });
            }
        }
    } else {
        let mut i = start;
        while i.wrapping_add(width) <= end {
            out.push(' ');
            out.push_str(&cell(
                bytes,
                valid,
                i,
                format,
                base.wrapping_add(i as i64 as u64),
                signed,
                order,
            )?);
            i = i.wrapping_add(width);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct Instruction {
    pub address: u64,
    pub offset: i32,
    pub length: i32,
    pub bytes: Vec<u16>,
    pub text: Vec<u16>,
}
pub fn parse_line(line: &[u16], base: u64) -> Option<Instruction> {
    fn hex(c: u16) -> bool {
        (48..=57).contains(&c) || (65..=70).contains(&c)
    }
    if line.len() < 18 || !line.get(..16)?.iter().all(|&c| hex(c)) {
        return None;
    }
    let address = java::parse_unsigned_long_hex(line.get(..16)?).ok()?;
    let rest = java::trim(line.get(16..)?);
    let mut i = 0;
    let mut length = 0;
    while rest.get(i).is_some_and(|&c| hex(c))
        && rest.get(i + 1).is_some_and(|&c| hex(c))
        && (i + 2 == rest.len() || rest.get(i + 2) == Some(&32))
    {
        length += 1;
        i += 3;
    }
    if length == 0 {
        return None;
    }
    let i = i.min(rest.len());
    let bytes = java::trim(rest.get(..i)?).to_vec();
    let mut text = Vec::new();
    let mut whitespace = false;
    for &c in java::trim(rest.get(i..)?) {
        if matches!(c, 9..=13 | 32) {
            if !whitespace {
                text.push(32);
            }
            whitespace = true;
        } else {
            text.push(c);
            whitespace = false;
        }
    }
    Some(Instruction {
        address,
        offset: address.wrapping_sub(base) as i32,
        length,
        bytes,
        text,
    })
}

fn codepoints(units: &[u16]) -> Vec<u32> {
    std::char::decode_utf16(units.iter().copied())
        .map(|r| r.map_or_else(|e| u32::from(e.unpaired_surrogate()), u32::from))
        .collect()
}
/// Android's Pattern uses ICU full case folding, including multi-codepoint expansions.
pub fn matches(pattern: Option<&[u16]>, row: &[u16]) -> bool {
    let Some(pattern) = pattern.map(java::trim).filter(|p| !p.is_empty()) else {
        return true;
    };
    let start = pattern.first() == Some(&94);
    let end = pattern.last() == Some(&36) && pattern.len() > usize::from(start);
    let pattern = pattern
        .get(usize::from(start)..pattern.len() - usize::from(end))
        .unwrap_or_default();
    #[derive(Debug)]
    enum Token {
        Star,
        Any,
        Literal(Vec<u32>),
    }
    let mut tokens = Vec::new();
    for cp in codepoints(pattern) {
        match cp {
            42 => tokens.push(Token::Star),
            63 => tokens.push(Token::Any),
            _ => {
                let folded = crate::android_casefold::fold(cp);
                if let Some(Token::Literal(run)) = tokens.last_mut() {
                    run.extend(folded);
                } else {
                    tokens.push(Token::Literal(folded));
                }
            }
        }
    }
    let row = codepoints(row);
    let mut states = vec![!start; row.len() + 1];
    if let Some(first) = states.first_mut() {
        *first = true;
    }
    for token in tokens {
        let mut next = vec![false; states.len()];
        for (i, &active) in states.iter().enumerate() {
            if matches!(token, Token::Star) {
                let previous = i
                    .checked_sub(1)
                    .and_then(|j| next.get(j))
                    .copied()
                    .unwrap_or(false);
                if let Some(slot) = next.get_mut(i) {
                    *slot = active || previous;
                }
            } else if active && i < row.len() {
                match &token {
                    Token::Any => {
                        // Android's regex engine consumes a "\r\n" pair as one
                        // character under DOTALL; lone '\r' and lone '\n' each
                        // advance one unit, as verified on Android.
                        let next_i = if row[i] == 13 && row.get(i + 1) == Some(&10) {
                            i + 2
                        } else {
                            i + 1
                        };
                        if let Some(slot) = next.get_mut(next_i) {
                            *slot = true;
                        }
                    }
                    Token::Literal(literal) => {
                        let mut offset = 0;
                        for (j, &cp) in row.iter().enumerate().skip(i) {
                            let folded = crate::android_casefold::fold(cp);
                            let end = offset + folded.len();
                            if literal.get(offset..end) != Some(folded.as_slice()) {
                                break;
                            }
                            offset = end;
                            if offset == literal.len() {
                                if let Some(slot) = next.get_mut(j + 1) {
                                    *slot = true;
                                }
                                break;
                            }
                        }
                    }
                    Token::Star => {}
                }
            }
        }
        states = next;
    }
    states.iter().enumerate().any(|(i, &active)| {
        active
            && (!end
                || i == row.len()
                || (i + 1 == row.len()
                    && row
                        .get(i)
                        .is_some_and(|c| matches!(c, 10 | 13 | 133 | 8232 | 8233)))
                || (i + 2 == row.len() && row.get(i..) == Some(&[13, 10][..])))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn units(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }
    #[test]
    fn mapping_holes_and_tagged_pointers() {
        let m = Map::parse(&units("A\t100000000\t100000100\trw-p"));
        assert_eq!(m.pointer_class(0xab00000100000010), 2);
        assert_eq!(m.readable_spans(0xfffffff0, 32), [0x100000000, 0x100000010]);
    }
    #[test]
    fn decimal_rounding() {
        assert_eq!(compact(1.2345675), "1.23457");
        assert_eq!(compact(-0.0), "-0");
        assert_eq!(compact(1e-5), "1E-5");
    }
    #[test]
    fn glob_matches_lines_and_android_case_rules() {
        assert!(matches(Some(&units("^a?b$")), &units("A\nb")));
        // Recorded Android ground truth (out.jsonl): DOTALL '.' eats a "\r\n"
        // pair as one unit, so one '?' reaches the end anchor but two cannot.
        assert!(matches(Some(&units("^?$")), &units("\r\n")));
        assert!(!matches(Some(&units("^??$")), &units("\r\n")));
        assert!(matches(Some(&units("é")), &units("É")));
        assert!(matches(Some(&units("SS")), &units("straße")));
        assert!(!matches(Some(&units("^s$")), &units("ß")));
    }
}
