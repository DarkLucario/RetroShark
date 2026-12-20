use crate::memory_view::{Map, Region};
use std::fmt::Write;

fn printable_ascii_run(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take(64)
        .take_while(|&&b| (32..=126).contains(&b))
        .count()
}

fn read_unsigned(bytes: &[u8], big: bool) -> u64 {
    if big {
        bytes.iter().fold(0, |n, &b| (n << 8) | b as u64)
    } else {
        bytes.iter().rev().fold(0, |n, &b| (n << 8) | b as u64)
    }
}

fn looks_like_small_int_pair(bytes: &[u8], big: bool) -> bool {
    bytes[..8]
        .as_chunks::<4>()
        .0
        .iter()
        .all(|chunk| (-100000..=100000).contains(&(read_unsigned(chunk, big) as i32)))
}

fn find_region(map: Option<&Map>, addr: u64) -> Option<&Region> {
    if addr == 0 {
        return None;
    }
    map?.regions
        .iter()
        .find(|r| r.readable() && r.contains(addr))
}

fn slice_equals(bytes: &[u8], other: &[u8], offset: usize) -> bool {
    other.get(offset..offset + bytes.len()) == Some(bytes)
}

fn format_raw_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(8)
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// helper: Java Formatter %g rounds the decimal digits half up and keeps trailing zeros.
fn general(v: f64, precision: usize) -> String {
    let text = crate::java::double_to_string(v.abs());
    let sign = if v.is_sign_negative() && !v.is_nan() {
        "-"
    } else {
        ""
    };
    if !v.is_finite() {
        return format!("{sign}{text}");
    }
    let (mantissa, power) = text.split_once('E').map_or((text.as_str(), 0), |(s, p)| {
        (s, p.parse::<i32>().unwrap_or_default())
    });
    let point = mantissa.find('.').unwrap_or(mantissa.len());
    let raw = mantissa.replace('.', "");
    let trimmed = raw.trim_start_matches('0');
    let mut exp = if trimmed.is_empty() {
        0
    } else {
        power + point as i32 - (raw.len() - trimmed.len()) as i32 - 1
    };
    let mut digits = trimmed
        .bytes()
        .take(precision)
        .fold(0u32, |n, b| n * 10 + u32::from(b - b'0'));
    digits *= 10u32.pow(precision.saturating_sub(trimmed.len()) as u32);
    if trimmed
        .as_bytes()
        .get(precision)
        .is_some_and(|&b| b >= b'5')
    {
        digits += 1;
    }
    if digits == 10u32.pow(precision as u32) {
        exp += 1;
        digits /= 10;
    }
    let mut result = format!("{digits:0precision$}");
    if exp < -4 || exp >= precision as i32 {
        result.insert(1, '.');
        return format!("{sign}{result}e{exp:+03}");
    }
    if exp < 0 {
        return format!("{sign}0.{}{result}", "0".repeat((-exp - 1) as usize));
    }
    if exp + 1 < precision as i32 {
        result.insert(exp as usize + 1, '.');
    }
    format!("{sign}{result}")
}

pub fn dissect(
    bytes: &[u8],
    map: Option<&Map>,
    order: i32,
    width: i32,
    compare: Option<&[u8]>,
) -> Vec<Field> {
    let big = order == crate::live_value::BIG;
    let ptr = if width == 8 { 8 } else { 4 };
    let mut fields = Vec::new();
    let mut i: usize = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let old = |n: usize| compare.and_then(|c| c.get(i..i + n));
        let number = |n: usize| read_unsigned(&rest[..n], big);
        let previous = |n: usize| old(n).map(|s| read_unsigned(s, big));
        let aligned = |n: usize| i.is_multiple_of(n) && rest.len() >= n;
        let len = printable_ascii_run(rest);
        let (size, guessed_type, value, compare_value) = 'guess: {
            if len >= 4 {
                let n = len + usize::from(rest.get(len) == Some(&0));
                let text = String::from_utf8_lossy(&rest[..len]);
                break 'guess (
                    n,
                    format!("String[{len}]"),
                    format!("\"{text}\""),
                    old(n).map(format_raw_hex),
                );
            }
            if aligned(ptr)
                && let Some(region) = find_region(map, number(ptr))
            {
                let label = String::from_utf16_lossy(&region.label);
                break 'guess (
                    ptr,
                    "Pointer".into(),
                    format!("0x{:X} ({label})", number(ptr)),
                    previous(ptr).map(|x| format!("0x{x:X}")),
                );
            }
            if aligned(8) {
                let d = f64::from_bits(number(8));
                if d.abs() > 1e-9 && d.abs() < 1e9 && !looks_like_small_int_pair(rest, big) {
                    break 'guess (
                        8,
                        "Double".into(),
                        general(d, 6),
                        previous(8).map(|x| general(f64::from_bits(x), 6)),
                    );
                }
            }
            if aligned(4) {
                let d = number(4) as i32;
                let f = f32::from_bits(d as u32);
                if f.abs() > 1e-5 && f.abs() < 1e7 && d & 0x7f800000 != 0 {
                    break 'guess (
                        4,
                        "Float".into(),
                        general(f.into(), 5),
                        previous(4).map(|x| general(f32::from_bits(x as u32).into(), 5)),
                    );
                }
                break 'guess (
                    4,
                    "Dword".into(),
                    format!("{d} (0x{d:X})"),
                    previous(4).map(|x| (x as i32).to_string()),
                );
            }
            if aligned(2) {
                break 'guess (
                    2,
                    "Word".into(),
                    (number(2) as i16).to_string(),
                    previous(2).map(|x| (x as i16).to_string()),
                );
            }
            let b = rest[0];
            (
                1,
                "Byte".into(),
                format!("{b} (0x{b:02X})"),
                previous(1).map(|x| format!("{x:02X}")),
            )
        };
        // The numeric guesses exclude NaN and zero floats, so equality agrees with raw bits.
        let changed = (len >= 4 || compare_value.is_some())
            && compare.is_some_and(|c| !slice_equals(&rest[..size], c, i));
        fields.push(Field {
            offset: i,
            size,
            guessed_type,
            value,
            compare_value,
            changed,
        });
        i += size;
    }
    fields
}

pub fn format_report(base: i64, fields: &[Field], has_compare: bool) -> String {
    let mut report = format!(
        "Structure Dissector @ 0x{base:X} ({} fields)\n\n",
        fields.len()
    );
    for f in fields.iter().take(200) {
        let _ = write!(
            report,
            "+{:03X}  {:<10}  {}",
            f.offset, f.guessed_type, f.value
        );
        if has_compare && let Some(old) = &f.compare_value {
            if f.changed {
                let _ = write!(report, "  [WAS {old}]");
            } else {
                report.push_str("  [same]");
            }
        }
        report.push('\n');
    }
    if fields.len() >= 200 {
        let _ = write!(report, "\n... ({} more fields)", fields.len() - 200);
    }
    report
}

pub struct Field {
    pub offset: usize,
    pub size: usize,
    pub guessed_type: String,
    pub value: String,
    pub compare_value: Option<String>,
    pub changed: bool,
}
