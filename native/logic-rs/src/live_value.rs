//! Port of `android/com/retroshark/app/LiveValue.java`: typed value display and encoding,
//! byte orders and XOR keys. Behavior matches the Java version, oddities included (see notes).
//!
//! Kinds: 0 Byte, 1 Word, 2 Dword, 3 Qword, 4 Float, 5 Double, 6 Xor. Orders: 0 little, 1 big,
//! 2 half (16-bit swapped). Kinds and orders stay Java `int`s because callers pass any value:
//! an unknown kind displays as an integer and fails to encode, an unknown order means little.

use crate::java::{self, JavaError};

pub const WIDTHS: [usize; 7] = [1, 2, 4, 8, 4, 8, 4];
pub const LITTLE: i32 = 0;
pub const BIG: i32 = 1;
pub const HALF: i32 = 2;

/// `LiveValue.order`.
pub fn order(value: i32) -> i32 {
    if value == BIG || value == HALF {
        value
    } else {
        LITTLE
    }
}

/// `LiveValue.hostIndex`: host position of logical little-endian byte `i` (Java `int` math).
pub fn host_index(order: i32, width: i32, i: i32) -> i32 {
    if order == HALF && width > 2 {
        i ^ (width - 1) ^ 1
    } else if order == BIG {
        width.wrapping_sub(1).wrapping_sub(i)
    } else {
        i
    }
}

/// `LiveValue.reverse`.
pub fn reverse(value: &[u8]) -> Vec<u8> {
    value.iter().rev().copied().collect()
}

/// `LiveValue.toOrder`. With HALF the Java code indexes `i ^ ((len - 1) ^ 1)`, which runs past
/// the end for odd lengths above 2; that throws the same exception here.
pub fn to_order(value: &[u8], order: i32) -> Result<Vec<u8>, JavaError> {
    if order == BIG {
        return Ok(reverse(value));
    }
    if order == HALF && value.len() > 2 {
        let mask = (value.len() - 1) ^ 1;
        let mut copy = vec![0u8; value.len()];
        for (i, &byte) in value.iter().enumerate() {
            let target = i ^ mask;
            let slot = copy
                .get_mut(target)
                .ok_or_else(|| JavaError::index_out_of_bounds(target as i64, value.len()))?;
            *slot = byte;
        }
        return Ok(copy);
    }
    Ok(value.to_vec())
}

/// `LiveValue.xor`. `None` stands for a `null` key. Byte `i` uses key byte `i % 8`, because
/// Java masks the shift count of a `long` to six bits.
pub fn xor(bytes: &[u8], key: Option<&str>) -> Result<Vec<u8>, JavaError> {
    let units: Option<Vec<u16>> = key.map(|k| k.encode_utf16().collect());
    xor_units(bytes, units.as_deref())
}

/// [`xor`] with the key as Java's UTF-16 units.
pub fn xor_units(bytes: &[u8], key: Option<&[u16]>) -> Result<Vec<u8>, JavaError> {
    let Some(key) = key.filter(|k| !k.is_empty()) else {
        return Ok(bytes.to_vec());
    };
    let value = java::parse_big_integer(key)?;
    if value.is_negative() || value.exceeds_u64() {
        return Err(JavaError::number_format(
            "XOR key must fit an unsigned64-bit value.",
        ));
    }
    let bits = value.long_value();
    Ok(bytes
        .iter()
        .enumerate()
        .map(|(i, &byte)| byte ^ (bits >> ((8 * i) & 63)) as u8)
        .collect())
}

/// `LiveValue.display(bytes, kind, address, signed)`. More than eight bytes wrap around onto
/// the low bytes, as Java's masked shift does.
pub fn display(bytes: &[u8], kind: i32, address: u64, signed: bool) -> String {
    let mut bits: u64 = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        bits |= u64::from(byte) << ((8 * i) & 63);
    }
    match kind {
        4 => return java::float_to_string(f32::from_bits(bits as u32)),
        5 => return java::double_to_string(f64::from_bits(bits)),
        6 => bits = (bits ^ address) & 0xffff_ffff,
        _ => {}
    }
    if signed {
        let shift = (64i64 - (bytes.len() as i64).wrapping_mul(8)).rem_euclid(64) as u32;
        return (((bits << shift) as i64) >> shift).to_string();
    }
    bits.to_string()
}

/// `LiveValue.display(bytes, kind, address, signed, byteOrder)`.
pub fn display_ordered(
    bytes: &[u8],
    kind: i32,
    address: u64,
    signed: bool,
    byte_order: i32,
) -> Result<String, JavaError> {
    Ok(display(
        &to_order(bytes, byte_order)?,
        kind,
        address,
        signed,
    ))
}

/// `LiveValue.display(bytes, kind, address, signed, byteOrder, key)`.
pub fn display_keyed(
    bytes: &[u8],
    kind: i32,
    address: u64,
    signed: bool,
    byte_order: i32,
    key: Option<&[u16]>,
) -> Result<String, JavaError> {
    Ok(display(
        &xor_units(&to_order(bytes, byte_order)?, key)?,
        kind,
        address,
        signed,
    ))
}

/// `LiveValue.encode(text, kind, address)`.
pub fn encode(text: &str, kind: i32, address: u64) -> Result<Vec<u8>, JavaError> {
    let units: Vec<u16> = text.encode_utf16().collect();
    encode_units(&units, kind, address)
}

/// [`encode`] with the text as Java's UTF-16 units.
pub fn encode_units(text: &[u16], kind: i32, address: u64) -> Result<Vec<u8>, JavaError> {
    let size = usize::try_from(kind)
        .ok()
        .and_then(|k| WIDTHS.get(k).copied())
        .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(kind), WIDTHS.len()))?;
    let bits = match kind {
        4 => {
            let bits = java::parse_float_bits(text)?;
            if !java::is_finite_bits(bits, true) {
                return Err(JavaError::number_format_null());
            }
            bits
        }
        5 => {
            let bits = java::parse_double_bits(text)?;
            if !java::is_finite_bits(bits, false) {
                return Err(JavaError::number_format_null());
            }
            bits
        }
        _ => {
            let value = java::parse_big_integer(text)?;
            if !value.fits_signed_or_unsigned(size as u32 * 8) {
                return Err(JavaError::number_format_null());
            }
            let bits = value.long_value();
            if kind == 6 { bits ^ address } else { bits }
        }
    };
    Ok((0..size).map(|i| (bits >> (8 * i)) as u8).collect())
}

/// `LiveValue.encode(text, kind, address, byteOrder)`.
pub fn encode_ordered(
    text: &[u16],
    kind: i32,
    address: u64,
    byte_order: i32,
) -> Result<Vec<u8>, JavaError> {
    to_order(&encode_units(text, kind, address)?, byte_order)
}

/// `LiveValue.encode(text, kind, address, byteOrder, key)`.
pub fn encode_keyed(
    text: &[u16],
    kind: i32,
    address: u64,
    byte_order: i32,
    key: Option<&[u16]>,
) -> Result<Vec<u8>, JavaError> {
    to_order(
        &xor_units(&encode_units(text, kind, address)?, key)?,
        byte_order,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // The plan's stage 1 tests. Kinds and orders are Java ints, and `to_order` returns a
    // Result because HALF can throw for odd lengths.
    #[test]
    fn plan_cases() {
        assert_eq!(display(&[255], 0, 0, false), "255");
        assert_eq!(display(&[255], 0, 0, true), "-1");
        assert_eq!(display(&[255; 8], 3, 0, false), "18446744073709551615");
        assert_eq!(display(&[0, 0, 128, 63], 4, 0, false), "1.0");
        assert_eq!(encode("255", 0, 0).unwrap(), [255]);
        assert_eq!(encode("-128", 0, 0).unwrap(), [128]);
        assert!(encode("256", 0, 0).is_err());
        assert!(encode("", 2, 0).is_err());
        assert_eq!(to_order(&[1, 2, 3, 4], BIG).unwrap(), [4, 3, 2, 1]);
        assert_eq!(to_order(&[1, 2, 3, 4], HALF).unwrap(), [3, 4, 1, 2]);
        assert!(xor(&[1], Some("-1")).is_err());
    }

    #[test]
    fn java_oddities_are_kept() {
        // HALF on three bytes indexes past the end, as in Java.
        let error = to_order(&[1, 2, 3], HALF).unwrap_err();
        assert_eq!(
            error.to_string(),
            "ArrayIndexOutOfBoundsException: Index 3 out of bounds for length 3"
        );
        // Byte 8 reuses key byte 0 and lands on bit 0 when displayed.
        assert_eq!(
            xor(&[0; 9], Some("1")).unwrap(),
            [1, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(display(&[0, 0, 0, 0, 0, 0, 0, 0, 5], 0, 0, false), "5");
        // Unknown kinds display as integers but cannot be encoded.
        assert_eq!(display(&[1], 7, 0, false), "1");
        assert_eq!(
            encode("1", 7, 0).unwrap_err().to_string(),
            "ArrayIndexOutOfBoundsException: Index 7 out of bounds for length 7"
        );
        // Out-of-range integers and non-finite decimals throw with a null message.
        assert_eq!(
            encode("256", 0, 0).unwrap_err().to_string(),
            "NumberFormatException"
        );
        assert_eq!(
            encode("1e39", 4, 0).unwrap_err().to_string(),
            "NumberFormatException"
        );
        // XOR applies to the encoded value and the address.
        assert_eq!(
            encode("0", 6, 0x1234_5678).unwrap(),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert_eq!(
            display(&[0x78, 0x56, 0x34, 0x12], 6, 0x1234_5678, false),
            "0"
        );
        assert_eq!(host_index(HALF, 4, 0), 2);
        assert_eq!(host_index(BIG, i32::MIN, 0), i32::MAX);
    }
}
