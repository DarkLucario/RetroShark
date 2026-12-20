//! Port of `IntegerLimits.java`: decimal and hexadecimal maxima of the fixed-width integers.

use crate::java::{self, JavaError};
use num_bigint::{BigInt, Sign};

/// Largest width `memory_bytes` builds; Java would try to allocate any size.
const MAX_WIDTH: i32 = 1 << 20;

/// `IntegerLimits.rows()`: name, bits, signed max (decimal, hex), unsigned max (decimal, hex).
pub fn rows() -> Vec<[String; 6]> {
    ["Byte", "Word", "Dword", "Qword"]
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let bits = 8u32 << i;
            let signed = (BigInt::from(1u8) << (bits - 1)) - 1u8;
            let unsigned = (BigInt::from(1u8) << bits) - 1u8;
            [
                (*name).to_string(),
                bits.to_string(),
                signed.to_string(),
                format!("0x{}", signed.to_str_radix(16).to_uppercase()),
                unsigned.to_string(),
                format!("0x{}", unsigned.to_str_radix(16).to_uppercase()),
            ]
        })
        .collect()
}

/// `IntegerLimits.memoryBytes(row, signed)`; a `None` field is a `null` string.
pub fn memory_bytes(row: &[Option<Vec<u16>>], signed: bool) -> Result<Vec<u8>, JavaError> {
    let field = |index: usize| -> Result<&[u16], JavaError> {
        match row.get(index) {
            None => Err(JavaError::index_out_of_bounds(index as i64, row.len())),
            Some(None) => Err(JavaError::null_message("NullPointerException")),
            Some(Some(text)) => Ok(text),
        }
    };
    let width = java::parse_int(field(1)?)? / 8;
    let value = java::parse_big_integer(field(if signed { 2 } else { 4 })?)?.value;
    if width < 0 {
        return Err(JavaError::new(
            "NegativeArraySizeException",
            &width.to_string(),
        ));
    }
    if width > MAX_WIDTH {
        return Err(JavaError::new(
            "OutOfMemoryError",
            &format!("Refused a {width}-byte array."),
        ));
    }
    // shiftRight(8 * i).byteValue(): the two's complement bytes, sign-extended.
    let bytes = value.to_signed_bytes_le();
    let fill = if value.sign() == Sign::Minus { 0xFF } else { 0 };
    Ok((0..width as usize)
        .map(|i| bytes.get(i).copied().unwrap_or(fill))
        .collect())
}
