//! Port of `BitfieldValue.java`: read-only extraction of a CE Binary field.

use crate::java::{self, JavaError};

/// `BitfieldValue.extract(bytes, offset, width, bitStart, bitSize, bigEndian)`.
pub fn extract(
    bytes: Option<&[u8]>,
    offset: i32,
    width: i32,
    bit_start: i32,
    bit_size: i32,
    big_endian: bool,
) -> Result<u64, JavaError> {
    let outside = || JavaError::illegal_argument("Bitfield is outside its backing bytes.");
    let Some(bytes) = bytes else {
        return Err(outside());
    };
    // Java adds offset + width as ints: near Integer.MAX_VALUE the sum wraps, passes the length
    // check, and the first read throws ArrayIndexOutOfBoundsException instead.
    let end = offset.wrapping_add(width);
    if !(1..=8).contains(&width)
        || offset < 0
        || i64::from(end) > bytes.len() as i64
        || bit_start < 0
        || !(1..=64).contains(&bit_size)
        || i64::from(bit_start) + i64::from(bit_size) > i64::from(width) * 8
    {
        return Err(outside());
    }
    if end < offset {
        let first = if big_endian {
            offset
        } else {
            offset.wrapping_add(width - 1)
        };
        return Err(JavaError::index_out_of_bounds(
            i64::from(first),
            bytes.len(),
        ));
    }
    let field = &bytes[offset as usize..end as usize];
    let fold = |raw: u64, &byte: &u8| (raw << 8) | u64::from(byte);
    let raw = if big_endian {
        field.iter().fold(0, fold)
    } else {
        field.iter().rev().fold(0, fold)
    };
    let shifted = raw >> (bit_start & 63);
    let mask = if bit_size == 64 {
        u64::MAX
    } else {
        (1u64 << bit_size) - 1
    };
    Ok(shifted & mask)
}

/// `BitfieldValue.signed(value, bitSize)`.
pub fn signed(value: i64, bit_size: i32) -> Result<i64, JavaError> {
    if !(1..=64).contains(&bit_size) {
        return Err(JavaError::illegal_argument(
            "Bitfield width is outside 1..64 bits.",
        ));
    }
    if bit_size == 64 {
        return Ok(value);
    }
    let sign = 1i64 << (bit_size - 1);
    Ok((value ^ sign).wrapping_sub(sign))
}

/// `BitfieldValue.display(value, bitSize, method)`.
pub fn display(value: i64, bit_size: i32, method: Option<&[u16]>) -> Result<String, JavaError> {
    if method.is_some_and(|m| java::equals_ignore_case_ascii(m, "hexadecimal")) {
        return Ok(format!("0x{:X}", value as u64));
    }
    if method.is_some_and(|m| java::equals_ignore_case_ascii(m, "signed integer")) {
        return Ok(signed(value, bit_size)?.to_string());
    }
    Ok((value as u64).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_offset_fails_like_java() {
        let bytes = [1u8, 2, 3, 4];
        let big = extract(Some(&bytes), i32::MAX, 8, 0, 8, true).unwrap_err();
        assert_eq!(
            big.to_string(),
            "ArrayIndexOutOfBoundsException: Index 2147483647 out of bounds for length 4"
        );
        let little = extract(Some(&bytes), i32::MAX, 8, 0, 8, false).unwrap_err();
        assert_eq!(
            little.to_string(),
            "ArrayIndexOutOfBoundsException: Index -2147483642 out of bounds for length 4"
        );
        assert_eq!(extract(Some(&bytes), 1, 2, 0, 16, true), Ok(0x0203));
        assert_eq!(display(-1, 8, None), Ok("18446744073709551615".into()));
    }
}
