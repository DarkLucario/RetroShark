//! Port of `StructureTextValue.java`: a fixed-width, zero-terminated UTF-16 structure field.

use crate::java::{self, JavaError};

/// `StructureTextValue.decodeUtf16(bytes, offset, width, order)`; `None` bytes or byte order are
/// `null`. Malformed UTF-16 is replaced as Java's decoder does.
pub fn decode_utf16(
    bytes: Option<&[u8]>,
    offset: i32,
    width: i32,
    big_endian: Option<bool>,
) -> Result<String, JavaError> {
    let outside = || JavaError::illegal_argument("UTF-16 field is outside its backing bytes.");
    // Java's int addition wraps, so offset + width can pass the length check when it overflows.
    let limit = offset.wrapping_add(width);
    let (Some(bytes), Some(big_endian)) = (bytes, big_endian) else {
        return Err(outside());
    };
    if offset < 0 || width < 0 || width & 1 != 0 || limit > bytes.len() as i32 {
        return Err(outside());
    }
    let start = offset as usize;
    let mut end = start;
    while (end as i64) + 1 < i64::from(limit) {
        let pair = [bytes[end], bytes[end + 1]];
        let unit = if big_endian {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        };
        if unit == 0 {
            break;
        }
        end += 2;
    }
    let units = java::decode_utf16_bytes(&bytes[start..end], big_endian);
    Ok(String::from_utf16_lossy(&units))
}
