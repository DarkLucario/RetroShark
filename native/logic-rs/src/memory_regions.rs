//! Whole-catalog and selection operations from MemoryRegions.java.
//! Parse as UTF-16 and keep Java's signed exact arithmetic on unsigned address bits.

use crate::java::{JavaError, parse_unsigned_long_hex};

pub const SHORT: [&str; 15] = [
    "Jh", "Ch", "Ca", "Cd", "Cb", "PS", "A", "J", "S", "As", "V", "O", "B", "Xa", "Xs",
];
pub const FLAGS: [i32; 15] = [
    2, 1, 4, 8, 16, 262144, 32, 65536, 64, 524288, 1048576, -2080896, 131072, 16384, 32768,
];

pub fn index(label: Option<&[u16]>) -> i32 {
    label
        .and_then(|label| {
            SHORT
                .iter()
                .position(|s| s.encode_utf16().eq(label.iter().copied()))
        })
        .map_or(-1, |i| i as i32)
}

pub fn selected(mask: i32, index: i32) -> Result<bool, JavaError> {
    let flag = usize::try_from(index)
        .ok()
        .and_then(|i| FLAGS.get(i))
        .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(index), FLAGS.len()))?;
    Ok(mask & flag == *flag)
}

/// One native call supplies the complete region dialog, instead of one call per row.
pub fn selections(mask: i32) -> [u8; 15] {
    FLAGS.map(|flag| u8::from(mask & flag == flag))
}

pub fn labels(mask: i32) -> String {
    SHORT
        .iter()
        .zip(FLAGS)
        .filter_map(|(&label, flag)| (mask & flag == flag).then_some(label))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn sizes(catalog: Option<&[u16]>) -> Result<[i64; 15], JavaError> {
    let catalog = catalog.ok_or_else(|| {
        JavaError::new(
            "NullPointerException",
            "Attempt to invoke virtual method 'java.lang.String[] java.lang.String.split(java.lang.String)' on a null object reference",
        )
    })?;
    let mut sizes = [0i64; 15];
    // Java split("\t", 5): only the first four delimiters split the line; trailing fields remain.
    for line in catalog.split(|&c| c == u16::from(b'\n')) {
        let fields: Vec<&[u16]> = line.splitn(5, |&c| c == u16::from(b'\t')).collect();
        let [label, start, end, access, ..] = fields.as_slice() else {
            continue;
        };
        if access.first() != Some(&u16::from(b'r')) {
            continue;
        }
        let Ok(i) = usize::try_from(index(Some(label))) else {
            continue;
        };
        let start = parse_unsigned_long_hex(start)? as i64;
        let end = parse_unsigned_long_hex(end)? as i64;
        let size = end
            .checked_sub(start)
            .ok_or_else(|| JavaError::arithmetic("long overflow"))?;
        // i is derived from SHORT, which has the same fixed length as sizes.
        if let Some(total) = sizes.get_mut(i) {
            *total = total
                .checked_add(size)
                .ok_or_else(|| JavaError::arithmetic("long overflow"))?;
        }
    }
    Ok(sizes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog(text: &str) -> Result<[i64; 15], JavaError> {
        sizes(Some(&text.encode_utf16().collect::<Vec<_>>()))
    }

    #[test]
    fn catalog_skips_unknown_and_unreadable_before_parsing() {
        let result =
            catalog("unknown\tbad!\tbad!\tr\nA\tbad!\tbad!\t---p\nA\t10\t20\tr\nA\t20\t40\tr");
        let mut expected = [0; 15];
        expected[6] = 48;
        assert_eq!(result, Ok(expected));
    }

    #[test]
    fn preserves_signed_lengths_and_both_overflow_checks() {
        assert_eq!(catalog("A\t0\tffffffffffffffff\tr").map(|s| s[6]), Ok(-1));
        assert_eq!(
            catalog("A\t8000000000000000\t0\tr"),
            Err(JavaError::arithmetic("long overflow"))
        );
        assert_eq!(
            catalog("A\t0\t7fffffffffffffff\tr\nA\t0\t1\tr"),
            Err(JavaError::arithmetic("long overflow"))
        );
    }

    #[test]
    fn selection_batches_match_scalar_and_special_other_mask() {
        for mask in [0, -1, 262207, -2080896, i32::MIN, i32::MAX] {
            for (i, value) in selections(mask).into_iter().enumerate() {
                assert_eq!(selected(mask, i as i32), Ok(value != 0));
            }
        }
        assert_eq!(index(None), -1);
        assert_eq!(selected(0, -1), Err(JavaError::index_out_of_bounds(-1, 15)));
        assert_eq!(labels(262207), "Jh, Ch, Ca, Cd, Cb, PS, A");
    }
}
