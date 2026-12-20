//! Port of `FreezeRules.java`: increment fill and the conditional freeze modes.

use crate::decimal::Decimal;
use crate::java::{self, JavaError};
use crate::live_value;
use crate::numeric_fields;

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// `FreezeRules.fill(input, step, index)`; `None` is `null`, and a blank step hands `input`
/// back, `null` included.
pub fn fill(
    input: Option<&[u16]>,
    step: Option<&[u16]>,
    index: i32,
) -> Result<Option<Vec<u16>>, JavaError> {
    let Some(step) = step.filter(|s| !java::trim(s).is_empty()) else {
        return Ok(input.map(<[u16]>::to_vec));
    };
    let mut value = java::trim(input.ok_or_else(JavaError::null_pointer)?);
    // replaceFirst("[BbWwDdQqFfEeXx]$", "")
    if value
        .last()
        .is_some_and(|&u| b"BbWwDdQqFfEeXx".iter().any(|&c| u16::from(c) == u))
    {
        value = &value[..value.len() - 1];
    }
    let base = Decimal::parse(&units(&numeric_fields::evaluate(value)?))?;
    let increment = Decimal::parse(&units(&numeric_fields::evaluate(step)?))?;
    let result = base.add(&increment.multiply(&Decimal::from_int(i64::from(index))));
    Ok(Some(units(
        &result.strip_trailing_zeros().to_plain_string(),
    )))
}

/// `FreezeRules.compare(a, b, kind, address, signed, byteOrder)` as -1, 0 or 1.
pub fn compare(
    a: &[u8],
    b: &[u8],
    kind: i32,
    address: u64,
    signed: bool,
    byte_order: i32,
) -> Result<i32, JavaError> {
    compare_nullable(Some(a), Some(b), kind, address, signed, byte_order)
}

/// `compare` with `null` arrays: Java reads `a` completely before it touches `b`.
fn compare_nullable(
    a: Option<&[u8]>,
    b: Option<&[u8]>,
    kind: i32,
    address: u64,
    signed: bool,
    byte_order: i32,
) -> Result<i32, JavaError> {
    let parse = |bytes: Option<&[u8]>| -> Result<Decimal, JavaError> {
        let bytes = bytes.ok_or_else(JavaError::null_pointer)?;
        let shown = live_value::display_ordered(bytes, kind, address, signed, byte_order)?;
        Decimal::parse(&units(&shown))
    };
    let first = parse(a)?;
    let second = parse(b)?;
    Ok(first.compare(&second) as i32)
}

/// Which array `FreezeRules.desired` returns, so Java can hand back the same object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Desired {
    Current = 0,
    Held = 1,
    Low = 2,
    High = 3,
}

/// `FreezeRules.desired(...)`; a `None` array is `null`.
#[expect(clippy::too_many_arguments, reason = "mirrors the Java signature")]
pub fn desired(
    mode: i32,
    current: Option<&[u8]>,
    held: Option<&[u8]>,
    low: Option<&[u8]>,
    high: Option<&[u8]>,
    kind: i32,
    address: u64,
    signed: bool,
    byte_order: i32,
) -> Result<Desired, JavaError> {
    if mode == 0 {
        return Ok(Desired::Held);
    }
    let cmp = |a: Option<&[u8]>, b: Option<&[u8]>| {
        compare_nullable(a, b, kind, address, signed, byte_order)
    };
    let direction = cmp(current, held)?;
    if mode == 1 {
        return Ok(if direction <= 0 {
            Desired::Current
        } else {
            Desired::Held
        });
    }
    if mode == 2 {
        return Ok(if direction >= 0 {
            Desired::Current
        } else {
            Desired::Held
        });
    }
    let (Some(low), Some(high)) = (low, high) else {
        return Err(JavaError::illegal_argument("Invalid freeze range."));
    };
    if cmp(Some(low), Some(high))? > 0 {
        return Err(JavaError::illegal_argument("Invalid freeze range."));
    }
    if cmp(current, Some(low))? < 0 {
        return Ok(Desired::Low);
    }
    if cmp(current, Some(high))? > 0 {
        return Ok(Desired::High);
    }
    Ok(Desired::Current)
}
