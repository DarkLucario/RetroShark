//! Port of `AddressFilter.java`: hex address patterns with `?` wildcards and an optional mask.

use crate::java::{self, JavaError, java_hex_digit};

/// A compiled address filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressFilter {
    pub mask: u64,
    pub target: u64,
    pub exclude: bool,
}

/// `trim().replaceFirst("(?i)^0x", "")`.
fn without_prefix(text: &[u16]) -> &[u16] {
    let text = java::trim(text);
    match text {
        [0x30, 0x78 | 0x58, rest @ ..] => rest,
        _ => text,
    }
}

impl AddressFilter {
    /// `new AddressFilter(pattern, explicitMask, exclude)`; a `None` mask is `null`, which Java
    /// reaches only after the pattern is checked.
    pub fn new(
        pattern: &[u16],
        explicit_mask: Option<&[u16]>,
        exclude: bool,
    ) -> Result<Self, JavaError> {
        let pattern = without_prefix(pattern);
        if pattern.is_empty() || pattern.len() > 16 {
            return Err(JavaError::illegal_argument(
                "Use 1–16 hex digits or ? characters.",
            ));
        }
        let mut value: u64 = 0;
        let mut implied: u64 = 0;
        for &digit in pattern {
            value <<= 4;
            implied <<= 4;
            if digit == u16::from(b'?') {
                continue;
            }
            let hex = java_hex_digit(digit)
                .ok_or_else(|| JavaError::illegal_argument("Use hex digits or ? characters."))?;
            value |= u64::from(hex);
            implied |= 15;
        }
        let explicit_mask = without_prefix(explicit_mask.ok_or_else(JavaError::null_pointer)?);
        let explicit = if explicit_mask.is_empty() {
            u64::MAX
        } else {
            java::parse_unsigned_long_hex(explicit_mask)?
        };
        let mask = implied & explicit;
        Ok(Self {
            mask,
            target: value & mask,
            exclude,
        })
    }

    /// `matches(address)`.
    pub fn matches(&self, address: u64) -> bool {
        ((address & self.mask) == self.target) != self.exclude
    }
}
