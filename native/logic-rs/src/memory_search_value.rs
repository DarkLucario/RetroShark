//! Port of `MemorySearchValue.java`: the result rows offered for a memory value.

use crate::java::JavaError;
use crate::live_value::WIDTHS;

/// The kinds offered and their value bytes (eight per row), as the Java constructor fills them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySearchValue {
    pub kinds: Vec<u8>,
    pub values: Vec<u8>,
}

/// `new MemorySearchValue(address, preferred, bytes)` without the addresses, which all equal
/// `address`. `None` bytes are `null`.
pub fn new(preferred: i32, bytes: Option<&[u8]>) -> Result<MemorySearchValue, JavaError> {
    // `bytes.length` is read only once `preferred` is in range.
    let width = usize::try_from(preferred).ok().and_then(|p| WIDTHS.get(p));
    let readable = match width {
        None => None,
        Some(&w) => bytes
            .ok_or_else(JavaError::null_pointer)?
            .get(..w)
            .map(|_| ()),
    };
    let (Some(()), Some(bytes)) = (readable, bytes) else {
        return Err(JavaError::illegal_argument(
            "Selected type is not fully readable.",
        ));
    };
    let mut choices = vec![preferred as usize];
    choices
        .extend((0..4).filter(|&kind| kind != preferred as usize && WIDTHS[kind] <= bytes.len()));
    let mut values = vec![0u8; choices.len() * 8];
    for (i, &kind) in choices.iter().enumerate() {
        values[i * 8..i * 8 + WIDTHS[kind]].copy_from_slice(&bytes[..WIDTHS[kind]]);
    }
    Ok(MemorySearchValue {
        kinds: choices.iter().map(|&k| k as u8).collect(),
        values,
    })
}
